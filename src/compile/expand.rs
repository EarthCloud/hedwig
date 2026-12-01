//! 展开通配能力，并按能力 ID 合并证据。
//! 候选来自输入中的同类能力。输出顺序稳定，也供冲突检查和规则投影复用。

use crate::diagnostics::{Warning, WarningKind};
use crate::ir::{Capability, CapabilityId, Domain, Mode, Object, ObjectKind, Op, Protocol, Scope};
use std::collections::BTreeMap;

pub const GLOB_ENUM_LIMIT: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpandOutcome {
    pub items: Vec<Capability>,
    pub warnings: Vec<Warning>,
}

/// 只在输入能力中匹配通配符，扩展过程与宿主文件系统无关。
pub fn expand(items: &[Capability]) -> ExpandOutcome {
    let mut buckets: BTreeMap<BucketKey<'_>, Vec<&Capability>> = BTreeMap::new();
    for cap in items {
        buckets
            .entry((cap.domain(), cap.object().kind(), cap.mode(), cap.ops()))
            .or_default()
            .push(cap);
    }

    let mut warnings = Vec::new();
    let mut by_id: BTreeMap<CapabilityId, Vec<Capability>> = BTreeMap::new();
    for cards in buckets.into_values() {
        let (globs, candidates): (Vec<_>, Vec<_>) = cards
            .into_iter()
            .partition(|card| card.scope() == Scope::Glob);
        let mut expanded = Vec::new();
        for glob in globs {
            enumerate_glob(glob, &candidates, &mut expanded, &mut warnings);
        }
        for card in expanded.into_iter().chain(candidates.into_iter().cloned()) {
            by_id.entry(card.id().clone()).or_default().push(card);
        }
    }
    let items = by_id.into_values().map(merge_group).collect();

    warnings.sort_by(|a, b| {
        (
            a.kind.as_str(),
            a.capability
                .as_ref()
                .map(CapabilityId::as_str)
                .unwrap_or_default(),
            &a.detail,
        )
            .cmp(&(
                b.kind.as_str(),
                b.capability
                    .as_ref()
                    .map(CapabilityId::as_str)
                    .unwrap_or_default(),
                &b.detail,
            ))
    });

    ExpandOutcome { items, warnings }
}

// 候选按域、对象类别、授权模式和操作集分组，以免从其他能力借用权限。

type BucketKey<'a> = (Domain, ObjectKind, Mode, &'a [Op]);

// 文件模式可以退回目录前缀，网络模式需要具体候选。

fn enumerate_glob(
    glob: &Capability,
    candidates: &[&Capability],
    out: &mut Vec<Capability>,
    warnings: &mut Vec<Warning>,
) {
    let endpoint = glob.object().kind() == ObjectKind::Endpoint;
    let pattern = if endpoint {
        glob.object().host()
    } else {
        glob.object().path()
    };
    let matcher = glob::Pattern::new(&legacy_glob_pattern(pattern)).ok();
    let options = glob::MatchOptions {
        require_literal_separator: true,
        ..glob::MatchOptions::new()
    };
    let matches: Vec<_> = candidates
        .iter()
        .filter(|c| c.scope() == Scope::Exact)
        .filter(|c| {
            let value = if endpoint {
                if glob.object().protocol() != c.object().protocol() {
                    return false;
                }
                c.object().host()
            } else {
                c.object().path()
            };
            matcher
                .as_ref()
                .is_some_and(|matcher| matcher.matches_with(value, options))
        })
        .collect();
    let n = matches.len();

    match n {
        1..=GLOB_ENUM_LIMIT => {
            for cand in matches {
                // 候选自身的证据也会按 ID 合并，这里只补上通配能力的证据。
                let result = cand
                    .with_lineage(glob.lineage().to_vec())
                    .expect("扩展结果卡构造恒合法");
                out.push(result);
            }
        }
        _ => {
            if !endpoint {
                let lcp = lcp_path(glob.object().path());
                let obj = Object::at_path(glob.object().kind(), lcp).expect("LCP 路径恒合法");
                let result = Capability::new(
                    glob.domain(),
                    obj,
                    glob.ops().to_vec(),
                    Scope::Prefix,
                    glob.mode(),
                    glob.lineage().to_vec(),
                )
                .expect("降级卡构造恒合法");
                out.push(result);
            }
            let why = if n > GLOB_ENUM_LIMIT {
                "匹配候选超限"
            } else {
                "流内无匹配候选"
            };
            warnings.push(Warning::new(
                WarningKind::GlobDegraded,
                Some(glob.id().clone()),
                format!("{why}（{n} 个候选）: {pattern:?}"),
            ));
        }
    }
}

// 沿用原有通配语义。连续星号只匹配当前路径段，字符类接受 `!` 和 `^` 取反。
fn legacy_glob_pattern(pattern: &str) -> String {
    let mut output = String::with_capacity(pattern.len());
    let mut class = false;
    let mut previous = None;
    for character in pattern.chars() {
        match (class, previous, character) {
            (false, Some('*'), '*') => {}
            (false, _, '[') => {
                class = true;
                output.push('[');
            }
            (true, Some('['), '^') => output.push('!'),
            (true, _, ']') => {
                class = false;
                output.push(']');
            }
            _ => output.push(character),
        }
        previous = Some(character);
    }
    output
}

/// 取第一个通配字符之前的完整目录。如果字面部分只覆盖目录名的一截，回到其父目录。
fn lcp_path(path: &str) -> String {
    let prefix = match path
        .char_indices()
        .find(|(_, c)| matches!(c, '*' | '?' | '['))
    {
        Some((i, _)) => &path[..i],
        None => path,
    };
    let lcp = if prefix.ends_with('/') {
        prefix.trim_end_matches('/')
    } else {
        match prefix.rfind('/') {
            Some(idx) => &prefix[..idx],
            None => "",
        }
    };
    if lcp.is_empty() {
        "/".to_string()
    } else {
        lcp.to_string()
    }
}

// 以下范围判断供冲突检查使用。

pub(crate) fn object_path_compatible(x: &Capability, y: &Capability) -> bool {
    let (ox, oy) = (x.object(), y.object());
    if ox.kind() == ObjectKind::Endpoint {
        // Unix 端点以路径定位，其他端点以主机名定位。
        match (ox.protocol(), oy.protocol()) {
            (Protocol::Unix, Protocol::Unix) => ox.path() == oy.path(),
            _ => ox.host() == oy.host(),
        }
    } else if ox.kind() == ObjectKind::Syscall {
        ox.syscall() == oy.syscall()
    } else {
        path_covers(x, y) || path_covers(y, x)
    }
}

/// 缺省端口表示任意端口。
pub(crate) fn port_compatible(x: Option<u16>, y: Option<u16>) -> bool {
    x.is_none() || y.is_none() || x == y
}

/// 协议为 `Any` 时可与其他协议重叠。
pub(crate) fn protocol_compatible(x: Protocol, y: Protocol) -> bool {
    x == y || x == Protocol::Any || y == Protocol::Any
}

/// 判断 `x` 的路径范围是否包含在 `y` 内。路径已归一化，比较只按字面路径段进行。
fn path_covers(x: &Capability, y: &Capability) -> bool {
    let (xs, ys) = (x.scope(), y.scope());
    let (xp, yp) = (x.object().path(), y.object().path());
    match (xs, ys) {
        (Scope::Any, Scope::Any) => xp == yp,
        (Scope::Any, _) => false,
        (_, Scope::Any) => true,
        (Scope::Exact, Scope::Exact) => xp == yp,
        (Scope::Prefix, Scope::Exact) => false,
        (Scope::Exact, Scope::Prefix) => xp == yp || xp.starts_with(&format!("{yp}/")),
        (Scope::Prefix, Scope::Prefix) => xp == yp || xp.starts_with(&format!("{yp}/")),
        // 正常情况下通配符已展开。无法判定包含关系时返回 false。
        (Scope::Glob, _) | (_, Scope::Glob) => false,
    }
}

// 证据以类型和位置排序去重，便于稳定输出。

fn merge_group(group: Vec<Capability>) -> Capability {
    let first = &group[0];
    let mut merged: Vec<_> = group
        .iter()
        .flat_map(|c| c.lineage().iter().cloned())
        .collect();
    merged.sort();
    merged.dedup();
    first.with_lineage(merged).expect("同键卡合并保持合法")
}
