//! 根据信任域筛除不允许的能力，保留原始能力及其证据供对账。
//! 检查发生在通配展开前，因此豁免可以引用用户看到的原始 ID。拒绝理由进入编译报告。

use crate::diagnostics::{Violation, ViolationReason};
use crate::ir::{Capability, Domain, Mode, Op};
use std::fmt;

// 信任域由输入来源决定。每个域采用固定策略。

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TrustDomain {
    Trusted,
    Agent,
    Web,
    Doc,
}

impl TrustDomain {
    pub fn as_str(self) -> &'static str {
        match self {
            TrustDomain::Trusted => "trusted",
            TrustDomain::Agent => "agent",
            TrustDomain::Web => "web",
            TrustDomain::Doc => "doc",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "trusted" => Some(TrustDomain::Trusted),
            "agent" => Some(TrustDomain::Agent),
            "web" => Some(TrustDomain::Web),
            "doc" => Some(TrustDomain::Doc),
            _ => None,
        }
    }
}

impl fmt::Display for TrustDomain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetPolicy {
    ByIntent,
    Deny,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WritePolicy {
    ByIntent,
    TmpOnly,
    Deny,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkspaceAccess {
    ReadWrite,
    ReadOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DegradeTemplate {
    pub net: NetPolicy,
    pub persist_write: WritePolicy,
    pub workspace: WorkspaceAccess,
}

pub fn template(domain: TrustDomain) -> DegradeTemplate {
    match domain {
        TrustDomain::Trusted | TrustDomain::Agent => DegradeTemplate {
            net: NetPolicy::ByIntent,
            persist_write: WritePolicy::ByIntent,
            workspace: WorkspaceAccess::ReadWrite,
        },
        TrustDomain::Web => DegradeTemplate {
            net: NetPolicy::Deny,
            persist_write: WritePolicy::TmpOnly,
            workspace: WorkspaceAccess::ReadOnly,
        },
        TrustDomain::Doc => DegradeTemplate {
            net: NetPolicy::Deny,
            persist_write: WritePolicy::Deny,
            workspace: WorkspaceAccess::ReadOnly,
        },
    }
}

/// 可改变持久化文件或目录状态的操作。
const PERSIST_WRITE_OPS: [Op; 6] = [
    Op::Write,
    Op::Append,
    Op::Truncate,
    Op::Mkdir,
    Op::Remove,
    Op::Ref,
];

// 豁免匹配原始能力的 ID 或规范字段。

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TaintExemptError {
    #[error("豁免清单含空元素")]
    Empty,
    #[error("豁免模式串的域非法: {0}")]
    UnknownDomain(String),
    #[error("豁免模式串含非法操作: {0}")]
    UnknownOp(String),
    #[error("豁免项形态像 id 但非法: {0}")]
    InvalidCapabilityId(String),
    #[error("豁免模式串字段非法: {0}")]
    UnknownField(String),
}

/// 以精确 ID 或十段规范字段匹配一张能力卡，字段中的 `*` 匹配任意值。
enum ExemptItem {
    Id(String),                         // 16 位小写 hex（不构造 CapabilityId，文本比对）
    Pattern(Box<[Option<String>; 10]>), // 与 canonical 十字段同形
}

pub struct TaintExempts {
    items: Vec<ExemptItem>,
}

const PATTERN_FIELDS: usize = 10;

impl TaintExempts {
    pub fn none() -> Self {
        Self { items: Vec::new() }
    }

    /// 任一条目非法时，整份豁免清单解析失败。
    pub fn parse(list: &[String]) -> Result<Self, TaintExemptError> {
        let mut items = Vec::with_capacity(list.len());
        for raw in list {
            let s = raw.trim();
            if s.is_empty() {
                return Err(TaintExemptError::Empty);
            }
            items.push(parse_item(s)?);
        }
        Ok(Self { items })
    }

    pub fn allows(&self, cap: &Capability) -> bool {
        self.items.iter().any(|item| match item {
            ExemptItem::Id(id) => id == cap.id().as_str(),
            ExemptItem::Pattern(fields) => pattern_matches(fields, cap),
        })
    }
}

/// 由 16 个小写十六进制字符组成的值按 ID 处理，其余按规范字段解析。
fn parse_item(s: &str) -> Result<ExemptItem, TaintExemptError> {
    if s.len() == 16 {
        if s.chars().all(|c| c.is_ascii_hexdigit())
            && s.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        {
            return Ok(ExemptItem::Id(s.to_string()));
        }
        return Err(TaintExemptError::InvalidCapabilityId(s.to_string()));
    }
    let raw_fields = split_unescaped(s);
    if raw_fields.len() != PATTERN_FIELDS {
        return Err(TaintExemptError::UnknownField(format!(
            "字段数 {} ≠ 10: {s}",
            raw_fields.len()
        )));
    }
    let mut fields = [const { None }; PATTERN_FIELDS];
    // 域字段使用能力域词表。路径、主机和系统调用名称按字面比较。
    let d = &raw_fields[0];
    if d != "*" && Domain::parse(d).is_none() {
        return Err(TaintExemptError::UnknownDomain(d.to_string()));
    }
    let ops = &raw_fields[7];
    if ops != "*" {
        for name in ops.split(',') {
            if name.is_empty() || Op::parse(name).is_none() {
                return Err(TaintExemptError::UnknownOp(name.to_string()));
            }
        }
    }
    let kind = &raw_fields[1];
    if kind != "*"
        && ![
            "file", "dir", "dev", "symlink", "endpoint", "exe", "syscall",
        ]
        .contains(&kind.as_str())
    {
        return Err(TaintExemptError::UnknownField(format!("kind 非法: {kind}")));
    }
    let scope = &raw_fields[8];
    if scope != "*" && !["exact", "prefix", "glob", "any"].contains(&scope.as_str()) {
        return Err(TaintExemptError::UnknownField(format!(
            "scope 非法: {scope}"
        )));
    }
    let mode = &raw_fields[9];
    if mode != "*" && !["allow", "deny", "audit"].contains(&mode.as_str()) {
        return Err(TaintExemptError::UnknownField(format!("mode 非法: {mode}")));
    }
    let protocol = &raw_fields[5];
    if protocol != "*" && !["tcp", "udp", "unix", "any"].contains(&protocol.as_str()) {
        return Err(TaintExemptError::UnknownField(format!(
            "protocol 非法: {protocol}"
        )));
    }
    let port = &raw_fields[4];
    if port != "*" && !port.is_empty() && port.parse::<u16>().is_err() {
        return Err(TaintExemptError::UnknownField(format!("port 非法: {port}")));
    }
    for (i, f) in raw_fields.iter().enumerate() {
        fields[i] = if f == "*" {
            None
        } else {
            Some(unescape_pattern(f))
        };
    }
    Ok(ExemptItem::Pattern(Box::new(fields)))
}

/// 与能力 ID 的规范表示共用字段顺序，缺省端口对应空字段。
fn cap_fields(cap: &Capability) -> [String; 10] {
    let obj = cap.object();
    let port = match obj.port() {
        Some(p) => p.to_string(),
        None => String::new(),
    };
    let ops = cap
        .ops()
        .iter()
        .map(|o| o.as_str())
        .collect::<Vec<_>>()
        .join(",");
    [
        cap.domain().as_str().to_string(),
        obj.kind().as_str().to_string(),
        obj.path().to_string(),
        obj.host().to_string(),
        port,
        obj.protocol().as_str().to_string(),
        obj.syscall().to_string(),
        ops,
        cap.scope().as_str().to_string(),
        cap.mode().as_str().to_string(),
    ]
}

fn pattern_matches(fields: &[Option<String>; 10], cap: &Capability) -> bool {
    let actual = cap_fields(cap);
    fields.iter().zip(actual.iter()).all(|(p, a)| match p {
        None => true,
        Some(p) => p == a,
    })
}

/// 按未转义的 `|` 切分，保留字段里的转义供下一步解码。
fn split_unescaped(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some(next) => {
                    cur.push('\\');
                    cur.push(next);
                }
                None => cur.push('\\'),
            }
        } else if c == '|' {
            out.push(cur.clone());
            cur.clear();
        } else {
            cur.push(c);
        }
    }
    out.push(cur);
    out
}

/// 还原模式字段里的反斜杠和分隔符。
fn unescape_pattern(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some(n) => out.push(n),
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

// 拒绝发生在授权集合进入后续编译前。

pub struct TrustContext {
    pub domain: TrustDomain,
    pub workspace_root: String,
    pub exempts: TaintExempts,
}

pub struct TrustOutcome {
    pub kept: Vec<Capability>,
    pub violations: Vec<Violation>,
}

/// 豁免优先。其他允许能力依次检查网络、持久化写和工作区约束。
pub fn apply(items: &[Capability], ctx: &TrustContext) -> TrustOutcome {
    let tpl = template(ctx.domain);
    let mut kept = Vec::new();
    let mut violations = Vec::new();

    for cap in items {
        if ctx.exempts.allows(cap) {
            kept.push(cap.clone());
            continue;
        }
        match denies(cap, &tpl, &ctx.workspace_root) {
            None => kept.push(cap.clone()),
            Some(reason) => violations.push(Violation {
                reason: ViolationReason::TaintDegrade,
                capability: cap.id().clone(),
                detail: reason,
            }),
        }
    }

    kept.sort_by(|a, b| a.id().as_str().cmp(b.id().as_str()));
    violations.sort_by(|a, b| a.capability.as_str().cmp(b.capability.as_str()));

    TrustOutcome { kept, violations }
}

fn denies(cap: &Capability, tpl: &DegradeTemplate, workspace_root: &str) -> Option<String> {
    // 保留拒绝和审计能力，它们不会扩大授权。
    if cap.mode() != Mode::Allow {
        return None;
    }
    if tpl.net == NetPolicy::Deny && cap.domain() == Domain::Net {
        return Some(format!("输入场拒绝联网: {cap}"));
    }
    let is_persist_write =
        cap.domain() == Domain::Fs && cap.ops().iter().any(|op| PERSIST_WRITE_OPS.contains(op));
    if is_persist_write {
        match tpl.persist_write {
            WritePolicy::ByIntent => {}
            WritePolicy::TmpOnly => {
                let p = cap.object().path();
                if p != "/tmp" && !p.starts_with("/tmp/") {
                    return Some(format!("输入场仅允许写 /tmp: {cap}"));
                }
            }
            WritePolicy::Deny => {
                return Some(format!("输入场拒绝持久化写: {cap}"));
            }
        }
    }
    if tpl.workspace == WorkspaceAccess::ReadOnly
        && cap.domain() == Domain::Fs
        && cap.ops().iter().any(|op| PERSIST_WRITE_OPS.contains(op))
        && (cap.object().path() == workspace_root
            || cap
                .object()
                .path()
                .starts_with(&format!("{workspace_root}/")))
    {
        return Some(format!("输入场 workspace 只读: {cap}"));
    }
    None
}
