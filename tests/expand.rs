//! expand 模块测试：通配枚举与同键去重。
//! 跑法：`cargo test --test expand`

use hedwig::compile::expand::{expand, ExpandOutcome, GLOB_ENUM_LIMIT};
use hedwig::diagnostics::WarningKind;
use hedwig::ir::{
    Capability, Domain, Evidence, EvidenceKind, Mode, Object, ObjectKind, Op, Protocol, Scope,
};

fn ev(kind: EvidenceKind, loc: &str) -> Evidence {
    Evidence::new(kind, loc).unwrap()
}
fn intent(loc: &str) -> Vec<Evidence> {
    vec![ev(EvidenceKind::Intent, loc)]
}
fn statik(loc: &str) -> Vec<Evidence> {
    vec![ev(EvidenceKind::Static, loc)]
}

fn fs_read(path: &str, scope: Scope, line: Vec<Evidence>) -> Capability {
    Capability::single(
        Domain::Fs,
        Object::at_path(ObjectKind::File, path).unwrap(),
        Op::Read,
        scope,
        Mode::Allow,
        line,
    )
    .unwrap()
}

fn fs_write(path: &str, scope: Scope, line: Vec<Evidence>) -> Capability {
    Capability::single(
        Domain::Fs,
        Object::at_path(ObjectKind::File, path).unwrap(),
        Op::Write,
        scope,
        Mode::Allow,
        line,
    )
    .unwrap()
}

fn net_endpoint(
    host: &str,
    port: Option<u16>,
    protocol: Protocol,
    scope: Scope,
    line: Vec<Evidence>,
) -> Capability {
    let obj = match protocol {
        Protocol::Unix => Object::unix_socket(host).unwrap(),
        p => Object::endpoint(host, port, p).unwrap(),
    };
    Capability::single(Domain::Net, obj, Op::Connect, scope, Mode::Allow, line).unwrap()
}

// ---------------------------------------------------------------------------
// glob 枚举（§3.2）
// ---------------------------------------------------------------------------

#[test]
fn glob_expands_to_exact_within_limit() {
    let glob = fs_write("/tmp/*.log", Scope::Glob, intent("g"));
    let cand_a = fs_write("/tmp/a.log", Scope::Exact, statik("a"));
    let cand_b = fs_write("/tmp/b.log", Scope::Exact, statik("b"));
    let out = expand(&[glob.clone(), cand_a.clone(), cand_b.clone()]);
    assert!(out.warnings.is_empty());
    assert_eq!(
        out.items.len(),
        2,
        "glob 被替代为 2 张 exact 卡（与候选去重合并）"
    );
    for card in &out.items {
        assert_eq!(card.scope(), Scope::Exact);
        let candidate = if card.object().path() == "/tmp/a.log" {
            &cand_a
        } else {
            &cand_b
        };
        assert_eq!(card.id(), candidate.id());
        assert_eq!(
            card.lineage(),
            [candidate.lineage()[0].clone(), glob.lineage()[0].clone()]
        );
    }
    assert!(!out.items.iter().any(|c| c.scope() == Scope::Glob));
}

#[test]
fn glob_candidates_only_from_stream_exact() {
    // 流内只有 1 个候选（另一"宿主存在"但不在流内 → 不出现）
    let glob = fs_write("/tmp/*.log", Scope::Glob, intent("g"));
    let cand = fs_write("/tmp/a.log", Scope::Exact, statik("a"));
    let out = expand(&[glob, cand]);
    assert_eq!(out.items.len(), 1);
    assert_eq!(out.items[0].object().path(), "/tmp/a.log");
}

#[test]
fn glob_expansion_is_zero_over_grant() {
    let glob = fs_write("/tmp/*.log", Scope::Glob, intent("g"));
    let cands: Vec<Capability> = (0..3)
        .map(|i| {
            fs_write(
                &format!("/tmp/f{i}.log"),
                Scope::Exact,
                statik(&format!("f{i}")),
            )
        })
        .collect();
    let mut input = cands.clone();
    input.push(glob);
    let out = expand(&input);
    for card in &out.items {
        assert_eq!(card.scope(), Scope::Exact);
        assert_eq!(card.object().kind(), ObjectKind::File);
        assert!("/tmp/f0.log,/tmp/f1.log,/tmp/f2.log".contains(card.object().path()));
    }
}

#[test]
fn glob_over_limit_degrades_to_lcp_prefix() {
    let glob = fs_write("/tmp/*.log", Scope::Glob, intent("g"));
    let cands: Vec<Capability> = (0..=GLOB_ENUM_LIMIT)
        .map(|i| {
            fs_write(
                &format!("/tmp/f{i}.log"),
                Scope::Exact,
                statik(&format!("f{i}")),
            )
        })
        .collect(); // 33 个候选 → 超限
    let mut input = cands.clone();
    input.push(glob);
    let out = expand(&input);
    assert_eq!(out.warnings.len(), 1);
    assert_eq!(out.warnings[0].kind, WarningKind::GlobDegraded);
    let prefix_cards: Vec<_> = out
        .items
        .iter()
        .filter(|c| c.scope() == Scope::Prefix)
        .collect();
    assert_eq!(
        prefix_cards.len(),
        1,
        "1 张 prefix 降级卡 + 33 张候选原样保留"
    );
    assert_eq!(out.items.len(), 34);
}

#[test]
fn glob_without_candidates_degrades_to_literal_prefix() {
    let glob = fs_write("/etc/*.conf", Scope::Glob, intent("g"));
    let glob_id = glob.id().clone();
    let out = expand(&[glob]);
    assert_eq!(out.warnings.len(), 1);
    // 警告指向被降级的 glob 卡 id（该 id 不再出现在 items 中，被 prefix 卡替代）
    assert_eq!(out.warnings[0].capability, Some(glob_id));
    assert_eq!(out.warnings[0].kind, WarningKind::GlobDegraded);
    let prefix_cards: Vec<_> = out
        .items
        .iter()
        .filter(|c| c.scope() == Scope::Prefix)
        .collect();
    assert_eq!(prefix_cards.len(), 1);
    assert_eq!(prefix_cards[0].object().path(), "/etc");
}

#[test]
fn glob_card_never_survives() {
    let glob = fs_write("*.log", Scope::Glob, intent("g"));
    let out = expand(&[glob]);
    assert!(!out.items.iter().any(|c| c.scope() == Scope::Glob));
}

#[test]
fn net_glob_without_candidates_produces_no_card() {
    let glob = net_endpoint(
        "*.example.com",
        None,
        Protocol::Tcp,
        Scope::Glob,
        intent("g"),
    );
    let out = expand(&[glob]);
    assert!(out.items.is_empty(), "net glob 无候选 → 不产出卡");
    assert_eq!(out.warnings.len(), 1);
    assert_eq!(out.warnings[0].kind, WarningKind::GlobDegraded);
}

#[test]
fn glob_expansion_keeps_protocol_equality() {
    // net 端点 glob：协议必须相等才算候选（§8-1 已定）
    let glob = net_endpoint(
        "*.example.com",
        None,
        Protocol::Tcp,
        Scope::Glob,
        intent("g"),
    );
    let tcp_cand = net_endpoint(
        "a.example.com",
        None,
        Protocol::Tcp,
        Scope::Exact,
        statik("t"),
    );
    let udp_cand = net_endpoint(
        "b.example.com",
        None,
        Protocol::Udp,
        Scope::Exact,
        statik("u"),
    );
    let out = expand(&[glob, tcp_cand, udp_cand]);
    assert_eq!(out.items.len(), 2);
    // a：glob 展开结果与 tcp 候选合并（lineage 含 glob 证据 intent:g），协议 tcp
    let a = out
        .items
        .iter()
        .find(|c| c.object().host() == "a.example.com")
        .unwrap();
    assert_eq!(a.object().protocol(), Protocol::Tcp);
    assert!(
        a.lineage().iter().any(|e| e.loc() == "g"),
        "展开结果应携带 glob 卡证据"
    );
    // b：udp 候选不是候选（协议不等），保持原卡不动
    let b = out
        .items
        .iter()
        .find(|c| c.object().host() == "b.example.com")
        .unwrap();
    assert_eq!(b.object().protocol(), Protocol::Udp);
    assert_eq!(b.lineage().len(), 1);
}

// ---------------------------------------------------------------------------
// 同键去重（唯一的合并语义）
// ---------------------------------------------------------------------------

#[test]
fn same_key_cards_merge_lineage() {
    // 同一路径多次命中（同 id）→ 合并 lineage，只有一张卡
    let a = fs_write("/f", Scope::Exact, statik("s1"));
    let b = fs_write("/f", Scope::Exact, intent("i2"));
    let out = expand(&[a, b]);
    assert_eq!(out.items.len(), 1);
    let locs: Vec<&str> = out.items[0].lineage().iter().map(|e| e.loc()).collect();
    // 证据种类枚举序 Static < Intent，故 (kind, loc) 升序为 static 在前
    assert_eq!(locs, vec!["s1", "i2"]);
}

#[test]
fn same_key_observed_merges_lineage() {
    let a = fs_write("/f", Scope::Exact, statik("s1"));
    let b = fs_write("/f", Scope::Exact, statik("s2"));
    let out = expand(&[a, b]);
    assert_eq!(out.items.len(), 1);
    let locs: Vec<&str> = out.items[0].lineage().iter().map(|e| e.loc()).collect();
    assert_eq!(locs, vec!["s1", "s2"]);
}

#[test]
fn different_keys_stay_separate() {
    // 不同路径/scope → 各自保留（砍规约后不再取窄侧合并）
    let a = fs_read("/data/a", Scope::Exact, statik("s1"));
    let b = fs_read("/data", Scope::Prefix, statik("s2"));
    let out = expand(&[a, b]);
    assert_eq!(out.items.len(), 2);
}

#[test]
fn different_mode_cards_not_merged() {
    let allow = Capability::single(
        Domain::Fs,
        Object::at_path(ObjectKind::File, "/f").unwrap(),
        Op::Read,
        Scope::Exact,
        Mode::Allow,
        intent("i"),
    )
    .unwrap();
    let deny = Capability::single(
        Domain::Fs,
        Object::at_path(ObjectKind::File, "/f").unwrap(),
        Op::Read,
        Scope::Exact,
        Mode::Deny,
        statik("s"),
    )
    .unwrap();
    let out = expand(&[allow, deny]);
    assert_eq!(out.items.len(), 2, "不同 mode 的 id 不同，各自保留");
}

// ---------------------------------------------------------------------------
// 确定性
// ---------------------------------------------------------------------------

#[test]
fn expand_is_deterministic() {
    let cards = [
        fs_write("/tmp/*.log", Scope::Glob, intent("g")),
        fs_write("/tmp/a.log", Scope::Exact, statik("a")),
        fs_read("/data/a", Scope::Exact, intent("i")),
        fs_read("/data", Scope::Prefix, statik("s")),
    ];
    let a = expand(&cards);
    let b = expand(&cards);
    assert_eq!(a.items, b.items);
    assert_eq!(a.warnings, b.warnings);
    // 打乱输入顺序 → 输出一致
    let shuffled = expand(&[
        cards[3].clone(),
        cards[0].clone(),
        cards[2].clone(),
        cards[1].clone(),
    ]);
    assert_eq!(a.items, shuffled.items);
    assert_eq!(a.warnings, shuffled.warnings);
}

#[test]
fn expand_empty_input() {
    let out = expand(&[]);
    assert!(out.items.is_empty());
    assert!(out.warnings.is_empty());
}

#[test]
fn expand_items_have_unique_ids_and_sorted() {
    let cards = [
        fs_write("/x", Scope::Exact, intent("i1")),
        fs_write("/x", Scope::Exact, statik("s1")),
        fs_read("/y", Scope::Exact, intent("i2")),
    ];
    let out = expand(&cards);
    let ids: Vec<&str> = out.items.iter().map(|c| c.id().as_str()).collect();
    let mut sorted = ids.clone();
    sorted.sort();
    assert_eq!(ids, sorted);
    let mut unique = ids.clone();
    unique.dedup();
    assert_eq!(ids.len(), unique.len());
}

#[test]
fn expand_outcome_is_pure() {
    let cards = [fs_read("/a", Scope::Exact, intent("i"))];
    let out = expand(&cards);
    let _ = ExpandOutcome {
        items: vec![],
        warnings: vec![],
    };
    assert_eq!(out.items[0].lineage().len(), 1, "输入未被修改");
}
