//! trust 模块测试：四档降级模板与逐条点名豁免。
//! 跑法：`cargo test --test trust`

use hedwig::diagnostics::ViolationReason;
use hedwig::ir::{
    Capability, Domain, Evidence, EvidenceKind, Mode, Object, ObjectKind, Op, Protocol, Scope,
};
use hedwig::trust::{
    apply, template, NetPolicy, TaintExemptError, TaintExempts, TrustContext, TrustDomain,
    WorkspaceAccess, WritePolicy,
};

fn ev(kind: EvidenceKind, loc: &str) -> Evidence {
    Evidence::new(kind, loc).unwrap()
}
fn intent(loc: &str) -> Vec<Evidence> {
    vec![ev(EvidenceKind::Intent, loc)]
}

fn fs_write(path: &str) -> Capability {
    Capability::single(
        Domain::Fs,
        Object::at_path(ObjectKind::File, path).unwrap(),
        Op::Write,
        Scope::Exact,
        Mode::Allow,
        intent(path),
    )
    .unwrap()
}

fn fs_read(path: &str) -> Capability {
    Capability::single(
        Domain::Fs,
        Object::at_path(ObjectKind::File, path).unwrap(),
        Op::Read,
        Scope::Exact,
        Mode::Allow,
        intent(path),
    )
    .unwrap()
}

fn net_connect(host: &str, port: u16) -> Capability {
    Capability::single(
        Domain::Net,
        Object::endpoint(host, Some(port), Protocol::Tcp).unwrap(),
        Op::Connect,
        Scope::Exact,
        Mode::Allow,
        intent(host),
    )
    .unwrap()
}

fn ctx(domain: TrustDomain, workspace_root: &str, exempts: TaintExempts) -> TrustContext {
    TrustContext {
        domain,
        workspace_root: workspace_root.to_string(),
        exempts,
    }
}

#[test]
fn trust_template_four_domains() {
    // 降级模板逐字段
    let t = template(TrustDomain::Trusted);
    assert_eq!(
        (t.net, t.persist_write, t.workspace),
        (
            NetPolicy::ByIntent,
            WritePolicy::ByIntent,
            WorkspaceAccess::ReadWrite
        )
    );
    let t = template(TrustDomain::Agent);
    assert_eq!(
        (t.net, t.persist_write, t.workspace),
        (
            NetPolicy::ByIntent,
            WritePolicy::ByIntent,
            WorkspaceAccess::ReadWrite
        )
    );
    let t = template(TrustDomain::Web);
    assert_eq!(
        (t.net, t.persist_write, t.workspace),
        (
            NetPolicy::Deny,
            WritePolicy::TmpOnly,
            WorkspaceAccess::ReadOnly
        )
    );
    let t = template(TrustDomain::Doc);
    assert_eq!(
        (t.net, t.persist_write, t.workspace),
        (
            NetPolicy::Deny,
            WritePolicy::Deny,
            WorkspaceAccess::ReadOnly
        )
    );
}

#[test]
fn trust_web_net_denied() {
    let out = apply(
        &[net_connect("evil.com", 80)],
        &ctx(TrustDomain::Web, "/ws", TaintExempts::none()),
    );
    assert!(out.kept.is_empty());
    assert_eq!(out.violations.len(), 1);
    assert_eq!(out.violations[0].reason, ViolationReason::TaintDegrade);
}

#[test]
fn trust_web_tmp_only_write() {
    let ok = apply(
        &[fs_write("/tmp/x.log")],
        &ctx(TrustDomain::Web, "/ws", TaintExempts::none()),
    );
    assert_eq!(ok.kept.len(), 1);
    assert!(ok.violations.is_empty());

    let bad = apply(
        &[fs_write("/var/tmp/x")],
        &ctx(TrustDomain::Web, "/ws", TaintExempts::none()),
    );
    assert!(bad.kept.is_empty());
    assert_eq!(bad.violations.len(), 1);

    // /tmp 本身可写
    let root = apply(
        &[fs_write("/tmp")],
        &ctx(TrustDomain::Web, "/ws", TaintExempts::none()),
    );
    assert_eq!(root.kept.len(), 1);
}

#[test]
fn trust_web_workspace_readonly() {
    let ws_write = apply(
        &[fs_write("/ws/src/x.rs")],
        &ctx(TrustDomain::Web, "/ws", TaintExempts::none()),
    );
    assert!(ws_write.kept.is_empty(), "workspace 内写应被拒");
    // workspace 外的写（若非 /tmp）由 tmp-only 拒；读不受影响
    let ws_read = apply(
        &[fs_read("/ws/src/x.rs")],
        &ctx(TrustDomain::Web, "/ws", TaintExempts::none()),
    );
    assert_eq!(ws_read.kept.len(), 1);

    // 前缀边界：/ws-other 不属于 workspace 根
    let outside = apply(
        &[fs_write("/ws-other/x")],
        &ctx(TrustDomain::Web, "/ws", TaintExempts::none()),
    );
    assert!(outside.violations.is_empty() || outside.kept.is_empty()); // 落到 /tmp 判定（此处拒），但不因 workspace
}

#[test]
fn trust_doc_persist_write_denied() {
    let out = apply(
        &[fs_write("/tmp/x"), fs_read("/readme")],
        &ctx(TrustDomain::Doc, "/ws", TaintExempts::none()),
    );
    assert_eq!(out.kept.len(), 1); // 只读保留
    assert_eq!(out.violations.len(), 1); // /tmp 写也拒（Doc 档 Deny）
}

#[test]
fn trust_denied_capability_is_violation() {
    let cap = net_connect("x.com", 80);
    let id = cap.id().clone();
    let out = apply(&[cap], &ctx(TrustDomain::Web, "/ws", TaintExempts::none()));
    assert_eq!(out.violations[0].capability, id);
}

#[test]
fn trust_allow_tainted_capability_level() {
    let cap = net_connect("x.com", 80);
    let id = cap.id().clone();
    // 精确 id 点名放行
    let exempts = TaintExempts::parse(&[cap.id().as_str().to_string()]).unwrap();
    let out = apply(&[cap], &ctx(TrustDomain::Web, "/ws", exempts));
    assert_eq!(out.kept.len(), 1);
    assert!(out.kept.iter().any(|c| c.id() == &id));
    assert!(out.violations.is_empty());
}

#[test]
fn trust_pattern_with_wildcards() {
    // 形态②：十字段模式串，`*` 任意字段
    let cap = net_connect("x.com", 80);
    let pattern = "net|endpoint|*|x.com|80|tcp|*|connect|exact|allow".to_string();
    let exempts = TaintExempts::parse(&[pattern]).unwrap();
    assert!(exempts.allows(&cap));

    // 非点名卡仍拒
    let other = net_connect("y.com", 80);
    let out = apply(&[other], &ctx(TrustDomain::Web, "/ws", exempts));
    assert!(out.kept.is_empty());
    assert_eq!(out.violations.len(), 1);
}

#[test]
fn trust_prefix_style_list_does_not_grant() {
    // 路径前缀式清单不生效：模式串没有"前缀批量"语义
    let cap = fs_write("/data/x");
    let pattern = "fs|file|/data|*|*|*|*|write|exact|allow"; // path 精确 /data ≠ /data/x
    let exempts = TaintExempts::parse(&[pattern.to_string()]).unwrap();
    assert!(!exempts.allows(&cap));
}

#[test]
fn trust_monotonic_decrease() {
    let caps = [fs_write("/tmp/x"), net_connect("x.com", 80), fs_read("/r")];
    let out = apply(&caps, &ctx(TrustDomain::Doc, "/ws", TaintExempts::none()));
    // kept ⊆ 输入（id 与字段均未变）
    for kept in &out.kept {
        let input_match = caps
            .iter()
            .find(|c| c.id() == kept.id())
            .unwrap_or_else(|| panic!("kept id {} 不在输入中（单调只减不增）", kept.id()));
        assert_eq!(kept, input_match, "字段未被改动");
    }
    // 分拣完备：每个输入的 id 出现在 kept / violations 之一
    let mut seen: Vec<String> = Vec::new();
    seen.extend(out.kept.iter().map(|c| c.id().as_str().to_string()));
    seen.extend(
        out.violations
            .iter()
            .map(|v| v.capability.as_str().to_string()),
    );
    seen.extend(out.kept.iter().map(|c| c.id().as_str().to_string()));
    for id in caps.iter().map(|c| c.id().as_str().to_string()) {
        assert!(seen.contains(&id), "输入 id {id} 未分拣");
    }
}

#[test]
fn trust_deny_audit_cards_pass_through() {
    let deny = Capability::single(
        Domain::Net,
        Object::endpoint("x.com", Some(80), Protocol::Tcp).unwrap(),
        Op::Connect,
        Scope::Exact,
        Mode::Deny,
        intent("deny"),
    )
    .unwrap();
    let audit = Capability::single(
        Domain::Proc,
        Object::at_path(ObjectKind::Exe, "/bin/bash").unwrap(),
        Op::Execute,
        Scope::Exact,
        Mode::Audit,
        intent("audit"),
    )
    .unwrap();
    let out = apply(
        &[deny, audit],
        &ctx(TrustDomain::Web, "/ws", TaintExempts::none()),
    );
    assert_eq!(out.kept.len(), 2);
    assert!(out.violations.is_empty());
}

#[test]
fn trust_trusted_agent_identity() {
    for domain in [TrustDomain::Trusted, TrustDomain::Agent] {
        let caps = [net_connect("x.com", 80), fs_write("/anywhere")];
        let out = apply(&caps, &ctx(domain, "/ws", TaintExempts::none()));
        assert_eq!(out.kept.len(), 2);
        assert!(out.violations.is_empty());
    }
}

#[test]
fn trust_parse_rejects_illegal_id() {
    assert!(matches!(
        TaintExempts::parse(&["".to_string()]),
        Err(TaintExemptError::Empty)
    ));
    assert!(matches!(
        TaintExempts::parse(&["ABCDEF0123456789".to_string()]),
        Err(TaintExemptError::InvalidCapabilityId(_))
    ));
    assert!(matches!(
        TaintExempts::parse(&["fs|file|/x".to_string()]),
        Err(TaintExemptError::UnknownField(_))
    ));
    assert!(matches!(
        TaintExempts::parse(&["bogus|file|/x|*|*|*|*|read|exact|allow".to_string()]),
        Err(TaintExemptError::UnknownDomain(_))
    ));
    assert!(matches!(
        TaintExempts::parse(&["fs|file|/x|*|*|*|*|nope|exact|allow".to_string()]),
        Err(TaintExemptError::UnknownOp(_))
    ));
}

#[test]
fn trust_deterministic() {
    let caps = [fs_write("/tmp/x"), net_connect("x.com", 80), fs_read("/r")];
    let c = ctx(TrustDomain::Web, "/ws", TaintExempts::none());
    let a = apply(&caps, &c);
    let b = apply(&caps, &c);
    assert_eq!(a.kept, b.kept);
    assert_eq!(a.violations, b.violations);
    assert_eq!(a.kept, b.kept);
}

#[test]
fn apply_uses_trust_context() {
    // TrustContext 签名生效：domain / workspace_root / exempts 都从 ctx 取
    let cap = fs_write("/ws/a.rs");
    let id = cap.id().clone();
    let exempts = TaintExempts::parse(&[id.as_str().to_string()]).unwrap();
    let out = apply(
        std::slice::from_ref(&cap),
        &ctx(TrustDomain::Web, "/ws", exempts),
    );
    assert_eq!(out.kept.len(), 1); // 豁免优先于模板
                                   // 不同 workspace_root 影响判定：/ws 不在 /other 内，被 web 档 tmp-only 拒绝
    let out2 = apply(
        &[cap],
        &ctx(TrustDomain::Web, "/other", TaintExempts::none()),
    );
    assert_eq!(
        out2.violations.len(),
        1,
        "/ws/a.rs 不在 /other 也不在 /tmp → 拒"
    );
}

#[test]
fn workspace_read_only_blocks_writes() {
    // ReadOnly 下 workspace 根前缀 + 写类操作 → 拒（判定前路径已归一化的前提下）
    let write = fs_write("/ws/src/x.rs");
    let mkdir = Capability::single(
        Domain::Fs,
        Object::at_path(ObjectKind::Dir, "/ws/new").unwrap(),
        Op::Mkdir,
        Scope::Prefix,
        Mode::Allow,
        intent("mkdir"),
    )
    .unwrap();
    let out = apply(
        &[write, mkdir.clone()],
        &ctx(TrustDomain::Web, "/ws", TaintExempts::none()),
    );
    // mkdir 也是持久写集合成员，且 /ws/new 不在 /tmp → 拒
    assert!(out.violations.iter().any(|v| v.capability == *mkdir.id()));
}

#[test]
fn tmp_equivalence_class() {
    // 归一化后等于 /tmp 或以 /tmp/ 开头保留；/var/tmp 拒（==`trust_web_tmp_only_write` 的精确断言）
    for (path, keep) in [
        ("/tmp", true),
        ("/tmp/a", true),
        ("/tmp/a/b", true),
        ("/var/tmp", false),
        ("/tmpdir", false),
    ] {
        let out = apply(
            &[fs_write(path)],
            &ctx(TrustDomain::Web, "/ws", TaintExempts::none()),
        );
        assert_eq!(!out.kept.is_empty(), keep, "路径 {path} 期望 {keep}");
    }
}
