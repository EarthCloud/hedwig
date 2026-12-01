//! observe 模块测试：审计解析与观测 ⊆ 授权比对。
//!
//! 跑法：`cargo test --test observe`

use hedwig::diagnostics::ViolationReason;
use hedwig::ir::{
    Capability, Domain, Evidence, EvidenceKind, Mode, Object, ObjectKind, Op, Protocol, Scope,
};
use hedwig::normalize::Normalizer;
use hedwig::observe::integrity::diff;
use hedwig::observe::parser::{parse_audit, to_capability, ParseError};

fn n() -> Normalizer {
    Normalizer::new("/ws")
}

fn observed_net(host: &str, port: u16, op: Op) -> Capability {
    let obj = Object::endpoint(host, Some(port), Protocol::Tcp).unwrap();
    Capability::single(
        Domain::Net,
        obj,
        op,
        Scope::Exact,
        Mode::Allow,
        vec![Evidence::new(EvidenceKind::Observed, "log:1").unwrap()],
    )
    .unwrap()
}

fn observed_exec(path: &str) -> Capability {
    let obj = Object::at_path(ObjectKind::Exe, path).unwrap();
    Capability::single(
        Domain::Proc,
        obj,
        Op::Execute,
        Scope::Exact,
        Mode::Allow,
        vec![Evidence::new(EvidenceKind::Observed, "log:2").unwrap()],
    )
    .unwrap()
}

// ---------------------------------------------------------------------------
// 解析
// ---------------------------------------------------------------------------

#[test]
fn audit_line_parsed_to_record() {
    let rec = parse_audit("[SBX-NET] ALLOW connect example.com:443").unwrap();
    assert_eq!(rec.event, "allow");
    assert_eq!(rec.op, "connect");
    assert_eq!(rec.target, "example.com:443");
    assert_eq!(rec.detail, "[SBX-NET] ALLOW connect example.com:443");
}

#[test]
fn observe_parse_audit_malformed_is_err_no_panic() {
    assert_eq!(parse_audit(""), Err(ParseError::EmptyLine));
    assert_eq!(parse_audit("   "), Err(ParseError::EmptyLine));
    // 目标缺失
    assert!(matches!(
        parse_audit("[SBX-NET] ALLOW connect"),
        Err(ParseError::BadTarget(_))
    ));
    // 未知事件 / 未知操作
    assert!(matches!(
        parse_audit("[SBX-NET] MAYBE connect example.com:443"),
        Err(ParseError::UnknownEvent(_))
    ));
    assert!(matches!(
        parse_audit("[SBX-NET] ALLOW frob example.com:443"),
        Err(ParseError::UnknownOp(_))
    ));
    // 端口非法 / host 为空
    assert!(matches!(
        parse_audit("[SBX-NET] ALLOW connect example.com:notaport"),
        Err(ParseError::BadTarget(_))
    ));
    assert!(matches!(
        parse_audit("[SBX-NET] ALLOW connect :443"),
        Err(ParseError::BadTarget(_))
    ));
}

#[test]
fn observe_audit_line_to_observed_capability() {
    let rec = parse_audit("[SBX-NET] ALLOW connect example.com:443").unwrap();
    let cap = to_capability(&rec, &n()).unwrap();
    assert_eq!(cap.domain(), Domain::Net);
    assert_eq!(cap.ops(), &[Op::Connect]);
    assert_eq!(cap.object().kind(), ObjectKind::Endpoint);
    assert_eq!(cap.object().host(), "example.com");
    assert_eq!(cap.object().port(), Some(443));
    assert_eq!(cap.object().protocol(), Protocol::Tcp);
    assert_eq!(cap.mode(), Mode::Allow);
    assert_eq!(cap.scope(), Scope::Exact);
    assert_eq!(cap.lineage()[0].kind(), EvidenceKind::Observed);

    // 键与授权侧同构：授权侧（fetch_card 等价物）→ 同 id
    let auth_obj = Object::endpoint("example.com", Some(443), Protocol::Tcp).unwrap();
    let auth = Capability::single(
        Domain::Net,
        auth_obj,
        Op::Connect,
        Scope::Exact,
        Mode::Allow,
        vec![Evidence::new(EvidenceKind::Intent, "tool_use:fetch").unwrap()],
    )
    .unwrap();
    assert_eq!(cap.id(), auth.id());

    // execve 行
    let rec2 = parse_audit("[SBX-NET] ALLOW execve /bin/echo").unwrap();
    let cap2 = to_capability(&rec2, &n()).unwrap();
    assert_eq!(cap2.domain(), Domain::Proc);
    assert_eq!(cap2.ops(), &[Op::Execute]);
    assert_eq!(cap2.object().kind(), ObjectKind::Exe);
    assert_eq!(cap2.object().path(), "/bin/echo");
}

#[test]
fn observe_to_capability_normalizes_target() {
    // 主机小写化、端口进 port
    let rec = parse_audit("[SBX-NET] ALLOW connect EXAMPLE.COM:443").unwrap();
    let cap = to_capability(&rec, &n()).unwrap();
    assert_eq!(cap.object().host(), "example.com");
    assert_eq!(cap.object().port(), Some(443));
    // 相对路径绝对化（execve）
    let rec2 = parse_audit("[SBX-NET] ALLOW execve bin/echo").unwrap();
    let cap2 = to_capability(&rec2, &n()).unwrap();
    assert_eq!(cap2.object().path(), "/ws/bin/echo");
}

#[test]
fn fs_observation_is_v2_not_in_v1() {
    assert!(matches!(
        parse_audit("[SBX-NET] ALLOW read /etc/passwd"),
        Err(ParseError::UnknownOp(_))
    ));
}

#[test]
fn to_capability_unknown_op_is_err() {
    let bad = hedwig::observe::parser::AuditRecord {
        event: "allow".into(),
        op: "frob".into(),
        target: "x".into(),
        detail: "line".into(),
    };
    assert!(matches!(
        to_capability(&bad, &n()),
        Err(ParseError::UnknownOp(_))
    ));
}

// ---------------------------------------------------------------------------
// diff（观测 ⊆ 授权）
// ---------------------------------------------------------------------------

#[test]
fn observe_diff_subset_is_ok() {
    let obs = [observed_net("example.com", 443, Op::Connect)];
    let auth = obs.clone();
    let d = diff(&obs, &auth);
    assert!(d.violations.is_empty());
    assert_eq!(d.ok, 1);
}

#[test]
fn observe_diff_out_of_scope_is_violation() {
    let in_bounds = observed_net("example.com", 443, Op::Connect);
    let out = observed_exec("/bin/echo");
    let d = diff(
        &[in_bounds.clone(), out.clone()],
        std::slice::from_ref(&in_bounds),
    );
    assert_eq!(d.ok, 1);
    assert_eq!(d.violations.len(), 1);
    assert_eq!(d.violations[0].reason, ViolationReason::Unauthorized);
    assert_eq!(d.violations[0].capability, *out.id());
    // detail 带定位（原始行）
    assert!(!d.violations[0].detail.is_empty());
    // observed 含全部观测卡（evolve 建议携带），按 id 升序 —— 逐个定位断言
    assert_eq!(d.observed.len(), 2);
    assert!(d.observed.iter().any(|c| c.id() == in_bounds.id()));
    assert!(d.observed.iter().any(|c| c.id() == out.id()));
}

#[test]
fn observe_diff_dedups_repeated_lines() {
    let obs = [
        observed_net("example.com", 443, Op::Connect),
        observed_net("example.com", 443, Op::Connect),
    ];
    let d = diff(&obs, &[]);
    assert_eq!(d.violations.len(), 1); // 同 id 只计一次
    assert_eq!(d.ok, 0);
}

#[test]
fn observe_deterministic() {
    let obs = vec![
        observed_net("b.example.com", 443, Op::Connect),
        observed_exec("/bin/echo"),
        observed_net("a.example.com", 80, Op::Connect),
    ];
    let auth = [observed_net("a.example.com", 80, Op::Connect)];
    let d1 = diff(&obs, &auth);
    let d2 = diff(&obs, &auth);
    assert_eq!(d1, d2);
    // 输出有序：violations 按 id 升序、observed 按 id 升序
    let ids: Vec<String> = d1
        .observed
        .iter()
        .map(|c| c.id().as_str().to_string())
        .collect();
    let mut sorted = ids.clone();
    sorted.sort();
    assert_eq!(ids, sorted);
    let vids: Vec<String> = d1
        .violations
        .iter()
        .map(|v| v.capability.as_str().to_string())
        .collect();
    let mut vsorted = vids.clone();
    vsorted.sort();
    assert_eq!(vids, vsorted);
}

#[test]
fn empty_observation_ok() {
    let d = diff(&[], &[]);
    assert_eq!(d.ok, 0);
    assert!(d.violations.is_empty());
    assert!(d.observed.is_empty());
}
