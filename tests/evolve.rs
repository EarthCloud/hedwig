//! evolve 模块测试：工单状态机与持久化。
//!
//! 跑法：`cargo test --test evolve`

use hedwig::diagnostics::{Violation, ViolationReason};
use hedwig::evolve::suggestions::{StoreError, SuggestionKind, SuggestionStatus, SuggestionStore};
use hedwig::ir::{
    Capability, Domain, Evidence, EvidenceKind, Mode, Object, ObjectKind, Op, Protocol, Scope,
};
use hedwig::observe::integrity::Diff;
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

/// 唯一的临时存储路径（进程内不重复，测试间不冲突）。
fn temp_store_path() -> String {
    let dir = std::env::temp_dir().join(format!("hedwig_evolve_test_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    dir.join(format!("store_{n}.ndjson"))
        .to_string_lossy()
        .into_owned()
}

fn card(host: &str, port: u16, kind: EvidenceKind) -> Capability {
    let obj = Object::endpoint(host, Some(port), Protocol::Tcp).unwrap();
    Capability::single(
        Domain::Net,
        obj,
        Op::Connect,
        Scope::Exact,
        Mode::Allow,
        vec![Evidence::new(kind, "log:1").unwrap()],
    )
    .unwrap()
}

fn exec_card(path: &str, kind: EvidenceKind) -> Capability {
    let obj = Object::at_path(ObjectKind::Exe, path).unwrap();
    Capability::single(
        Domain::Proc,
        obj,
        Op::Execute,
        Scope::Exact,
        Mode::Allow,
        vec![Evidence::new(kind, "log:2").unwrap()],
    )
    .unwrap()
}

fn diff_with(violations: Vec<Violation>, observed: Vec<Capability>) -> Diff {
    Diff {
        violations,
        ok: 0,
        observed,
    }
}

fn violation_for(cap: &Capability) -> Violation {
    Violation {
        reason: ViolationReason::Unauthorized,
        capability: cap.id().clone(),
        detail: "log:1".to_string(),
    }
}

/// 用假 id（16 位小写 hex）构造 CapabilityId 不方便（黑盒）；这里用真实卡的 id。
fn bulk_violations(caps: &[Capability]) -> Vec<Violation> {
    caps.iter().map(violation_for).collect()
}

// ---------------------------------------------------------------------------
// 判定规则表（§3.1）
// ---------------------------------------------------------------------------

#[test]
fn propose_observed_is_grant() {
    // 观测越界 → Grant（追加授权候选）；声明面随求交退役
    let cap = card("example.com", 443, EvidenceKind::Observed);
    let diff = diff_with(
        bulk_violations(std::slice::from_ref(&cap)),
        vec![cap.clone()],
    );
    let path = temp_store_path();
    let mut store = SuggestionStore::open(&path).unwrap();
    let out = store.propose(&diff, &BTreeSet::new()).unwrap();
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].kind, SuggestionKind::Grant);
    assert_eq!(out[0].status, SuggestionStatus::Pending);
    assert_eq!(out[0].capability.id(), cap.id());
}

#[test]
fn propose_unknown_is_grant() {
    // 不在编译侧任何桶的越界观测 → Grant
    let u = card("u.example.com", 443, EvidenceKind::Observed);
    let d2 = diff_with(bulk_violations(std::slice::from_ref(&u)), vec![u.clone()]);
    let mut store2 = SuggestionStore::open(temp_store_path()).unwrap();
    let out2 = store2.propose(&d2, &BTreeSet::new()).unwrap();
    assert_eq!(out2[0].kind, SuggestionKind::Grant);
    assert_eq!(
        out2[0].origin,
        hedwig::evolve::suggestions::TickOrigin::Overrun
    );
}

#[test]
fn propose_deny_blind_marks_origin() {
    // DENY 审计事件（运行时被拦的具体值）= 动态盲区补采点 → origin=DenyBlind
    let cap = card("dyn.example.com", 8080, EvidenceKind::Observed);
    let d = diff_with(
        bulk_violations(std::slice::from_ref(&cap)),
        vec![cap.clone()],
    );
    let mut denied: BTreeSet<String> = BTreeSet::new();
    denied.insert(cap.id().as_str().to_string());
    let mut store = SuggestionStore::open(temp_store_path()).unwrap();
    let out = store.propose(&d, &denied).unwrap();
    assert_eq!(out.len(), 1);
    assert_eq!(
        out[0].origin,
        hedwig::evolve::suggestions::TickOrigin::DenyBlind
    );
    assert_eq!(out[0].kind, SuggestionKind::Grant); // 仍 Grant（交用户/Agent 决定）

    // 同键不在 denied 集合 → Overrun
    let mut store2 = SuggestionStore::open(temp_store_path()).unwrap();
    let out2 = store2.propose(&d, &BTreeSet::new()).unwrap();
    assert_eq!(
        out2[0].origin,
        hedwig::evolve::suggestions::TickOrigin::Overrun
    );

    // 落盘往返保留 origin
    let path = temp_store_path();
    let mut store3 = SuggestionStore::open(&path).unwrap();
    store3.propose(&d, &denied).unwrap();
    let reopened = SuggestionStore::open(&path).unwrap();
    assert_eq!(
        reopened.pending().unwrap()[0].origin,
        hedwig::evolve::suggestions::TickOrigin::DenyBlind
    );
}

#[test]
fn evolve_suggestion_kinds_two() {
    // Grant / Deny 两型：普通越界 → Grant；危险面（基线 exec）→ Deny
    let grant = card("g.example.com", 443, EvidenceKind::Observed);
    let deny = exec_card("/bin/bash", EvidenceKind::Observed); // ∈ BASELINE_EXEC_DENY
    let observed = vec![grant.clone(), deny.clone()];
    let violations = bulk_violations(&observed);
    let d = diff_with(violations, observed);
    let mut store = SuggestionStore::open(temp_store_path()).unwrap();
    let out = store.propose(&d, &BTreeSet::new()).unwrap();
    assert_eq!(out.len(), 2);
    // 建议按 id 升序 —— 按卡逐个定位断言型别
    let by_id = |id: &str| {
        out.iter()
            .find(|s| s.capability.id().as_str() == id)
            .unwrap()
    };
    assert_eq!(by_id(grant.id().as_str()).kind, SuggestionKind::Grant);
    assert_eq!(by_id(deny.id().as_str()).kind, SuggestionKind::Deny); // 基线 exec → Deny
}

// ---------------------------------------------------------------------------
// 状态机（§3.2）+ 同键去重（§3.3）
// ---------------------------------------------------------------------------

#[test]
fn evolve_state_machine_illegal_transition_err() {
    let cap = card("x.example.com", 443, EvidenceKind::Observed);
    let d = diff_with(
        bulk_violations(std::slice::from_ref(&cap)),
        vec![cap.clone()],
    );
    let path = temp_store_path();
    let mut store = SuggestionStore::open(&path).unwrap();
    store.propose(&d, &BTreeSet::new()).unwrap();
    let confirmed = store.confirm(cap.id()).unwrap();
    assert_eq!(confirmed.id(), cap.id());
    assert!(matches!(
        store.confirm(cap.id()),
        Err(StoreError::AlreadyResolved(_))
    ));
    assert!(matches!(
        store.confirm(cap.id()),
        Err(StoreError::AlreadyResolved(_))
    ));
    assert!(matches!(
        store.reject(cap.id()),
        Err(StoreError::AlreadyResolved(_))
    ));
    // 未知键
    let other = card("y.example.com", 80, EvidenceKind::Observed);
    assert!(matches!(
        store.confirm(other.id()),
        Err(StoreError::UnknownSuggestion(_))
    ));
}

#[test]
fn evolve_same_key_not_repeated() {
    let cap = card("r.example.com", 443, EvidenceKind::Observed);
    let d = diff_with(
        bulk_violations(std::slice::from_ref(&cap)),
        vec![cap.clone()],
    );
    let path = temp_store_path();
    let mut store = SuggestionStore::open(&path).unwrap();

    // Rejected 留痕：再次 propose 同键 → 不再建议
    store.propose(&d, &BTreeSet::new()).unwrap();
    store.reject(cap.id()).unwrap();
    let again = store.propose(&d, &BTreeSet::new()).unwrap();
    assert!(again.is_empty());
    assert!(store.pending().unwrap().is_empty());
    assert!(matches!(
        store.confirm(cap.id()),
        Err(StoreError::AlreadyResolved(_))
    ));

    // Confirmed：propose 同键 → 不再建议
    let cap2 = card("s.example.com", 80, EvidenceKind::Observed);
    let d2 = diff_with(
        bulk_violations(std::slice::from_ref(&cap2)),
        vec![cap2.clone()],
    );
    store.propose(&d2, &BTreeSet::new()).unwrap();
    store.confirm(cap2.id()).unwrap();
    let again2 = store.propose(&d2, &BTreeSet::new()).unwrap();
    assert!(again2.is_empty());

    // Pending 覆盖：同键再次 propose 用最新观测覆盖（仍一条）
    let cap3 = card("t.example.com", 8080, EvidenceKind::Observed);
    let d3 = diff_with(
        bulk_violations(std::slice::from_ref(&cap3)),
        vec![cap3.clone()],
    );
    let out = store.propose(&d3, &BTreeSet::new()).unwrap();
    assert_eq!(out.len(), 1);
    let out2 = store.propose(&d3, &BTreeSet::new()).unwrap();
    assert_eq!(out2.len(), 1);
    assert_eq!(store.pending().unwrap().len(), 1);
}

// ---------------------------------------------------------------------------
// 确认生效（§3.4）
// ---------------------------------------------------------------------------

#[test]
fn evolve_confirm_returns_observed_capability() {
    let cap = card("c.example.com", 443, EvidenceKind::Observed);
    let d = diff_with(
        bulk_violations(std::slice::from_ref(&cap)),
        vec![cap.clone()],
    );
    let mut store = SuggestionStore::open(temp_store_path()).unwrap();
    store.propose(&d, &BTreeSet::new()).unwrap();
    let confirmed = store.confirm(cap.id()).unwrap();
    // 返回卡带 Observed 证据（Grant 生效机制：观测证据随卡走）
    assert!(confirmed
        .lineage()
        .iter()
        .any(|e| e.kind() == EvidenceKind::Observed));
}

#[test]
fn evolve_confirm_effective_next_compile() {
    // 端到端语义：确认后，返回卡进下一轮编译 →
    // 静态面占位合并后归入 authorized（授权生效）
    let cap = card("eff.example.com", 443, EvidenceKind::Observed);
    let d = diff_with(
        bulk_violations(std::slice::from_ref(&cap)),
        vec![cap.clone()],
    );
    let path = temp_store_path();
    let mut store = SuggestionStore::open(&path).unwrap();
    store.propose(&d, &BTreeSet::new()).unwrap();
    let confirmed = store.confirm(cap.id()).unwrap();

    // 下一轮：观测卡（observed）+ 静态面占位（同键静态卡）→ C0 合并证据 → 交集 authorized
    let observed_card = confirmed
        .with_lineage(vec![Evidence::new(EvidenceKind::Observed, "log:1").unwrap()])
        .unwrap();
    let static_card = confirmed
        .with_lineage(vec![
            Evidence::new(EvidenceKind::Static, "code.py:1").unwrap()
        ])
        .unwrap();
    let exp = hedwig::compile::expand::expand(&[observed_card, static_card]);
    let q = hedwig::compile::intersect::intersect(&exp.items);
    assert_eq!(q.authorized.len(), 1);
    assert_eq!(q.authorized[0].id(), cap.id());
    assert!(q.observed_only.is_empty());
}

// ---------------------------------------------------------------------------
// pending() 与持久化（§3.3 / §3.5）
// ---------------------------------------------------------------------------

#[test]
fn evolve_pending_sorted_and_pending_only() {
    let caps = vec![
        card("z.example.com", 1, EvidenceKind::Observed),
        card("a.example.com", 2, EvidenceKind::Observed),
        card("m.example.com", 3, EvidenceKind::Observed),
    ];
    let d = diff_with(bulk_violations(&caps), caps.clone());
    let mut store = SuggestionStore::open(temp_store_path()).unwrap();
    store.propose(&d, &BTreeSet::new()).unwrap();
    store.confirm(caps[0].id()).unwrap();

    let pending = store.pending().unwrap();
    assert_eq!(pending.len(), 2);
    assert!(pending
        .iter()
        .all(|s| s.status == SuggestionStatus::Pending));
    let ids: Vec<String> = pending
        .iter()
        .map(|s| s.capability.id().as_str().to_string())
        .collect();
    let mut sorted = ids.clone();
    sorted.sort();
    assert_eq!(ids, sorted);
}

#[test]
fn evolve_store_roundtrip() {
    let caps = vec![
        card("r1.example.com", 443, EvidenceKind::Observed),
        card("r2.example.com", 80, EvidenceKind::Observed),
    ];
    let d = diff_with(bulk_violations(&caps), caps.clone());
    let path = temp_store_path();
    {
        let mut store = SuggestionStore::open(&path).unwrap();
        store.propose(&d, &BTreeSet::new()).unwrap();
    }
    // 重新打开：pending() 与落盘前一致（含建议内容）
    let store2 = SuggestionStore::open(&path).unwrap();
    assert_eq!(store2.pending().unwrap().len(), 2);
    assert_eq!(store2.pending().unwrap()[0].capability.id(), caps[0].id());
    assert_eq!(store2.pending().unwrap()[0].kind, SuggestionKind::Grant);
    assert_eq!(store2.pending().unwrap()[1].capability.lineage().len(), 1);
}

#[test]
fn evolve_corrupt_store_is_err() {
    for bad in [
        "这不是 JSON",
        "{\"seq\":1}",
        "{\"seq\":\"x\",\"s_type\":\"grant\",\"status\":\"pending\",\"capability\":[],\"evidence\":[]}",
    ] {
        let path = temp_store_path();
        std::fs::write(&path, bad).unwrap();
        let r = SuggestionStore::open(&path);
        assert!(matches!(r, Err(StoreError::Corrupt(_))), "疑难输入: {bad}");
    }
}

#[test]
fn evolve_deterministic() {
    let caps = vec![
        card("d1.example.com", 443, EvidenceKind::Observed),
        card("d2.example.com", 80, EvidenceKind::Observed),
    ];
    let d = diff_with(bulk_violations(&caps), caps.clone());

    let mut s1 = SuggestionStore::open(temp_store_path()).unwrap();
    let mut s2 = SuggestionStore::open(temp_store_path()).unwrap();
    let o1 = s1.propose(&d, &BTreeSet::new()).unwrap();
    let o2 = s2.propose(&d, &BTreeSet::new()).unwrap();
    assert_eq!(o1, o2);
    assert_eq!(s1.pending().unwrap(), s2.pending().unwrap());
}

#[test]
fn imports_legacy_once_and_shares_terminal_status_between_connections() {
    let path = temp_store_path();
    let legacy = r#"{"seq":1,"s_type":"grant","status":"pending","capability":["net","endpoint","","a.example.com","443","tcp","","connect","exact","allow"],"evidence":[{"kind":"observed","loc":"log:1"}]}
{"seq":2,"s_type":"grant","status":"confirmed","origin":"deny_blind","capability":["net","endpoint","","b.example.com","443","tcp","","connect","exact","allow"],"evidence":[{"kind":"observed","loc":"log:2"}]}
{"seq":3,"s_type":"grant","status":"rejected","capability":["net","endpoint","","c.example.com","443","tcp","","connect","exact","allow"],"evidence":[{"kind":"observed","loc":"log:3"}]}
"#;
    std::fs::write(&path, format!("{legacy}broken")).unwrap();
    assert!(matches!(
        SuggestionStore::open(&path),
        Err(StoreError::Corrupt(_))
    ));
    std::fs::write(&path, legacy).unwrap();

    let mut first = SuggestionStore::open(&path).unwrap();
    let db = SuggestionStore::database_path(std::path::Path::new(&path));
    let mut second = SuggestionStore::open(&db).unwrap();
    let pending = first.pending().unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(
        pending[0].origin,
        hedwig::evolve::suggestions::TickOrigin::Overrun
    );
    second.confirm(pending[0].capability.id()).unwrap();
    assert!(first.pending().unwrap().is_empty());

    let caps = ["a.example.com", "b.example.com", "c.example.com"]
        .map(|host| card(host, 443, EvidenceKind::Observed))
        .to_vec();
    assert!(first
        .propose(&diff_with(bulk_violations(&caps), caps), &BTreeSet::new())
        .unwrap()
        .is_empty());
    assert!(SuggestionStore::open(&path)
        .unwrap()
        .pending()
        .unwrap()
        .is_empty());
    assert_eq!(std::fs::read_to_string(path).unwrap(), legacy);
}

#[test]
fn propose_empty_diff_is_ok() {
    let d = diff_with(Vec::new(), Vec::new());
    let mut store = SuggestionStore::open(temp_store_path()).unwrap();
    let out = store.propose(&d, &BTreeSet::new()).unwrap();
    assert!(out.is_empty());
    assert!(store.pending().unwrap().is_empty());
}
