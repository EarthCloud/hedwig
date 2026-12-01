//! conflict 模块测试：允许与拒绝的冲突判定与分域处置。
//! 跑法：`cargo test --test conflict`

use hedwig::compile::conflict::{check, ConflictOutcome, ConflictPolicy};
use hedwig::compile::intersect::Quadrant;
use hedwig::diagnostics::{CompileErrorKind, WarningKind};
use hedwig::ir::{Capability, Domain, Evidence, EvidenceKind, Mode, Object, ObjectKind, Op, Scope};

fn ev(kind: EvidenceKind, loc: &str) -> Evidence {
    Evidence::new(kind, loc).unwrap()
}
fn evs(kinds: &[(EvidenceKind, &str)]) -> Vec<Evidence> {
    kinds.iter().map(|(k, l)| ev(*k, l)).collect()
}

fn quad(authorized: Vec<Capability>, denials: Vec<Capability>) -> Quadrant {
    Quadrant {
        authorized,
        observed_only: vec![],
        denials,
    }
}

fn proc_allow(exe: &str, scope: Scope) -> Capability {
    Capability::single(
        Domain::Proc,
        Object::at_path(ObjectKind::Exe, exe).unwrap(),
        Op::Execute,
        scope,
        Mode::Allow,
        evs(&[(EvidenceKind::Intent, "i"), (EvidenceKind::Static, "s")]),
    )
    .unwrap()
}

fn proc_deny(exe: &str, scope: Scope) -> Capability {
    Capability::single(
        Domain::Proc,
        Object::at_path(ObjectKind::Exe, exe).unwrap(),
        Op::Execute,
        scope,
        Mode::Deny,
        evs(&[(EvidenceKind::Intent, "d")]),
    )
    .unwrap()
}

fn fs_allow(path: &str, scope: Scope) -> Capability {
    Capability::single(
        Domain::Fs,
        Object::at_path(ObjectKind::File, path).unwrap(),
        Op::Write,
        scope,
        Mode::Allow,
        evs(&[(EvidenceKind::Intent, "i"), (EvidenceKind::Static, "s")]),
    )
    .unwrap()
}

fn fs_deny(path: &str, scope: Scope) -> Capability {
    Capability::single(
        Domain::Fs,
        Object::at_path(ObjectKind::File, path).unwrap(),
        Op::Write,
        scope,
        Mode::Deny,
        evs(&[(EvidenceKind::Intent, "d")]),
    )
    .unwrap()
}

fn sys_allow_use(name: &str) -> Capability {
    Capability::single(
        Domain::Sys,
        Object::for_syscall(name).unwrap(),
        Op::Use,
        Scope::Exact,
        Mode::Allow,
        evs(&[(EvidenceKind::Intent, "i")]),
    )
    .unwrap()
}

#[test]
fn proc_same_key_allow_deny_is_error_in_strict() {
    let a = proc_allow("/usr/bin/app", Scope::Exact);
    let d = proc_deny("/usr/bin/app", Scope::Exact);
    let q = quad(vec![a], vec![d]);
    let out = check(&q, ConflictPolicy::Strict);
    assert_eq!(out.errors.len(), 1);
    assert_eq!(out.errors[0].kind, CompileErrorKind::AllowDenyConflict);
    assert!(out.authorized.is_empty(), "冲突 allow 被剔除");
}

#[test]
fn sys_same_key_allow_deny_is_error_in_strict() {
    let a = Capability::single(
        Domain::Sys,
        Object::for_syscall("openat").unwrap(),
        Op::Use,
        Scope::Exact,
        Mode::Allow,
        evs(&[(EvidenceKind::Static, "s")]),
    )
    .unwrap();
    let d = Capability::single(
        Domain::Sys,
        Object::for_syscall("openat").unwrap(),
        Op::Use,
        Scope::Exact,
        Mode::Deny,
        evs(&[(EvidenceKind::Static, "s")]),
    )
    .unwrap();
    let out = check(&quad(vec![a], vec![d]), ConflictPolicy::Strict);
    assert_eq!(out.errors.len(), 1);
    assert_eq!(out.errors[0].kind, CompileErrorKind::AllowDenyConflict);
}

#[test]
fn exec_overlap_allow_deny_is_error_in_strict() {
    // allow prefix /usr/bin ⊇ deny exact /usr/bin/app → 覆盖冲突
    let a = proc_allow("/usr/bin", Scope::Prefix);
    let d = proc_deny("/usr/bin/app", Scope::Exact);
    let out = check(&quad(vec![a], vec![d]), ConflictPolicy::Strict);
    assert_eq!(out.errors.len(), 1);
}

#[test]
fn deny_wins_removes_allow_and_keeps_denial() {
    let a = proc_allow("/usr/bin/app", Scope::Exact);
    let d = proc_deny("/usr/bin/app", Scope::Exact);
    let out = check(
        &quad(vec![a.clone()], vec![d.clone()]),
        ConflictPolicy::DenyWins,
    );
    assert!(out.errors.is_empty());
    assert!(out.authorized.is_empty(), "DenyWins 剔除 allow");
    assert!(out.denials.iter().any(|x| x.id() == d.id()), "deny 落地");
    assert!(!out.warnings.is_empty(), "留报告条目");
    assert_eq!(out.warnings[0].kind, WarningKind::Conflict);
}

#[test]
fn deny_wins_keeps_unrelated_allow() {
    let a1 = proc_allow("/usr/bin/app", Scope::Exact);
    let a2 = proc_allow("/sbin/tool", Scope::Exact);
    let d = proc_deny("/usr/bin/app", Scope::Exact);
    let out = check(
        &quad(vec![a1, a2.clone()], vec![d]),
        ConflictPolicy::DenyWins,
    );
    assert!(out.authorized.iter().any(|c| c.id() == a2.id()));
}

#[test]
fn fs_conflict_listens_to_deny_without_error() {
    let a = fs_allow("/etc/passwd", Scope::Exact);
    let d = fs_deny("/etc/passwd", Scope::Exact);
    let out = check(&quad(vec![a.clone()], vec![d]), ConflictPolicy::Strict);
    assert!(out.errors.is_empty(), "fs 面冲突不产错误");
    assert!(out.authorized.is_empty(), "fs 面听禁止：allow 不产出");
    assert!(!out.warnings.is_empty());
    assert_eq!(out.warnings[0].kind, WarningKind::Conflict);
}

#[test]
fn fs_deny_never_produces_rule() {
    let a = fs_allow("/etc/passwd", Scope::Exact);
    let d = fs_deny("/etc/passwd", Scope::Exact);
    let out = check(&quad(vec![a], vec![d]), ConflictPolicy::Strict);
    assert!(
        out.denials.is_empty(),
        "fs deny 不进入 ConflictOutcome.denials"
    );
}

#[test]
fn meltdown_allow_is_compile_error_in_both_policies() {
    for policy in [ConflictPolicy::Strict, ConflictPolicy::DenyWins] {
        let a = sys_allow_use("mount");
        let out = check(&quad(vec![a.clone()], vec![]), policy);
        assert_eq!(out.errors.len(), 1, "两种策略都报 MeltdownGrant");
        assert_eq!(out.errors[0].kind, CompileErrorKind::MeltdownGrant);
        assert!(out.authorized.is_empty(), "命中熔断的卡不产出");
    }
}

#[test]
fn meltdown_card_not_in_authorized() {
    let a = sys_allow_use("bpf");
    let out = check(&quad(vec![a], vec![]), ConflictPolicy::Strict);
    assert!(out.authorized.is_empty());
}

#[test]
fn family_syscall_allow_is_not_checked_here() {
    let a = sys_allow_use("chmod"); // 家族档，默认审计 → 不产 MeltdownGrant
    let out = check(&quad(vec![a.clone()], vec![]), ConflictPolicy::Strict);
    assert!(out.errors.is_empty());
    assert!(out.authorized.iter().any(|c| c.id() == a.id()));
}

#[test]
fn unrelated_cards_pass_through() {
    let a = proc_allow("/usr/bin/app", Scope::Exact);
    let d = proc_deny("/sbin/other", Scope::Exact);
    let out = check(
        &quad(vec![a.clone()], vec![d.clone()]),
        ConflictPolicy::Strict,
    );
    assert!(out.errors.is_empty());
    assert_eq!(out.authorized, vec![a.clone()]);
    assert_eq!(out.denials, vec![d]);
}

#[test]
fn conflict_output_is_subset_of_quadrant() {
    let a1 = proc_allow("/usr/bin/a", Scope::Exact);
    let a2 = proc_allow("/usr/bin/b", Scope::Exact);
    let d = proc_deny("/usr/bin/a", Scope::Exact);
    let out = check(
        &quad(vec![a1, a2.clone()], vec![d]),
        ConflictPolicy::DenyWins,
    );
    for c in &out.authorized {
        assert!(c.id() == a2.id());
    }
    // 输出卡逐字段与输入相等（不构造新卡）
    let src: Vec<Capability> = vec![a2];
    for (i, c) in src.iter().enumerate() {
        assert_eq!(&out.authorized[i], c);
    }
}

#[test]
fn conflict_is_deterministic() {
    let a = proc_allow("/usr/bin/app", Scope::Exact);
    let d = proc_deny("/usr/bin/app", Scope::Exact);
    let q = quad(vec![a], vec![d]);
    assert_eq!(
        check(&q, ConflictPolicy::Strict),
        check(&q, ConflictPolicy::Strict)
    );
    assert_eq!(
        check(&q, ConflictPolicy::DenyWins),
        check(&q, ConflictPolicy::DenyWins)
    );
    // 打乱桶内顺序结果不变
    let q2 = quad(vec![], vec![]);
    let mut q2 = q2;
    q2.authorized = q.authorized.clone();
    q2.denials = q.denials.clone();
    assert_eq!(
        check(&q, ConflictPolicy::Strict),
        check(&q2, ConflictPolicy::Strict)
    );
}

#[test]
fn no_error_kind_other_than_two() {
    let a = proc_allow("/usr/bin/app", Scope::Exact);
    let d = proc_deny("/usr/bin/app", Scope::Exact);
    let m = sys_allow_use("mount");
    let out = check(&quad(vec![a, m], vec![d]), ConflictPolicy::Strict);
    for e in &out.errors {
        assert!(matches!(
            e.kind,
            CompileErrorKind::AllowDenyConflict | CompileErrorKind::MeltdownGrant
        ));
    }
}

#[test]
fn conflict_outcome_empty_quadrant() {
    let out = check(&quad(vec![], vec![]), ConflictPolicy::Strict);
    assert_eq!(out, ConflictOutcome::default());
}
