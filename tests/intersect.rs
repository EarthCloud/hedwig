//! intersect 模块测试：四桶分桶口径。
//! 跑法：`cargo test --test intersect`

use hedwig::compile::intersect::{intersect, Quadrant};
use hedwig::ir::{Capability, Domain, Evidence, EvidenceKind, Mode, Object, ObjectKind, Op, Scope};

fn ev(kind: EvidenceKind, loc: &str) -> Evidence {
    Evidence::new(kind, loc).unwrap()
}

fn card(mode: Mode, kinds: &[(EvidenceKind, &str)]) -> Capability {
    let lineage = kinds.iter().map(|(k, l)| ev(*k, l)).collect();
    Capability::single(
        Domain::Fs,
        Object::at_path(ObjectKind::File, "/f").unwrap(),
        Op::Read,
        Scope::Exact,
        mode,
        lineage,
    )
    .unwrap()
}

#[test]
fn static_only_buckets_to_authorized() {
    // 静态推断卡即授权面（不要求双证据）
    let q = intersect(&[card(Mode::Allow, &[(EvidenceKind::Static, "s")])]);
    assert_eq!(q.authorized.len(), 1);
    assert!(q.observed_only.is_empty() && q.denials.is_empty());
}

#[test]
fn intent_only_buckets_to_authorized() {
    // 声明面（toolcall）同样直接授权
    let q = intersect(&[card(Mode::Allow, &[(EvidenceKind::Intent, "i")])]);
    assert_eq!(q.authorized.len(), 1);
    assert!(q.observed_only.is_empty());
}

#[test]
fn intent_and_static_buckets_to_authorized() {
    let q = intersect(&[card(
        Mode::Allow,
        &[(EvidenceKind::Intent, "i"), (EvidenceKind::Static, "s")],
    )]);
    assert_eq!(q.authorized.len(), 1);
    assert!(q.observed_only.is_empty());
}

#[test]
fn observed_only_buckets_to_observed_only() {
    // 仅观测 → 越界候选（Observe 闭环保留）
    let q = intersect(&[card(Mode::Allow, &[(EvidenceKind::Observed, "o")])]);
    assert_eq!(q.observed_only.len(), 1);
    assert!(q.authorized.is_empty());
}

#[test]
fn static_and_observed_buckets_to_authorized() {
    // 含静态主张 → 授权（观测证据随卡走，不降桶）
    let q = intersect(&[card(
        Mode::Allow,
        &[(EvidenceKind::Static, "s"), (EvidenceKind::Observed, "o")],
    )]);
    assert_eq!(q.authorized.len(), 1);
    assert!(q.observed_only.is_empty());
}

#[test]
fn intent_and_observed_buckets_to_authorized() {
    let q = intersect(&[card(
        Mode::Allow,
        &[(EvidenceKind::Intent, "i"), (EvidenceKind::Observed, "o")],
    )]);
    assert_eq!(q.authorized.len(), 1);
}

#[test]
fn deny_mode_buckets_to_denials_regardless_of_evidence() {
    for kinds in [
        vec![(EvidenceKind::Intent, "i")],
        vec![(EvidenceKind::Static, "s")],
        vec![(EvidenceKind::Intent, "i"), (EvidenceKind::Observed, "o")],
    ] {
        let q = intersect(&[card(Mode::Deny, &kinds)]);
        assert_eq!(q.denials.len(), 1);
    }
}

#[test]
fn audit_mode_does_not_generate_rules() {
    let q = intersect(&[card(Mode::Audit, &[(EvidenceKind::Intent, "i")])]);
    assert_eq!(q, Default::default());
}

#[test]
fn buckets_partition_non_audit_input() {
    // 输入卡 id 互异（划分不变量前提），路径各不同
    let caps = [
        card(
            Mode::Allow,
            &[(EvidenceKind::Intent, "i1"), (EvidenceKind::Static, "s1")],
        ),
        card(Mode::Allow, &[(EvidenceKind::Static, "s2")]),
        card(Mode::Allow, &[(EvidenceKind::Observed, "o3")]),
        card(Mode::Allow, &[(EvidenceKind::Intent, "i4")]),
        card(Mode::Deny, &[(EvidenceKind::Static, "d5")]),
        card(Mode::Audit, &[(EvidenceKind::Intent, "a6")]),
    ];
    let caps: Vec<Capability> = caps
        .iter()
        .enumerate()
        .map(|(i, orig)| {
            let obj = Object::at_path(ObjectKind::File, format!("/f{i}")).unwrap();
            Capability::new(
                orig.domain(),
                obj,
                orig.ops().to_vec(),
                orig.scope(),
                orig.mode(),
                orig.lineage().to_vec(),
            )
            .unwrap()
        })
        .collect();
    // 确认 id 互异
    let mut uniq: Vec<String> = caps.iter().map(|c| c.id().as_str().to_string()).collect();
    uniq.sort();
    uniq.dedup();
    assert_eq!(uniq.len(), caps.len());

    let q = intersect(&caps);
    let total = q.authorized.len() + q.observed_only.len() + q.denials.len();
    assert_eq!(
        total,
        caps.iter().filter(|c| c.mode() != Mode::Audit).count()
    );
    // id 不跨桶重复
    let mut ids: Vec<String> = Vec::new();
    for c in q
        .authorized
        .iter()
        .chain(q.observed_only.iter())
        .chain(q.denials.iter())
    {
        ids.push(c.id().as_str().to_string());
    }
    let n = ids.len();
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), n);
}

#[test]
fn intersect_does_not_modify_capabilities() {
    let caps = [card(Mode::Allow, &[(EvidenceKind::Static, "s")])];
    let q = intersect(&caps);
    assert_eq!(q.authorized[0], caps[0]);
}

#[test]
fn intersect_is_deterministic() {
    // id 互异（真实管线中同 id 已在 C0 去重；此处验证桶内排序确定性）
    let caps = [
        card(Mode::Allow, &[(EvidenceKind::Static, "s1")]),
        card(Mode::Allow, &[(EvidenceKind::Intent, "i2")]),
    ];
    let caps: Vec<Capability> = caps
        .iter()
        .enumerate()
        .map(|(i, orig)| {
            let obj = Object::at_path(ObjectKind::File, format!("/f{i}")).unwrap();
            Capability::new(
                orig.domain(),
                obj,
                orig.ops().to_vec(),
                orig.scope(),
                orig.mode(),
                orig.lineage().to_vec(),
            )
            .unwrap()
        })
        .collect();
    let a = intersect(&caps);
    let b = intersect(&caps);
    assert_eq!(a, b);
    assert_eq!(
        intersect(&caps),
        intersect(&[caps[1].clone(), caps[0].clone()])
    );
}

#[test]
fn authorized_cards_carry_claim_evidence() {
    // 授权卡必有主张证据（Static 或 Intent）；仅 Observed 不在此桶
    let caps = [
        card(
            Mode::Allow,
            &[(EvidenceKind::Intent, "i1"), (EvidenceKind::Static, "s1")],
        ),
        card(
            Mode::Allow,
            &[(EvidenceKind::Static, "s2"), (EvidenceKind::Observed, "o2")],
        ),
    ];
    let q = intersect(&caps);
    assert_eq!(q.authorized.len(), 2);
    for c in &q.authorized {
        let kinds: Vec<EvidenceKind> = c.lineage().iter().map(|e| e.kind()).collect();
        assert!(kinds.contains(&EvidenceKind::Intent) || kinds.contains(&EvidenceKind::Static));
    }
}

#[test]
fn empty_input_all_empty() {
    let q = intersect(&[]);
    assert_eq!(q, Quadrant::default());
}
