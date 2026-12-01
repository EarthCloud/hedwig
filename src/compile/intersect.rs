//! 按处置模式和证据来源对能力分组。
//! 静态证据和意图声明均可进入授权候选。单纯运行时观测留给对账。

use crate::ir::{Capability, EvidenceKind, Mode};

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Quadrant {
    /// 带静态证据或意图证据的允许能力。
    pub authorized: Vec<Capability>,
    /// 仅有观测证据的允许能力，供后续对账。
    pub observed_only: Vec<Capability>,
    pub denials: Vec<Capability>,
}

/// 分别收集允许和拒绝。审计能力跳过规则生成。
pub fn intersect(items: &[Capability]) -> Quadrant {
    let mut q: Quadrant = Quadrant::default();
    for cap in items {
        match cap.mode() {
            Mode::Deny => q.denials.push(cap.clone()),
            Mode::Audit => {}
            Mode::Allow => {
                if has_claim(cap) {
                    q.authorized.push(cap.clone());
                } else {
                    q.observed_only.push(cap.clone());
                }
            }
        }
    }
    q.authorized
        .sort_by(|a, b| a.id().as_str().cmp(b.id().as_str()));
    q.observed_only
        .sort_by(|a, b| a.id().as_str().cmp(b.id().as_str()));
    q.denials
        .sort_by(|a, b| a.id().as_str().cmp(b.id().as_str()));
    q
}

fn has_claim(cap: &Capability) -> bool {
    cap.lineage()
        .iter()
        .any(|e| matches!(e.kind(), EvidenceKind::Static | EvidenceKind::Intent))
}
