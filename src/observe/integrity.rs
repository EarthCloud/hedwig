//! 通过稳定的能力 ID 对比观测与授权，记录授权范围外的能力。

use crate::diagnostics::{Violation, ViolationReason};
use crate::ir::Capability;
use std::collections::BTreeSet;

/// 对账结果及生成工单所需的观测能力。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diff {
    pub violations: Vec<Violation>,
    /// 去重后与授权相符的观测数。
    pub ok: usize,
    /// 按能力 ID 排序去重的观测，保留生成工单所需的来源。
    pub observed: Vec<Capability>,
}

/// 按能力 ID 对账。越界以结构化违规返回，供调用方继续生成工单。
pub fn diff(observed: &[Capability], authorized: &[Capability]) -> Diff {
    let auth: BTreeSet<&str> = authorized.iter().map(|c| c.id().as_str()).collect();

    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut violations = Vec::new();
    let mut observed_out = Vec::new();
    let mut ok = 0usize;

    for cap in observed {
        if !seen.insert(cap.id().as_str()) {
            continue; // 同 id 重复行只计一次（去重，§3.2 第 2 条）
        }
        observed_out.push(cap.clone());
        if auth.contains(cap.id().as_str()) {
            ok += 1;
        } else {
            let locs: Vec<String> = cap.lineage().iter().map(|e| e.loc().to_string()).collect();
            violations.push(Violation {
                reason: ViolationReason::Unauthorized,
                capability: cap.id().clone(),
                detail: locs.join("; "),
            });
        }
    }

    observed_out.sort_by(|a, b| a.id().as_str().cmp(b.id().as_str()));
    violations.sort_by(|a, b| a.capability.as_str().cmp(b.capability.as_str()));

    Diff {
        violations,
        ok,
        observed: observed_out,
    }
}
