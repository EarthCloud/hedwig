//! 处理授权和拒绝重叠的能力。执行和系统调用冲突默认中止编译，也可显式选择拒绝优先。
//! 文件授权与拒绝冲突时始终移除授权并记录警告。声明允许熔断系统调用始终是编译错误。

use crate::compile::expand::{object_path_compatible, port_compatible, protocol_compatible};
use crate::compile::intersect::Quadrant;
use crate::diagnostics::{CompileError, CompileErrorKind, Warning, WarningKind};
use crate::ir::{Capability, Domain, ObjectKind, Op};
use crate::policy::MELTDOWN_SYSCALLS;

/// 发生执行或系统调用冲突时使用的策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictPolicy {
    Strict,
    DenyWins,
}

/// 检查后的授权集、可投影拒绝集和诊断。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ConflictOutcome {
    pub errors: Vec<CompileError>,
    pub warnings: Vec<Warning>,
    pub authorized: Vec<Capability>,
    pub denials: Vec<Capability>,
}

/// 收集冲突诊断。调用方根据 `errors` 决定是否继续编译。
pub fn check(q: &Quadrant, policy: ConflictPolicy) -> ConflictOutcome {
    let mut errors = Vec::new();
    let mut warnings = Vec::new();

    // 拒绝优先也不能覆盖熔断基线。
    let mut authorized: Vec<Capability> = q
        .authorized
        .iter()
        .filter(|cap| {
            if is_meltdown_allow(cap) {
                errors.push(CompileError {
                    kind: CompileErrorKind::MeltdownGrant,
                    capability: cap.id().clone(),
                    detail: format!("熔断档 syscall 不可谈判: {}", cap.object().syscall()),
                });
                false
            } else {
                true
            }
        })
        .cloned()
        .collect();

    authorized.retain(|a| {
        let mut keep = true;
        for d in &q.denials {
            if !conflicts(a, d) {
                continue;
            }
            keep = false;
            match (a.domain(), policy) {
                (Domain::Proc | Domain::Sys, ConflictPolicy::Strict) => {
                    errors.push(CompileError {
                        kind: CompileErrorKind::AllowDenyConflict,
                        capability: a.id().clone(),
                        detail: format!("与 deny 冲突: {}（维度: {}", d.id(), dims_hint(a, d)),
                    });
                }
                (Domain::Proc | Domain::Sys, ConflictPolicy::DenyWins) => {
                    warnings.push(Warning::new(
                        WarningKind::Conflict,
                        Some(a.id().clone()),
                        format!("DenyWins 剔除 allow: 与 deny {} 冲突", d.id()),
                    ));
                }
                (Domain::Fs, _) => {
                    warnings.push(Warning::new(
                        WarningKind::Conflict,
                        Some(a.id().clone()),
                        format!("fs 面听禁止: 与 deny {} 冲突，不产出该规则", d.id()),
                    ));
                }
                (_, _) => {}
            }
        }
        keep
    });

    // 执行器只接收程序执行和系统调用的显式拒绝。文件拒绝在上面用于收紧授权。
    let mut denials: Vec<Capability> = q
        .denials
        .iter()
        .filter(|d| matches!(d.domain(), Domain::Proc | Domain::Sys))
        .cloned()
        .collect();

    authorized.sort_by(|a, b| a.id().as_str().cmp(b.id().as_str()));
    denials.sort_by(|a, b| a.id().as_str().cmp(b.id().as_str()));
    errors.sort_by(|a, b| {
        (a.capability.as_str(), &a.detail).cmp(&(b.capability.as_str(), &b.detail))
    });
    warnings.sort_by(|a, b| {
        (
            a.kind.as_str(),
            a.capability
                .as_ref()
                .map(|c| c.as_str().to_string())
                .unwrap_or_default(),
            &a.detail,
        )
            .cmp(&(
                b.kind.as_str(),
                b.capability
                    .as_ref()
                    .map(|c| c.as_str().to_string())
                    .unwrap_or_default(),
                &b.detail,
            ))
    });

    ConflictOutcome {
        errors,
        warnings,
        authorized,
        denials,
    }
}

/// 这里只比较同域、同类且操作重叠的能力，再检查路径和端点范围。
fn conflicts(a: &Capability, d: &Capability) -> bool {
    if a.domain() != d.domain() || a.object().kind() != d.object().kind() {
        return false;
    }
    if !ops_overlap(a, d) {
        return false;
    }
    object_path_compatible(a, d)
        && port_compatible(a.object().port(), d.object().port())
        && protocol_compatible(a.object().protocol(), d.object().protocol())
}

fn ops_overlap(a: &Capability, d: &Capability) -> bool {
    a.ops().iter().any(|op| d.ops().contains(op))
}

fn dims_hint(a: &Capability, d: &Capability) -> String {
    let mut dims = Vec::new();
    if a.scope() != d.scope() {
        dims.push("scope");
    }
    if a.object().port() != d.object().port() {
        dims.push("port");
    }
    if a.object().protocol() != d.object().protocol() {
        dims.push("protocol");
    }
    if a.object().path() != d.object().path() || a.object().host() != d.object().host() {
        dims.push("path");
    }
    if dims.is_empty() {
        "同键".to_string()
    } else {
        dims.join(",")
    }
}

fn is_meltdown_allow(cap: &Capability) -> bool {
    cap.mode() == crate::ir::Mode::Allow
        && cap.domain() == Domain::Sys
        && cap.ops().contains(&Op::Use)
        && cap.object().kind() == ObjectKind::Syscall
        && MELTDOWN_SYSCALLS.contains(&cap.object().syscall())
}
