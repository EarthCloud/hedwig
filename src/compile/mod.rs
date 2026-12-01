//! 从能力卡生成规则和报告。信任策略先检查原始能力，再展开通配符、处理冲突并投影。
//! 输入解析和产物写入由调用方负责。

pub mod bootstrap;
pub mod conflict;
pub mod expand;
pub mod intersect;
pub mod project;
pub mod report;

use crate::ir::Capability;
use crate::trust::{self, TrustContext};
use conflict::ConflictPolicy;
use project::{ProjectPolicy, RuleSet};
use report::{CompileReport, Tightness};

pub struct Compilation {
    pub rules: RuleSet,
    pub report: CompileReport,
}

/// 执行完整的能力编译。调用方显式提供信任、冲突和投影策略。
pub fn compile_capabilities(
    items: &[Capability],
    trust: &TrustContext,
    conflict_policy: ConflictPolicy,
    project_policy: &ProjectPolicy,
) -> Result<Compilation, Box<CompileReport>> {
    let trusted = trust::apply(items, trust);
    if !trusted.violations.is_empty() {
        return Err(Box::new(CompileReport {
            violations: trusted.violations,
            ..CompileReport::default()
        }));
    }

    let expanded = expand::expand(&trusted.kept);
    let buckets = intersect::intersect(&expanded.items);
    let checked = conflict::check(&buckets, conflict_policy);
    let mut report = CompileReport {
        errors: checked.errors,
        warnings: expanded.warnings,
        authorized: checked.authorized,
        ..CompileReport::default()
    };
    report.warnings.extend(checked.warnings);
    if !report.errors.is_empty() {
        return Err(Box::new(report));
    }

    let projected = project::project(&report.authorized, &checked.denials, project_policy);
    report.warnings.extend(projected.warnings);
    report.observed_only = buckets.observed_only;
    report.tightness = Tightness {
        authorized: report.authorized.len(),
        ..Tightness::default()
    };
    Ok(Compilation {
        rules: projected.ruleset,
        report,
    })
}
