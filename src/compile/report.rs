//! 编译诊断与运行时对账共用的报告，支持 JSON 和终端文本。

use crate::diagnostics::{CompileError, Violation, Warning};
use crate::frontends::SymbolMiss;
use crate::ir::{Capability, CapabilityId, Domain};
use std::fmt;

/// 授权总数及对账后统计的使用情况。
#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Serialize)]
pub struct Tightness {
    pub authorized: usize,
    pub used: usize,
    pub never_used: usize,
}

/// 权限域内的授权与观测覆盖情况。
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub enum Coverage {
    Full,
    Partial,
    None,
}

impl Coverage {
    pub fn as_mark(self) -> &'static str {
        match self {
            Coverage::Full => "●",
            Coverage::Partial => "◐",
            Coverage::None => "○",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct CoverageRow {
    pub domain: Domain,
    pub state: Coverage,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CompileReport {
    pub errors: Vec<CompileError>,
    pub violations: Vec<Violation>,
    pub warnings: Vec<Warning>,
    pub authorized: Vec<Capability>,
    pub observed_only: Vec<Capability>,
    pub tightness: Tightness,
    pub coverage: Vec<CoverageRow>,
    /// 前端发现但语义目录未收录的符号。
    pub manifest_misses: Vec<SymbolMiss>,
}

#[derive(serde::Serialize)]
struct ReportJson<'a> {
    errors: &'a [CompileError],
    violations: &'a [Violation],
    warnings: &'a [Warning],
    authorized: Vec<&'a CapabilityId>,
    observed_only: Vec<&'a CapabilityId>,
    tightness: &'a Tightness,
    coverage: &'a [CoverageRow],
    manifest_audit: ManifestAudit,
    manifest_misses: &'a [SymbolMiss],
}

#[derive(serde::Serialize)]
struct ManifestAudit {
    misses: usize,
}

impl CompileReport {
    /// 生成机器可读的 JSON，保持字段顺序稳定。
    pub fn to_json(&self) -> serde_json::Result<String> {
        crate::json::pretty(&ReportJson {
            errors: &self.errors,
            violations: &self.violations,
            warnings: &self.warnings,
            authorized: self.authorized.iter().map(Capability::id).collect(),
            observed_only: self.observed_only.iter().map(Capability::id).collect(),
            tightness: &self.tightness,
            coverage: &self.coverage,
            manifest_audit: ManifestAudit {
                misses: self.manifest_misses.len(),
            },
            manifest_misses: &self.manifest_misses,
        })
    }

    /// 生成供命令行显示的摘要。
    pub fn to_human(&self) -> String {
        let mut out = String::new();
        out.push_str("== 编译报告 ==\n");
        if !self.errors.is_empty() {
            out.push_str("【错误】\n");
            for e in &self.errors {
                out.push_str(&format!(
                    "  - {:?} @ {}: {}\n",
                    e.kind, e.capability, e.detail
                ));
            }
        }
        if !self.violations.is_empty() {
            out.push_str("【违规】\n");
            for v in &self.violations {
                out.push_str(&format!("  - {:?} @ {}\n", v.reason, v.capability));
            }
        }
        if !self.warnings.is_empty() {
            out.push_str("【警告】\n");
            for w in &self.warnings {
                out.push_str(&format!("  - [{}] {}\n", w.kind, w.detail));
            }
        }
        out.push_str(&format!(
            "【授权 {} 项 / 使用 {} 项 / 从未执行 {} 项】\n",
            self.tightness.authorized, self.tightness.used, self.tightness.never_used
        ));
        if !self.coverage.is_empty() {
            out.push_str("【覆盖度】");
            for c in &self.coverage {
                out.push_str(&format!(" {} {} ", c.state.as_mark(), c.domain.as_str()));
            }
            out.push('\n');
        }
        if !self.manifest_misses.is_empty() {
            out.push_str(&format!(
                "【manifest 未命中 {} 项】\n",
                self.manifest_misses.len()
            ));
            for m in &self.manifest_misses {
                out.push_str(&format!(
                    "  - [{}] {} @ {}\n",
                    m.kind.as_str(),
                    m.symbol,
                    m.loc
                ));
            }
        }
        out
    }
}

impl fmt::Display for Coverage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_mark())
    }
}
