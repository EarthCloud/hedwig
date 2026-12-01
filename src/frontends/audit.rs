//! 将执行器日志转换为观测能力。解析与运行时对账共用，以便生成一致的能力 ID。

use super::{FrontendError, FrontendOutcome};
use crate::diagnostics::{Warning, WarningKind};
use crate::ir::Capability;
use crate::normalize::Normalizer;
use crate::observe::parser::{parse_audit, to_capability};

pub struct AuditFrontend {
    normalizer: Normalizer,
}

impl AuditFrontend {
    pub fn new(normalizer: Normalizer) -> Self {
        Self { normalizer }
    }

    pub fn ingest(&self, raw: &str) -> Result<FrontendOutcome, FrontendError> {
        let mut items: Vec<Capability> = Vec::new();
        let mut warnings = Vec::new();
        for (idx, line) in raw.lines().enumerate() {
            let line_no = idx + 1;
            let rec = match parse_audit(line) {
                Ok(r) => r,
                Err(e) => {
                    // 普通日志可以跳过。带审计标记的坏记录会使观测不完整。
                    if line.contains("[SBX-NET]") {
                        return Err(FrontendError::Unparsable {
                            line: line_no,
                            detail: format!("审计行解析失败: {e}"),
                        });
                    }
                    continue;
                }
            };
            use crate::observe::parser::ParseError;
            match to_capability(&rec, &self.normalizer) {
                Ok(cap) => items.push(cap),
                Err(ParseError::Normalize(n)) => {
                    return Err(FrontendError::Normalize(n));
                }
                Err(other) => {
                    return Err(FrontendError::Unparsable {
                        line: line_no,
                        detail: other.to_string(),
                    });
                }
            }
        }
        if items.is_empty() {
            warnings.push(Warning::new(
                WarningKind::BlindSpot,
                None,
                "审计日志无观测行：未产出任何观测能力",
            ));
        }
        Ok(FrontendOutcome {
            items,
            warnings,
            misses: Vec::new(),
        })
    }
}
