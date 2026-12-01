//! 从 JSONL 工具调用提取意图能力。工具名和参数的权限含义由语义目录定义。
//! 自由形式命令只记录审计能力和诊断，便于补充声明或运行时观测。

use super::{FrontendError, FrontendOutcome, MissKind, SymbolMiss};
use crate::catalog::{ArgRole, CallRule, Confidence, SemanticCatalog};
use crate::diagnostics::{Warning, WarningKind};
use crate::ir::{
    Capability, Domain, Evidence, EvidenceKind, Mode, Object, ObjectKind, Op, Protocol, Scope,
};
use crate::normalize::Normalizer;

pub struct ToolCallFrontend {
    normalizer: Normalizer,
    catalog: SemanticCatalog,
}

impl ToolCallFrontend {
    pub fn new(normalizer: Normalizer) -> Self {
        Self::with_catalog(normalizer, SemanticCatalog::embedded_toolcall())
    }

    /// 用调用方提供的工具目录解释输入，便于适配不同工具集。
    pub fn with_catalog(normalizer: Normalizer, catalog: SemanticCatalog) -> Self {
        Self {
            normalizer,
            catalog,
        }
    }

    /// 每行解析一个调用。格式或归一化错误会中止，未识别的工具通过诊断报告。
    pub fn ingest(&self, raw: &str) -> Result<FrontendOutcome, FrontendError> {
        let mut outcome = FrontendOutcome::default();

        for (idx, line) in raw.lines().enumerate() {
            let line_no = idx + 1;
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let json: serde_json::Value =
                serde_json::from_str(line).map_err(|e| FrontendError::Unparsable {
                    line: line_no,
                    detail: e.to_string(),
                })?;
            let Some(obj) = json.as_object() else {
                return Err(FrontendError::Unparsable {
                    line: line_no,
                    detail: "顶层必须是对象".into(),
                });
            };
            let Some(tool) = obj.get("tool").and_then(|v| v.as_str()) else {
                return Err(FrontendError::Unparsable {
                    line: line_no,
                    detail: "缺 tool 字段（非字符串）".into(),
                });
            };
            let input = obj.get("input").unwrap_or(&serde_json::Value::Null);

            self.handle(tool, input, line_no, &mut outcome)?;
        }

        if outcome.items.is_empty() && outcome.warnings.is_empty() {
            outcome.warnings.push(Warning::new(
                WarningKind::BlindSpot,
                None,
                "输入为空：未产出任何能力",
            ));
        }
        Ok(outcome)
    }

    fn handle(
        &self,
        tool: &str,
        input: &serde_json::Value,
        line_no: usize,
        outcome: &mut FrontendOutcome,
    ) -> Result<(), FrontendError> {
        if let Some(rule) = self.catalog.match_call(tool) {
            self.call_card(rule, tool, input, line_no, outcome)?;
            return Ok(());
        }
        if let Some(rule) = self.catalog.match_freeform(tool) {
            self.freeform_card(&rule.id, input, line_no, outcome);
            return Ok(());
        }
        outcome.warnings.push(Warning::new(
            WarningKind::BlindSpot,
            None,
            format!("未知工具 {tool:?}：未登记目录条目，请由 Agent/MCP manifest 声明"),
        ));
        outcome.misses.push(SymbolMiss {
            symbol: tool.to_string(),
            loc: format!("toolcall:{line_no}"),
            kind: MissKind::Tool,
        });
        Ok(())
    }

    fn evidence(&self, tool: &str) -> Evidence {
        Evidence::new(EvidenceKind::Intent, format!("tool_use:{tool}")).expect("loc 非空")
    }

    fn call_card(
        &self,
        rule: &CallRule,
        tool: &str,
        input: &serde_json::Value,
        line_no: usize,
        outcome: &mut FrontendOutcome,
    ) -> Result<(), FrontendError> {
        for b in &rule.bindings {
            // JSONL 的参数是具名字段，因此只使用目录中的关键字绑定。
            let raw = b
                .kws
                .iter()
                .find_map(|k| input.get(k).and_then(|v| v.as_str()));
            let Some(raw) = raw else {
                if b.required {
                    // 缺少必需参数意味着调用结构不完整，不能据此推断权限。
                    return Err(FrontendError::Unparsable {
                        line: line_no,
                        detail: format!(
                            "{tool} 缺参数 {}",
                            b.kws.first().map(|s| s.as_str()).unwrap_or("?")
                        ),
                    });
                }
                continue;
            };
            match b.role {
                ArgRole::Path => {
                    let path = self
                        .normalizer
                        .path(raw)
                        .map_err(FrontendError::Normalize)?;
                    let scope = rule.ir.resolve_scope(&path);
                    let obj = Object::at_path(rule.ir.object, path);
                    if let Some(cap) = obj
                        .ok()
                        .and_then(|obj| self.make_card(rule, tool, obj, scope))
                    {
                        outcome.items.push(cap);
                    }
                }
                ArgRole::Url => {
                    if let Some(cap) = self.fetch_card(rule, tool, raw) {
                        outcome.items.push(cap);
                    } else {
                        outcome.warnings.push(Warning::new(
                            WarningKind::BlindSpot,
                            None,
                            format!("{tool} URL 归一化失败（第 {line_no} 行）: {raw:?}"),
                        ));
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// 低置信度的目录规则只生成审计能力。
    fn make_card(
        &self,
        rule: &CallRule,
        tool: &str,
        obj: Object,
        scope: Scope,
    ) -> Option<Capability> {
        let mode = match rule.conf {
            Confidence::High => rule.ir.mode,
            Confidence::Low => Mode::Audit,
        };
        Capability::new(
            rule.ir.domain,
            obj,
            rule.ir.ops.clone(),
            scope,
            mode,
            vec![self.evidence(tool)],
        )
        .ok()
    }

    fn fetch_card(&self, rule: &CallRule, tool: &str, url: &str) -> Option<Capability> {
        let (authority, default_port) = super::split_url(url);
        let (host, port) = self.normalizer.host_port(authority).ok()?;
        let port = port.or(default_port);
        let obj = Object::endpoint(host, port, Protocol::Tcp).ok()?;
        self.make_card(rule, tool, obj, Scope::Exact)
    }

    fn freeform_card(
        &self,
        tool_id: &str,
        input: &serde_json::Value,
        line_no: usize,
        outcome: &mut FrontendOutcome,
    ) {
        let obj = Object::at_path(ObjectKind::Exe, "/bin/bash").expect("exe 恒合法");
        if let Ok(cap) = Capability::single(
            Domain::Proc,
            obj,
            Op::Execute,
            Scope::Exact,
            Mode::Audit,
            vec![self.evidence(tool_id)],
        ) {
            outcome.items.push(cap);
        }
        let detail = input
            .get("command")
            .and_then(|v| v.as_str())
            .map(|c| truncate(c, 200))
            .unwrap_or_else(|| "<无值>".to_string());
        outcome.warnings.push(Warning::new(
            WarningKind::BlindSpot,
            None,
            format!("{tool_id} 自由命令无法静态解析（第 {line_no} 行）: {detail:?}"),
        ));
    }
}

fn truncate(s: &str, max: usize) -> String {
    let mut out: String = s.chars().take(max).collect();
    if s.chars().count() > max {
        out.push('…');
    }
    out
}
