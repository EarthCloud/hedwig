//! 从 Nginx 配置推断静态能力。块路径和指令名组成目录键，目录条目决定如何解释指令值。
//! `include` 指令由目录解释，扫描本身只处理传入的配置文本。

use super::{FrontendError, FrontendOutcome};
use crate::catalog::{ArgRole, Confidence, ConfigPathRule, SemanticCatalog};
use crate::diagnostics::{Warning, WarningKind};
use crate::ir::{Capability, Evidence, EvidenceKind, Mode, Object, Protocol, Scope};
use crate::normalize::Normalizer;

pub struct ConfigFrontend {
    normalizer: Normalizer,
    catalog: SemanticCatalog,
}

impl ConfigFrontend {
    pub fn new(normalizer: Normalizer, catalog: SemanticCatalog) -> Self {
        Self {
            normalizer,
            catalog,
        }
    }

    pub fn ingest(&self, raw: &str) -> Result<FrontendOutcome, FrontendError> {
        let mut parser = tree_sitter::Parser::new();
        let lang = tree_sitter_nginx::LANGUAGE;
        parser
            .set_language(&lang.into())
            .map_err(|e| FrontendError::Unparsable {
                line: 0,
                detail: format!("nginx grammar 加载失败: {e}"),
            })?;
        let tree = parser
            .parse(raw, None)
            .ok_or_else(|| FrontendError::Unparsable {
                line: 0,
                detail: "配置无法解析（tree-sitter 失败）".into(),
            })?;
        // nginx 接受文件末尾没有换行。语法树会为此生成 MISSING 节点，因此只将 ERROR 节点视为解析失败。
        let err_line = first_error_line(tree.root_node());
        if err_line != 0 {
            return Err(FrontendError::Unparsable {
                line: err_line,
                detail: "配置语法错误（tree-sitter ERROR 节点）".into(),
            });
        }

        let mut items = Vec::new();
        let mut warnings = Vec::new();
        self.walk_children(tree.root_node(), raw, "", &mut items, &mut warnings);

        if items.is_empty() && warnings.is_empty() {
            warnings.push(Warning::new(
                WarningKind::BlindSpot,
                None,
                "配置输入未产出任何能力",
            ));
        }
        Ok(FrontendOutcome {
            items,
            warnings,
            misses: Vec::new(),
        })
    }

    /// 保留外层块名称，使同名指令按各自的配置路径匹配语义目录。
    fn walk_children(
        &self,
        node: tree_sitter::Node,
        raw: &str,
        parent_path: &str,
        items: &mut Vec<Capability>,
        warnings: &mut Vec<Warning>,
    ) {
        for child in node.children(&mut node.walk()) {
            self.walk(child, raw, parent_path, items, warnings);
        }
    }

    fn walk(
        &self,
        node: tree_sitter::Node,
        raw: &str,
        parent_path: &str,
        items: &mut Vec<Capability>,
        warnings: &mut Vec<Warning>,
    ) {
        match node.kind() {
            "attribute" | "directive" => {
                let mut kw: Option<String> = None;
                let mut args: Vec<String> = Vec::new();
                let mut block: Option<tree_sitter::Node> = None;
                for c in node.children(&mut node.walk()) {
                    let text = c.utf8_text(raw.as_bytes()).unwrap_or("").trim().to_string();
                    match c.kind() {
                        "keyword" | "identifier" => {
                            if kw.is_none() {
                                kw = Some(text);
                            } else {
                                args.push(text);
                            }
                        }
                        "block" => block = Some(c),
                        "{" | "}" | ";" | "comment" => {}
                        _ => {
                            if !text.is_empty() {
                                args.push(text);
                            }
                        }
                    }
                }
                let Some(name) = kw else {
                    return;
                };
                let path = if parent_path.is_empty() {
                    name.clone()
                } else {
                    format!("{parent_path}.{name}")
                };
                let line_no = node.start_position().row + 1;

                self.handle_directive(&path, &args, line_no, items, warnings);

                if let Some(b) = block {
                    self.walk_children(b, raw, &path, items, warnings);
                }
            }
            "block" => {
                self.walk_children(node, raw, parent_path, items, warnings);
            }
            _ => {}
        }
    }

    fn handle_directive(
        &self,
        path: &str,
        args: &[String],
        line_no: usize,
        items: &mut Vec<Capability>,
        warnings: &mut Vec<Warning>,
    ) {
        let Some(rule) = self.catalog.match_config_path(path) else {
            return; // 未命中 → 不产卡（配置项非资源面）
        };
        let Some(value) = args.first() else {
            warnings.push(Warning::new(
                WarningKind::BlindSpot,
                None,
                format!("{path}（第 {line_no} 行）缺配置值"),
            ));
            return;
        };
        match rule.value_role {
            ArgRole::Path => {
                let p = match self.normalizer.path(value) {
                    Ok(x) => x,
                    Err(e) => {
                        warnings.push(Warning::new(
                            WarningKind::BlindSpot,
                            None,
                            format!("{path}（第 {line_no} 行）路径归一化失败: {e}"),
                        ));
                        return;
                    }
                };
                let scope = rule.ir.resolve_scope(&p);
                let obj = match Object::at_path(rule.ir.object, &p) {
                    Ok(o) => o,
                    Err(e) => {
                        warnings.push(Warning::new(
                            WarningKind::BlindSpot,
                            None,
                            format!("{path}（第 {line_no} 行）对象构造失败: {e}"),
                        ));
                        return;
                    }
                };
                if let Some(cap) = make_card(rule, obj, scope, line_no) {
                    items.push(cap);
                }
            }
            ArgRole::Url => {
                let (authority, default_port) = super::split_url(value);
                let (host, port) = match self.normalizer.host_port(authority) {
                    Ok(x) => x,
                    Err(e) => {
                        warnings.push(Warning::new(
                            WarningKind::BlindSpot,
                            None,
                            format!("{path}（第 {line_no} 行）URL 归一化失败: {e}"),
                        ));
                        return;
                    }
                };
                let port = port.or(default_port);
                let obj = match Object::endpoint(host, port, Protocol::Tcp) {
                    Ok(o) => o,
                    Err(e) => {
                        warnings.push(Warning::new(
                            WarningKind::BlindSpot,
                            None,
                            format!("{path}（第 {line_no} 行）端点构造失败: {e}"),
                        ));
                        return;
                    }
                };
                if let Some(cap) = make_card(rule, obj, Scope::Exact, line_no) {
                    items.push(cap);
                }
            }
            ArgRole::Port => {
                let port: u16 = match value.parse() {
                    Ok(p) => p,
                    Err(_) => {
                        warnings.push(Warning::new(
                            WarningKind::BlindSpot,
                            None,
                            format!("{path}（第 {line_no} 行）端口非法: {value:?}"),
                        ));
                        return;
                    }
                };
                let obj = match Object::endpoint("", Some(port), Protocol::Tcp) {
                    Ok(o) => o,
                    Err(e) => {
                        warnings.push(Warning::new(
                            WarningKind::BlindSpot,
                            None,
                            format!("{path}（第 {line_no} 行）端点构造失败: {e}"),
                        ));
                        return;
                    }
                };
                if let Some(cap) = make_card(rule, obj, Scope::Exact, line_no) {
                    items.push(cap);
                }
            }
            _ => {
                warnings.push(Warning::new(
                    WarningKind::BlindSpot,
                    None,
                    format!(
                        "{path}（第 {line_no} 行）value_role 不支持: {:?}",
                        rule.value_role
                    ),
                ));
            }
        }
    }
}

/// 低置信度的配置规则只生成审计能力。
fn make_card(
    rule: &ConfigPathRule,
    obj: Object,
    scope: Scope,
    line_no: usize,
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
        vec![Evidence::new(EvidenceKind::Static, format!("config:{line_no}")).expect("loc 非空")],
    )
    .ok()
}

/// 返回首个 ERROR 节点的一基行号。找不到时返回 0。
fn first_error_line(node: tree_sitter::Node) -> usize {
    let mut stack = vec![node];
    while let Some(n) = stack.pop() {
        if n.is_error() {
            return n.start_position().row + 1;
        }
        let mut cursor = n.walk();
        for c in n.children(&mut cursor) {
            stack.push(c);
        }
    }
    0
}
