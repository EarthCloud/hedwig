//! Shell 前端从 Bash 语法树提取静态命令和文件重定向。

use super::{FrontendError, FrontendOutcome};
use crate::diagnostics::{Warning, WarningKind};
use crate::domain;
use crate::ir::{Capability, Domain, Evidence, EvidenceKind, Mode, Object, ObjectKind, Op, Scope};
use crate::normalize::{NormalizeError, Normalizer};
use crate::policy::BASELINE_EXEC_DENY;
use tree_sitter::Node;

pub struct ShellFrontend {
    normalizer: Normalizer,
}

impl ShellFrontend {
    pub fn new(normalizer: Normalizer) -> Self {
        Self { normalizer }
    }

    pub fn ingest(&self, raw: &str) -> Result<FrontendOutcome, FrontendError> {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_bash::LANGUAGE.into())
            .map_err(|error| FrontendError::Unparsable {
                line: 1,
                detail: error.to_string(),
            })?;
        let tree = parser
            .parse(raw, None)
            .ok_or_else(|| FrontendError::Unparsable {
                line: 1,
                detail: "Shell 语法分析未返回结果".into(),
            })?;
        let mut outcome = FrontendOutcome::default();
        self.visit(tree.root_node(), raw, &mut outcome);
        if outcome.items.is_empty() && outcome.warnings.is_empty() {
            outcome
                .warnings
                .push(blind_spot("输入为空：未产出任何能力".into()));
        }
        Ok(outcome)
    }

    fn visit(&self, node: Node<'_>, raw: &str, outcome: &mut FrontendOutcome) {
        match node.kind() {
            "command" => self.command(node, node, raw, outcome),
            "redirected_statement" => {
                if let Some(body) = node.child_by_field_name("body") {
                    if body.kind() == "command" {
                        self.command(body, node, raw, outcome);
                        return;
                    }
                    self.visit(body, raw, outcome);
                }
                self.redirects(node, raw, outcome);
            }
            "ERROR" => outcome.warnings.push(blind_spot(format!(
                "第 {} 行 Shell 语法无法解析",
                node.start_position().row + 1
            ))),
            "command_substitution" | "process_substitution" | "heredoc_redirect" | "comment" => {}
            _ => {
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor) {
                    self.visit(child, raw, outcome);
                }
            }
        }
    }

    fn command(
        &self,
        node: Node<'_>,
        statement: Node<'_>,
        raw: &str,
        outcome: &mut FrontendOutcome,
    ) {
        let line_no = node.start_position().row + 1;
        if node.has_error() {
            outcome.warnings.push(blind_spot(format!(
                "第 {line_no} 行 Shell 命令语法无法解析"
            )));
            return;
        }

        let mut cursor = node.walk();
        let words = node
            .child_by_field_name("name")
            .into_iter()
            .chain(node.children_by_field_name("argument", &mut cursor))
            .map(|word| literal(word, raw))
            .collect::<Vec<_>>();
        let dynamic = words.iter().any(Option::is_none);
        let mut words = words.into_iter();
        let mut cmd = words.next().flatten();
        while matches!(cmd.as_deref(), Some("exec" | "env" | "sudo")) {
            if cmd.as_deref() == Some("sudo") {
                outcome.warnings.push(blind_spot(format!(
                    "sudo ∈ 熔断基线，不自授（行 {line_no}）"
                )));
            }
            cmd = words.next().flatten();
        }
        if dynamic {
            let seg = &raw[statement.byte_range()];
            outcome
                .warnings
                .push(blind_spot(format!("第 {line_no} 行含动态片段: {seg}")));
            outcome.warnings.push(blind_spot(format!(
                "第 {line_no} 行含动态重定向目标: {seg}"
            )));
        }

        if let Some(cmd) = cmd {
            let warning = if BASELINE_EXEC_DENY.contains(&cmd.as_str()) {
                Some(format!("危险程序不自授（熔断基线）: {cmd}（行 {line_no}）"))
            } else if cmd.contains('/') {
                let path = self.normalizer.path(&cmd).unwrap_or(cmd);
                if let (Ok(object), Ok(evidence)) = (
                    Object::at_path(ObjectKind::Exe, path),
                    Evidence::new(EvidenceKind::Static, format!("shell:{line_no}")),
                ) {
                    if let Ok(capability) = Capability::single(
                        Domain::Proc,
                        object,
                        Op::Execute,
                        domain::default_scope(Domain::Proc, Op::Execute),
                        Mode::Allow,
                        vec![evidence],
                    ) {
                        outcome.items.push(capability);
                    }
                }
                None
            } else {
                Some(format!(
                    "裸命令名 {cmd:?}：PATH 解析归 bootstrap/联调，不猜绝对路径（行 {line_no}）"
                ))
            };
            if let Some(warning) = warning {
                outcome.warnings.push(blind_spot(warning));
            }
        }

        let mut cursor = node.walk();
        let mut outer = statement.walk();
        let redirects = node.children_by_field_name("redirect", &mut cursor);
        let extra = statement.children_by_field_name("redirect", &mut outer);
        self.file_redirects(
            redirects.chain(extra.filter(|_| statement != node)),
            statement,
            raw,
            outcome,
        );
    }

    fn redirects(&self, node: Node<'_>, raw: &str, outcome: &mut FrontendOutcome) {
        let mut cursor = node.walk();
        self.file_redirects(
            node.children_by_field_name("redirect", &mut cursor),
            node,
            raw,
            outcome,
        );
    }

    fn file_redirects<'tree>(
        &self,
        redirects: impl Iterator<Item = Node<'tree>>,
        statement: Node<'_>,
        raw: &str,
        outcome: &mut FrontendOutcome,
    ) {
        let mut files = Vec::new();
        for redirect in redirects.filter(|n| n.kind() == "file_redirect") {
            let Some(destination) = redirect.child_by_field_name("destination") else {
                continue;
            };
            let prefix = &raw[redirect.start_byte()..destination.start_byte()];
            // 只有操作符与目标之间有空白时才从重定向推断权限，保持已有授权范围。
            if !prefix.ends_with([' ', '\t']) {
                continue;
            }
            let op = match prefix.trim_end_matches([' ', '\t']) {
                ">" | ">>" | "2>" | "2>>" | "&>" => Op::Write,
                "<" => Op::Read,
                _ => continue,
            };
            let line_no = redirect.start_position().row + 1;
            if let Some(path) = literal(destination, raw) {
                files.push((path, op, line_no));
            } else {
                outcome.warnings.push(blind_spot(format!(
                    "第 {line_no} 行含动态重定向目标: {}",
                    &raw[statement.byte_range()]
                )));
            }
        }
        files.sort_by_key(|(_, op, _)| *op != Op::Write);
        for (path, op, line_no) in files {
            self.fs_card(
                &path,
                op,
                line_no,
                &mut outcome.items,
                &mut outcome.warnings,
            );
        }
    }

    fn fs_card(
        &self,
        raw: &str,
        op: Op,
        line_no: usize,
        items: &mut Vec<Capability>,
        warnings: &mut Vec<Warning>,
    ) {
        let path = match self.normalizer.path(raw) {
            Ok(p) => p,
            Err(e) => {
                warnings.push(Warning::new(
                    WarningKind::BlindSpot,
                    None,
                    format!("重定向目标归一化失败（行 {line_no}）: {e}"),
                ));
                return;
            }
        };
        let scope = if path.contains(['*', '?', '[']) {
            Scope::Glob
        } else {
            Scope::Exact
        };
        let obj = Object::at_path(ObjectKind::File, &path)
            .map_err(NormalizeError::InvalidObject)
            .ok();
        let Some(obj) = obj else {
            return;
        };
        if let Ok(cap) = Capability::single(
            Domain::Fs,
            obj,
            op,
            scope,
            Mode::Allow,
            vec![
                Evidence::new(EvidenceKind::Static, format!("shell:{line_no}")).expect("loc 非空"),
            ],
        ) {
            items.push(cap);
        }
    }
}

fn blind_spot(detail: String) -> Warning {
    Warning::new(WarningKind::BlindSpot, None, detail)
}

fn literal(node: Node<'_>, raw: &str) -> Option<String> {
    if !is_literal(node) {
        return None;
    }
    let mut words = shlex::Shlex::new(&raw[node.byte_range()]);
    let word = words.next()?;
    (words.next().is_none() && !words.had_error).then_some(word)
}

fn is_literal(node: Node<'_>) -> bool {
    let mut cursor = node.walk();
    match node.kind() {
        "word" | "number" | "raw_string" | "string_content" => true,
        "command_name" | "concatenation" | "string" => {
            node.named_children(&mut cursor).all(is_literal)
        }
        _ => false,
    }
}
