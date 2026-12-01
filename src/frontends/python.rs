//! 从 Python AST 提取静态能力。已知库调用的权限含义来自语义目录，参数值来自源码中的证据。
//! 无法解析的调用和依赖会进入诊断，供补充目录或运行时对账。

use super::{FrontendError, FrontendOutcome, MissKind, SymbolMiss};
use crate::catalog::{ArgRole, CallRule, Confidence, IrTemplate, SemanticCatalog};
use crate::diagnostics::{Warning, WarningKind};
use crate::ir::{
    Capability, Domain, Evidence, EvidenceKind, Mode, Object, ObjectKind, Op, Protocol, Scope,
};
use crate::normalize::{NormalizeError, Normalizer};
use rustpython_parser::ast::{self, Constant};
use rustpython_parser::Mode as PyMode;
use rustpython_parser::ParseError;

pub struct PythonFrontend {
    normalizer: Normalizer,
    catalog: SemanticCatalog,
    /// 脚本路径用于解析 `__file__`。缺少路径时，该名称按动态值处理。
    source_path: Option<String>,
}

impl PythonFrontend {
    pub fn new(normalizer: Normalizer, catalog: SemanticCatalog) -> Self {
        Self {
            normalizer,
            catalog,
            source_path: None,
        }
    }

    /// 提供待分析脚本的路径，用于折叠引用 `__file__` 的表达式。
    pub fn with_source_path(mut self, path: impl Into<String>) -> Self {
        self.source_path = Some(path.into());
        self
    }

    pub fn ingest(&self, raw: &str) -> Result<FrontendOutcome, FrontendError> {
        let program: ast::Mod = rustpython_parser::parse(raw, PyMode::Module, "<python>").map_err(
            |e: ParseError| FrontendError::Unparsable {
                line: parse_error_line(raw, &e),
                detail: e.to_string(),
            },
        )?;
        let mut outcome = FrontendOutcome::default();
        if let ast::Mod::Module(m) = program {
            // 模块导入和常量可供各函数使用。分析沿语法树遍历，无需构建调用图。
            let src_abs = self
                .source_path
                .as_ref()
                .map(|src| self.normalizer.path(src).unwrap_or_else(|_| src.clone()));
            let env = build_env_with_source(&m.body, src_abs.as_deref());
            // Python 解释器启动时需要读取脚本本身。
            if let Some(src) = &src_abs {
                if let Ok(obj) = Object::at_path(ObjectKind::File, src.clone()) {
                    if let Ok(cap) = Capability::single(
                        Domain::Fs,
                        obj,
                        Op::Read,
                        Scope::Exact,
                        Mode::Allow,
                        vec![Evidence::new(EvidenceKind::Static, format!("python:{src}"))
                            .expect("loc 非空")],
                    ) {
                        outcome.items.push(cap);
                    }
                }
            }
            for s in &m.body {
                self.stmt(s, raw, &env, &mut outcome);
            }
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

    fn stmt(&self, s: &ast::Stmt, source: &str, env: &ModuleEnv, outcome: &mut FrontendOutcome) {
        match s {
            ast::Stmt::Import(imp) => {
                for alias in &imp.names {
                    self.imported(&alias.name, expr_line(source, &imp.range), outcome);
                }
            }
            ast::Stmt::ImportFrom(imp) => {
                if let Some(module) = &imp.module {
                    self.imported(module, expr_line(source, &imp.range), outcome);
                }
            }
            ast::Stmt::Expr(e) => self.expr(&e.value, source, env, outcome),
            ast::Stmt::Assign(a) => self.expr(&a.value, source, env, outcome),
            ast::Stmt::AugAssign(a) => self.expr(&a.value, source, env, outcome),
            ast::Stmt::AnnAssign(a) => {
                if let Some(v) = &a.value {
                    self.expr(v, source, env, outcome);
                }
            }
            ast::Stmt::Return(r) => {
                if let Some(v) = &r.value {
                    self.expr(v, source, env, outcome);
                }
            }
            // 静态分析合并各分支的资源访问，覆盖运行时可能走到的路径。
            ast::Stmt::FunctionDef(f) => {
                let fenv = local_env(env, &f.body);
                for b in &f.body {
                    self.stmt(b, source, &fenv, outcome);
                }
            }
            ast::Stmt::ClassDef(c) => {
                let cenv = local_env(env, &c.body);
                for b in &c.body {
                    self.stmt(b, source, &cenv, outcome);
                }
            }
            ast::Stmt::If(i) => {
                for b in &i.body {
                    self.stmt(b, source, env, outcome);
                }
                for b in &i.orelse {
                    self.stmt(b, source, env, outcome);
                }
            }
            ast::Stmt::For(f) => {
                for b in &f.body {
                    self.stmt(b, source, env, outcome);
                }
            }
            ast::Stmt::While(w) => {
                for b in &w.body {
                    self.stmt(b, source, env, outcome);
                }
            }
            ast::Stmt::With(w) => {
                // 资源调用也可能出现在上下文管理器表达式里，如 `with open(...)`。
                for item in &w.items {
                    self.expr(&item.context_expr, source, env, outcome);
                }
                for b in &w.body {
                    self.stmt(b, source, env, outcome);
                }
            }
            ast::Stmt::Try(t) => {
                for b in &t.body {
                    self.stmt(b, source, env, outcome);
                }
                for h in &t.handlers {
                    let ast::ExceptHandler::ExceptHandler(handler) = h;
                    for b in &handler.body {
                        self.stmt(b, source, env, outcome);
                    }
                }
                for b in &t.orelse {
                    self.stmt(b, source, env, outcome);
                }
                for b in &t.finalbody {
                    self.stmt(b, source, env, outcome);
                }
            }
            _ => {}
        }
    }

    /// 根据模块画像生成文件读能力。网络依赖和空画像用于诊断。
    fn imported(&self, module: &str, line_no: usize, outcome: &mut FrontendOutcome) {
        use crate::catalog::ResourceScope;
        let profiles = self.catalog.match_module(module);
        if profiles.is_empty() {
            // 已标记为非资源的模块不计入清单缺口。
            if self.catalog.is_non_resource(module) {
                return;
            }
            outcome.misses.push(SymbolMiss {
                symbol: module.to_string(),
                loc: format!("python:{line_no}"),
                kind: MissKind::Import,
            });
            outcome.warnings.push(Warning::new(
                WarningKind::BlindSpot,
                None,
                format!("未知 import: {module}（第 {line_no} 行）——库指纹缺席"),
            ));
            return;
        }
        for p in profiles {
            let conf_str = match p.conf {
                crate::catalog::Confidence::High => "high",
                crate::catalog::Confidence::Low => "low",
            };
            if p.fs.is_empty() && p.net.is_empty() {
                outcome.warnings.push(Warning::new(
                    WarningKind::BlindSpot,
                    None,
                    format!(
                        "import {}：盲区登记（目录 {}/{}，第 {line_no} 行）",
                        module, conf_str, p.id
                    ),
                ));
                continue;
            }
            for r in &p.fs {
                let (kind, scope) = match r.scope {
                    ResourceScope::Exact => (ObjectKind::File, Scope::Exact),
                    ResourceScope::Prefix => (ObjectKind::Dir, Scope::Prefix),
                };
                let obj = Object::at_path(kind, &r.path).expect("资源路径恒合法");
                if let Ok(cap) = Capability::single(
                    Domain::Fs,
                    obj,
                    Op::Read,
                    scope,
                    Mode::Allow,
                    vec![
                        Evidence::new(EvidenceKind::Static, format!("python:{line_no}:import"))
                            .expect("loc 非空"),
                    ],
                ) {
                    outcome.items.push(cap);
                }
            }
            if !p.net.is_empty() {
                let faces: Vec<String> = p.net.iter().map(net_face).collect();
                outcome.warnings.push(Warning::new(
                    WarningKind::BlindSpot,
                    None,
                    format!(
                        "import {}：模块 net 面 {}（第 {line_no} 行）——v1 仅提示（{}），授权由业务声明/观测",
                        module,
                        faces.join("；"),
                        conf_str
                    ),
                ));
            }
        }
    }

    /// 遍历支持的表达式节点，收集嵌套调用。
    fn expr(&self, e: &ast::Expr, source: &str, env: &ModuleEnv, outcome: &mut FrontendOutcome) {
        match e {
            ast::Expr::Call(call) => self.handle_call(call, source, env, outcome),
            ast::Expr::List(l) => {
                for el in &l.elts {
                    self.expr(el, source, env, outcome);
                }
            }
            ast::Expr::Tuple(t) => {
                for el in &t.elts {
                    self.expr(el, source, env, outcome);
                }
            }
            ast::Expr::Set(s) => {
                for el in &s.elts {
                    self.expr(el, source, env, outcome);
                }
            }
            ast::Expr::Dict(d) => {
                for (k, v) in d.keys.iter().zip(d.values.iter()) {
                    if let Some(k) = k {
                        self.expr(k, source, env, outcome);
                    }
                    self.expr(v, source, env, outcome);
                }
            }
            ast::Expr::BinOp(b) => {
                self.expr(&b.left, source, env, outcome);
                self.expr(&b.right, source, env, outcome);
            }
            ast::Expr::Compare(c) => {
                self.expr(&c.left, source, env, outcome);
                for (_, r) in c.ops.iter().zip(c.comparators.iter()) {
                    self.expr(r, source, env, outcome);
                }
            }
            ast::Expr::Attribute(a) => self.expr(&a.value, source, env, outcome),
            ast::Expr::Subscript(s) => {
                self.expr(&s.value, source, env, outcome);
                if let ast::Expr::Tuple(t) = &*s.slice {
                    for el in &t.elts {
                        self.expr(el, source, env, outcome);
                    }
                } else {
                    self.expr(&s.slice, source, env, outcome);
                }
            }
            _ => {
                // 其他节点止于当前层。字符串参数的字面信息由折叠逻辑提取。
            }
        }
    }

    fn handle_call(
        &self,
        call: &ast::ExprCall,
        source: &str,
        env: &ModuleEnv,
        outcome: &mut FrontendOutcome,
    ) {
        let Some(callee) = callee_name(&call.func, env) else {
            return; // 动态 callee（变量/索引调用）→ 静态面留白
        };
        let line_no = expr_line(source, &call.range);
        let Some(rule) = self.catalog.match_call(&callee) else {
            if self.catalog.is_non_resource(&callee) {
                return;
            }
            // 只记录可以通过补语义目录解决的缺口，避免把本地函数和对象方法计入覆盖率。
            if !is_manifest_symbol(&callee, env) {
                return;
            }
            outcome.misses.push(SymbolMiss {
                symbol: callee,
                loc: format!("python:{line_no}"),
                kind: MissKind::Call,
            });
            return; // 未匹配调用 → 不产卡（frontends §9.3）
        };
        let ctx = BindCtx {
            callee: &callee,
            line_no,
        };
        self.bind_rule(rule, call, &ctx, env, outcome);
    }

    fn bind_rule(
        &self,
        rule: &CallRule,
        call: &ast::ExprCall,
        ctx: &BindCtx,
        env: &ModuleEnv,
        outcome: &mut FrontendOutcome,
    ) {
        let BindCtx { callee, line_no } = ctx;
        let callee = *callee;
        let line_no = *line_no;
        let mut resolved = Vec::new();
        let mut shell_flag = false;
        for b in &rule.bindings {
            let value = bind_value(call, b);
            match value {
                None => {
                    if b.required {
                        resolved.push(Resolved::Missing);
                    }
                }
                Some(v) => {
                    if let Some(s) = fold_str(v, env) {
                        resolved.push(Resolved::Str(s));
                        continue;
                    }
                    match v {
                        ast::Expr::Constant(c) => {
                            if let Constant::Bool(t) = &c.value {
                                if b.role == ArgRole::Shell && *t {
                                    shell_flag = true;
                                }
                            }
                            resolved.push(Resolved::Dyn);
                        }
                        ast::Expr::List(l) => {
                            resolved.push(resolve_seq(&l.elts));
                        }
                        ast::Expr::Tuple(t) => {
                            resolved.push(resolve_seq(&t.elts));
                        }
                        other => {
                            if let Some(prefix) = literal_prefix(other, env) {
                                resolved.push(Resolved::Prefix(prefix));
                            } else {
                                resolved.push(Resolved::Dyn);
                            }
                        }
                    }
                }
            }
        }

        // shell 命令可以在运行时任意拼接，因此这里只记录待审计的执行能力。
        if shell_flag {
            let obj = Object::at_path(ObjectKind::Exe, "/bin/bash").expect("exe 恒合法");
            if let Ok(cap) = Capability::single(
                Domain::Proc,
                obj,
                Op::Execute,
                Scope::Exact,
                Mode::Audit,
                vec![
                    Evidence::new(EvidenceKind::Static, format!("python:{line_no}"))
                        .expect("loc 非空"),
                ],
            ) {
                outcome.items.push(cap);
            }
            outcome.warnings.push(Warning::new(
                WarningKind::BlindSpot,
                None,
                format!(
                    "{} 以 shell=True 执行（第 {line_no} 行）——自由命令盲区",
                    callee
                ),
            ));
            return;
        }

        // 缺失的必需参数和无法解析的实参只产生诊断。字面前缀仍能收敛推断范围。
        let mut ops_override: Option<Vec<Op>> = None;
        let mut abort_reason: Option<String> = None;
        for (b, v) in rule.bindings.iter().zip(resolved.iter()) {
            let r = match v {
                Resolved::Missing => {
                    if b.required {
                        Some(format!("{} 缺必需参数", b.role.role_str()))
                    } else {
                        None
                    }
                }
                Resolved::Dyn => Some(format!("{} 参数为动态表达式", b.role.role_str())),
                Resolved::Str(_) | Resolved::Prefix(_) | Resolved::List(_) => None,
            };
            if let Some(why) = r {
                abort_reason = Some(why);
                break;
            }
            if let Resolved::Str(s) = v {
                if b.role == ArgRole::Mode {
                    ops_override = Some(
                        s.chars()
                            .filter_map(|c| b.map.get(&c.to_string()).and_then(|op| Op::parse(op)))
                            .collect::<Vec<Op>>(),
                    );
                    if ops_override.as_ref().is_none_or(|o| o.is_empty()) {
                        ops_override = b
                            .default
                            .as_ref()
                            .and_then(|d| Op::parse(d).map(|op| vec![op]));
                    }
                    if ops_override.as_ref().is_none_or(|o| o.is_empty()) {
                        abort_reason = Some(format!("mode {s:?} 无映射 op"));
                    }
                }
            }
        }
        if let Some(why) = abort_reason {
            outcome.warnings.push(Warning::new(
                WarningKind::BlindSpot,
                None,
                format!("{callee}（第 {line_no} 行）{why}——不产卡，不猜"),
            ));
            return;
        }

        // 前面解析出的模式适用于本次调用的各个资源对象。
        for (b, v) in rule.bindings.iter().zip(resolved.iter()) {
            match (b.role, v) {
                (ArgRole::Path, Resolved::Prefix(p)) => {
                    match prefix_segments(p) {
                        Some((seg_prefix, seg_count)) => {
                            let obj = match Object::at_path(ObjectKind::Dir, &seg_prefix) {
                                Ok(o) => o,
                                Err(e) => {
                                    outcome.warnings.push(Warning::new(
                                        WarningKind::BlindSpot,
                                        None,
                                        format!("{callee} 前缀路径非法（第 {line_no} 行）: {e}"),
                                    ));
                                    continue;
                                }
                            };
                            // 动态路径的目录前缀只授读权限。写入依赖业务声明或运行时观测。
                            let cap = Capability::single(
                                Domain::Fs,
                                obj,
                                Op::Read,
                                Scope::Prefix,
                                Mode::Allow,
                                vec![Evidence::new(
                                    EvidenceKind::Static,
                                    format!("python:{line_no}"),
                                )
                                .expect("loc 非空")],
                            );
                            if let Ok(cap) = cap {
                                outcome.items.push(cap);
                            }
                            outcome.warnings.push(Warning::new(
                                WarningKind::BlindSpot,
                                None,
                                format!(
                                    "{callee}（第 {line_no} 行）动态路径，前缀切片授权 {seg_prefix}（{seg_count} 段，只授读面）"
                                ),
                            ));
                            // 模式参数可能把模板中的读操作改为写，诊断使用覆盖后的操作。
                            let eff_ops: &[Op] = ops_override.as_deref().unwrap_or(&rule.ir.ops);
                            if eff_ops.iter().any(|o| {
                                matches!(
                                    o,
                                    Op::Write
                                        | Op::Append
                                        | Op::Truncate
                                        | Op::Mkdir
                                        | Op::Remove
                                        | Op::Ref
                                )
                            }) {
                                outcome.warnings.push(Warning::new(
                                    WarningKind::BlindSpot,
                                    None,
                                    format!(
                                        "{callee}（第 {line_no} 行）动态写面无前缀授权（fs.write × dir 不相容），需业务声明或观测补全"
                                    ),
                                ));
                            }
                        }
                        _ => {
                            outcome.warnings.push(Warning::new(
                                WarningKind::BlindSpot,
                                None,
                                format!(
                                    "{callee}（第 {line_no} 行）动态路径前缀过短/无绝对前缀，不产卡: {p:?}"
                                ),
                            ));
                        }
                    }
                }
                (ArgRole::Url, Resolved::Prefix(u)) => {
                    // 从前缀可确定协议时，用默认端口推断任意主机的能力。
                    if let Some(port) = scheme_default_port(u) {
                        let obj = Object::endpoint("", Some(port), Protocol::Tcp)
                            .map_err(NormalizeError::InvalidObject)
                            .ok();
                        if let Some(obj) = obj {
                            if let Some(cap) = self.make_card(
                                &rule.ir,
                                rule,
                                ops_override.clone(),
                                |_| Ok(obj),
                                Scope::Exact,
                                line_no,
                            ) {
                                outcome.items.push(cap);
                            }
                        }
                        outcome.warnings.push(Warning::new(
                            WarningKind::BlindSpot,
                            None,
                            format!(
                                "{callee}（第 {line_no} 行）动态 URL，授权任意主机:{}（scheme 字面前缀，有界超授）",
                                port
                            ),
                        ));
                    } else {
                        outcome.warnings.push(Warning::new(
                            WarningKind::BlindSpot,
                            None,
                            format!("{callee}（第 {line_no} 行）动态 URL 无 scheme/端口线索，不产卡: {u:?}"),
                        ));
                    }
                }
                (ArgRole::Path, Resolved::Str(p)) => {
                    let path = match self.normalizer.path(p) {
                        Ok(x) => x,
                        Err(e) => {
                            outcome.warnings.push(Warning::new(
                                WarningKind::BlindSpot,
                                None,
                                format!("{callee} 路径归一化失败（第 {line_no} 行）: {e}"),
                            ));
                            continue;
                        }
                    };
                    let scope = rule.ir.resolve_scope(&path);
                    if let Some(cap) = self.make_card(
                        &rule.ir,
                        rule,
                        ops_override.clone(),
                        |t| Object::at_path(t.object, path).map_err(NormalizeError::InvalidObject),
                        scope,
                        line_no,
                    ) {
                        outcome.items.push(cap);
                    }
                }
                (ArgRole::Url, Resolved::Str(u)) => {
                    let (authority, default_port) = super::split_url(u);
                    let (host, port) = match self.normalizer.host_port(authority) {
                        Ok(x) => x,
                        Err(e) => {
                            outcome.warnings.push(Warning::new(
                                WarningKind::BlindSpot,
                                None,
                                format!("{callee} URL 归一化失败（第 {line_no} 行）: {e}"),
                            ));
                            continue;
                        }
                    };
                    let port = port.or(default_port);
                    let obj = Object::endpoint(host, port, Protocol::Tcp)
                        .map_err(NormalizeError::InvalidObject)
                        .ok();
                    if let Some(obj) = obj {
                        if let Some(cap) = self.make_card(
                            &rule.ir,
                            rule,
                            ops_override.clone(),
                            |_| Ok(obj),
                            Scope::Exact,
                            line_no,
                        ) {
                            outcome.items.push(cap);
                        }
                    }
                }
                (ArgRole::Exe | ArgRole::Cmd, Resolved::Str(p)) => {
                    self.exe_card(&rule.ir, rule, p, ctx.line_no, outcome);
                }
                (ArgRole::Exe | ArgRole::Cmd, Resolved::List(parts)) => {
                    if let Some(first) = parts.first() {
                        self.exe_card(&rule.ir, rule, first, line_no, outcome);
                    } else {
                        outcome.warnings.push(Warning::new(
                            WarningKind::BlindSpot,
                            None,
                            format!("{callee} 命令列表为空（第 {line_no} 行）"),
                        ));
                    }
                }
                (ArgRole::Endpoint, Resolved::List(parts)) => {
                    let host = parts.first().map(|s| s.as_str()).unwrap_or("");
                    let port = parts.get(1).and_then(|p| p.parse::<u16>().ok());
                    if parts.len() < 2 || port.is_none() {
                        outcome.warnings.push(Warning::new(
                            WarningKind::BlindSpot,
                            None,
                            format!(
                                "{callee} 端点参数形态不识别（第 {line_no} 行）——期望 (host, port)，不产卡"
                            ),
                        ));
                    } else if let Ok(obj) = Object::endpoint(host, port, Protocol::Tcp) {
                        if let Some(cap) = self.make_card(
                            &rule.ir,
                            rule,
                            ops_override.clone(),
                            |_| Ok(obj),
                            Scope::Exact,
                            line_no,
                        ) {
                            outcome.items.push(cap);
                        }
                    }
                }
                (ArgRole::Endpoint, Resolved::Str(s)) => {
                    // 端点也可写成一个 `host:port` 字符串。
                    let (authority, default_port) = super::split_url(s);
                    match self.normalizer.host_port(authority) {
                        Ok((host, port)) => {
                            let port = port.or(default_port);
                            if let Ok(obj) = Object::endpoint(host, port, Protocol::Tcp) {
                                if let Some(cap) = self.make_card(
                                    &rule.ir,
                                    rule,
                                    ops_override.clone(),
                                    |_| Ok(obj),
                                    Scope::Exact,
                                    line_no,
                                ) {
                                    outcome.items.push(cap);
                                }
                            }
                        }
                        Err(e) => outcome.warnings.push(Warning::new(
                            WarningKind::BlindSpot,
                            None,
                            format!("{callee} 端点归一化失败（第 {line_no} 行）: {e}"),
                        )),
                    }
                }
                (ArgRole::Endpoint, Resolved::Prefix(_) | Resolved::Missing) => {
                    outcome.warnings.push(Warning::new(
                        WarningKind::BlindSpot,
                        None,
                        format!("{callee} 端点参数非字面量（第 {line_no} 行）——不产卡，不猜"),
                    ));
                }
                _ => {}
            }
        }
    }

    /// 绝对路径可用于推断执行能力。裸命令名和拒绝基线中的程序交给诊断。
    fn exe_card(
        &self,
        tpl: &IrTemplate,
        rule: &CallRule,
        prog: &str,
        line_no: usize,
        outcome: &mut FrontendOutcome,
    ) {
        if crate::policy::BASELINE_EXEC_DENY.contains(&prog) {
            outcome.warnings.push(Warning::new(
                WarningKind::BlindSpot,
                None,
                format!("{} 目标 ∈ 熔断基线，不自授（第 {line_no} 行）", prog),
            ));
            return;
        }
        if !prog.contains('/') {
            outcome.warnings.push(Warning::new(
                WarningKind::BlindSpot,
                None,
                format!(
                    "{} 命令 {prog:?} 为裸名（第 {line_no} 行）——PATH 解析归 bootstrap，不猜绝对路径",
                    rule.id
                ),
            ));
            return;
        }
        let path = match self.normalizer.path(prog) {
            Ok(p) => p,
            Err(e) => {
                outcome.warnings.push(Warning::new(
                    WarningKind::BlindSpot,
                    None,
                    format!("{} 路径归一化失败（第 {line_no} 行）: {e}", rule.id),
                ));
                return;
            }
        };
        if let Some(cap) = self.make_card(
            tpl,
            rule,
            None,
            |_| Object::at_path(ObjectKind::Exe, path).map_err(NormalizeError::InvalidObject),
            Scope::Exact,
            line_no,
        ) {
            outcome.items.push(cap);
        }
    }

    /// 低置信度的目录模板降为审计能力。
    fn make_card(
        &self,
        tpl: &IrTemplate,
        rule: &CallRule,
        ops_override: Option<Vec<Op>>,
        object: impl FnOnce(&IrTemplate) -> Result<Object, NormalizeError>,
        scope: Scope,
        line_no: usize,
    ) -> Option<Capability> {
        let obj = object(tpl).ok()?;
        let ops = ops_override.unwrap_or_else(|| tpl.ops.clone());
        let mode = match rule.conf {
            Confidence::High => tpl.mode,
            Confidence::Low => Mode::Audit,
        };
        Capability::new(
            tpl.domain,
            obj,
            ops,
            scope,
            mode,
            vec![
                Evidence::new(EvidenceKind::Static, format!("python:{line_no}")).expect("loc 非空"),
            ],
        )
        .ok()
    }
}

/// 先取位置参数，缺失时按目录列出的顺序查找关键字参数。
fn bind_value<'a>(
    call: &'a ast::ExprCall,
    b: &crate::catalog::CallBinding,
) -> Option<&'a ast::Expr> {
    if let Some(at) = b.at {
        if let Some(e) = call.args.get(at) {
            return Some(e);
        }
    }
    for kw in &b.kws {
        if let Some(k) = call
            .keywords
            .iter()
            .find(|k| k.arg.as_deref() == Some(kw.as_str()))
        {
            return Some(&k.value);
        }
    }
    None
}

/// 列表和元组共用字面量规则。端口等数字转成字符串供绑定使用。
fn resolve_seq(elts: &[ast::Expr]) -> Resolved {
    let mut strs = Vec::with_capacity(elts.len());
    for el in elts {
        match el {
            ast::Expr::Constant(c) => match &c.value {
                Constant::Str(s) => strs.push(s.clone()),
                Constant::Int(i) => strs.push(i.to_string()),
                _ => return Resolved::Dyn,
            },
            _ => return Resolved::Dyn,
        }
    }
    Resolved::List(strs)
}

/// 判断未匹配的符号是否计入目录覆盖率。
/// 限定名须来自已导入的模块。本地定义或赋值的单段名称也从统计中排除。
fn is_manifest_symbol(callee: &str, env: &ModuleEnv) -> bool {
    match callee.split_once('.') {
        Some((first, _)) => env.modules.contains(first),
        None => !env.shadowed.contains(callee),
    }
}

/// 把导入别名还原为目录中的限定名。索引等动态调用目标留给运行时。
fn callee_name(func: &ast::Expr, env: &ModuleEnv) -> Option<String> {
    match func {
        ast::Expr::Name(n) => {
            let id = n.id.to_string();
            if env.shadowed.contains(&id) {
                // 局部绑定遮蔽导入名，目录匹配保留源码中的名称。
                return Some(id);
            }
            match env.aliases.get(&id) {
                Some(fq) => Some(fq.clone()),
                None => Some(id),
            }
        }
        ast::Expr::Attribute(a) => {
            let base = callee_name(&a.value, env)?;
            Some(format!("{base}.{}", a.attr))
        }
        _ => None,
    }
}

/// 当前作用域中可用于名称解析和字符串折叠的信息。
#[derive(Clone)]
struct ModuleEnv {
    /// 导入别名到限定名的映射，例如 `r` 对应 `requests`。
    aliases: std::collections::BTreeMap<String, String>,
    consts: std::collections::BTreeMap<String, String>,
    /// 无法完整折叠时仍可确认的字符串开头，例如动态文件名所在的固定目录。
    prefixes: std::collections::BTreeMap<String, String>,
    /// 可能被赋值、参数或循环变量覆盖的名称。
    shadowed: std::collections::BTreeSet<String>,
    /// 已导入的模块全名和首段名称，用来筛选目录覆盖率中的库符号。
    modules: std::collections::BTreeSet<String>,
}

impl ModuleEnv {
    fn new() -> Self {
        Self {
            aliases: std::collections::BTreeMap::new(),
            consts: std::collections::BTreeMap::new(),
            prefixes: std::collections::BTreeMap::new(),
            shadowed: std::collections::BTreeSet::new(),
            modules: std::collections::BTreeSet::new(),
        }
    }
}

/// 收集模块级导入和常量。检测到重复赋值导致常量变化时，撤销该常量的折叠结果。
fn build_env_with_source(body: &[ast::Stmt], source_file: Option<&str>) -> ModuleEnv {
    let mut env = ModuleEnv::new();
    if let Some(src) = source_file {
        env.consts.insert("__file__".to_string(), src.to_string());
    }
    for s in body {
        match s {
            ast::Stmt::Assign(a) => {
                if let ast::Expr::Name(target) = &a.targets[0] {
                    let name = target.id.to_string();
                    let folded = fold_str(&a.value, &env).or_else(|| const_literal(&a.value));
                    match folded {
                        Some(v) => {
                            env.consts.insert(name.clone(), v);
                        }
                        None => {
                            env.shadowed.insert(name);
                        }
                    }
                }
            }
            ast::Stmt::Import(imp) => {
                for alias in &imp.names {
                    let asname = alias.asname.as_ref().map(|i| i.to_string());
                    env.modules.insert(alias.name.to_string());
                    if let Some(first) = alias.name.split('.').next() {
                        env.modules.insert(first.to_string());
                    }
                    match asname {
                        Some(a) => {
                            env.aliases.insert(a, alias.name.to_string());
                        }
                        None => {
                            let first = alias.name.split('.').next().unwrap_or("").to_string();
                            env.aliases.insert(first.clone(), first);
                            env.aliases
                                .insert(alias.name.to_string(), alias.name.to_string());
                        }
                    }
                }
            }
            ast::Stmt::ImportFrom(imp) => {
                if let Some(m) = &imp.module {
                    env.modules.insert(m.to_string());
                    if let Some(first) = m.split('.').next() {
                        env.modules.insert(first.to_string());
                    }
                }
                for alias in &imp.names {
                    let fq = match &imp.module {
                        Some(m) => format!("{m}.{}", alias.name),
                        None => alias.name.to_string(),
                    };
                    let asname = alias.asname.as_ref().map(|i| i.to_string());
                    env.aliases
                        .insert(asname.unwrap_or_else(|| alias.name.to_string()), fq);
                }
            }
            ast::Stmt::FunctionDef(f) => {
                env.shadowed.insert(f.name.to_string());
                for arg in &f.args.args {
                    env.shadowed.insert(arg.def.arg.to_string());
                }
            }
            ast::Stmt::For(f) => {
                if let ast::Expr::Name(t) = &*f.target {
                    env.shadowed.insert(t.id.to_string());
                }
            }
            ast::Stmt::With(w) => {
                for item in &w.items {
                    if let Some(opt) = &item.optional_vars {
                        if let ast::Expr::Name(t) = &**opt {
                            env.shadowed.insert(t.id.to_string());
                        }
                    }
                }
            }
            _ => {}
        }
    }
    for s in body {
        if let ast::Stmt::Assign(a) = s {
            for t in &a.targets {
                if let ast::Expr::Name(n) = t {
                    let key = n.id.to_string();
                    let folded = fold_str(&a.value, &env).or_else(|| const_literal(&a.value));
                    let still_const = folded.is_some_and(|v| env.consts.get(&key) == Some(&v));
                    if !still_const {
                        env.consts.remove(&key);
                        env.shadowed.insert(key);
                    }
                }
            }
        }
    }
    env
}

/// 在模块环境上补充函数体内的赋值，例如配置读取表达式的字面默认值。
fn local_env(module: &ModuleEnv, body: &[ast::Stmt]) -> ModuleEnv {
    let mut env = module.clone();
    for s in body {
        if let ast::Stmt::Assign(a) = s {
            if let ast::Expr::Name(target) = &a.targets[0] {
                let name = target.id.to_string();
                if let Some(v) = fold_str(&a.value, &env).or_else(|| const_literal(&a.value)) {
                    env.consts.insert(name, v);
                } else if let Some(p) = literal_prefix(&a.value, &env) {
                    env.prefixes.insert(name, p);
                }
            }
        }
    }
    env
}

fn const_literal(e: &ast::Expr) -> Option<String> {
    match e {
        ast::Expr::Constant(c) => match &c.value {
            Constant::Str(s) => Some(s.clone()),
            _ => None,
        },
        _ => None,
    }
}

/// 折叠当前作用域中的字符串拼接、格式化字符串和部分路径操作。
/// 整个过程按源码推断，无需执行 Python 或访问文件系统。
fn fold_str(e: &ast::Expr, env: &ModuleEnv) -> Option<String> {
    match e {
        ast::Expr::Constant(c) => match &c.value {
            Constant::Str(s) => Some(s.clone()),
            _ => None,
        },
        ast::Expr::Name(n) => env.consts.get(n.id.as_str()).cloned(),
        ast::Expr::BinOp(b) if matches!(b.op, ast::Operator::Add) => {
            let l = fold_str(&b.left, env)?;
            let r = fold_str(&b.right, env)?;
            Some(l + &r)
        }
        ast::Expr::JoinedStr(js) => {
            let mut out = String::new();
            for v in &js.values {
                out.push_str(&fold_str(v, env)?);
            }
            Some(out)
        }
        ast::Expr::FormattedValue(fv) => fold_str(&fv.value, env),
        ast::Expr::Call(c) => {
            let name = callee_name(&c.func, env)?;
            match name.as_str() {
                "os.path.join" => {
                    let mut parts = Vec::with_capacity(c.args.len());
                    for a in &c.args {
                        parts.push(fold_str(a, env)?);
                    }
                    Some(join_parts(parts))
                }
                // 路径变换按文本推断。符号链接的实际指向由运行环境决定。
                "os.path.dirname" => {
                    let p = fold_str(c.args.first()?, env)?;
                    Some(dirname_of(&p))
                }
                "os.path.abspath" | "os.path.realpath" => {
                    let p = fold_str(c.args.first()?, env)?;
                    Some(if p.starts_with('/') {
                        p
                    } else {
                        format!("/{p}")
                    })
                }
                // `.get` 的字面默认值只是配置缺省时的证据，实际值交给配置扫描和观测。
                _ if name.ends_with(".get") => {
                    let default = c.args.get(1)?;
                    let folded = fold_str(default, env)?;
                    if folded.is_empty() {
                        None
                    } else {
                        Some(folded)
                    }
                }
                _ => None,
            }
        }
        _ => None,
    }
}

fn dirname_of(p: &str) -> String {
    match p.rfind('/') {
        Some(0) => "/".to_string(),
        Some(idx) => p[..idx].to_string(),
        None => ".".to_string(),
    }
}

/// 按 Python 的拼接规则处理绝对段。`.` 和 `..` 交给归一化器。
fn join_parts(parts: Vec<String>) -> String {
    let mut out = String::new();
    for p in parts {
        if p.starts_with('/') {
            out = p;
        } else if out.is_empty() || out.ends_with('/') {
            out.push_str(&p);
        } else {
            out.push('/');
            out.push_str(&p);
        }
    }
    out
}

/// 提取动态表达式开头可静态确认的连续字面文本。
fn literal_prefix(e: &ast::Expr, env: &ModuleEnv) -> Option<String> {
    match e {
        ast::Expr::Constant(c) => match &c.value {
            Constant::Str(s) => Some(s.clone()),
            _ => None,
        },
        ast::Expr::Name(n) => env
            .consts
            .get(n.id.as_str())
            .or_else(|| env.prefixes.get(n.id.as_str()))
            .cloned(),
        ast::Expr::BinOp(b) if matches!(b.op, ast::Operator::Add) => {
            // 右侧可能在运行时继续拼接，只有可完整折叠的左侧用作前缀。
            fold_str(&b.left, env)
        }
        ast::Expr::Call(c) => {
            let callee = callee_name(&c.func, env)?;
            match callee.as_str() {
                "os.path.join" => {
                    let mut out = String::new();
                    let mut cut = false;
                    for a in &c.args {
                        let Some(part) = fold_str(a, env).or_else(|| literal_prefix(a, env)) else {
                            cut = true;
                            break;
                        };
                        if part.is_empty() {
                            continue;
                        }
                        if part.starts_with('/') || out.is_empty() {
                            out = part;
                        } else {
                            if !out.ends_with('/') {
                                out.push('/');
                            }
                            out.push_str(&part);
                        }
                    }
                    if out.is_empty() {
                        None
                    } else {
                        // 保留段边界，避免后续截断已经确认的目录名。
                        if cut && !out.ends_with('/') {
                            out.push('/');
                        }
                        Some(out)
                    }
                }
                // 这里保留已知前缀，宿主上的路径解析留给运行时。
                "os.path.dirname" | "os.path.realpath" | "os.path.abspath" => c
                    .args
                    .first()
                    .and_then(|a| fold_str(a, env).or_else(|| literal_prefix(a, env))),
                _ => None,
            }
        }
        ast::Expr::JoinedStr(js) => {
            let mut out = String::new();
            for v in &js.values {
                match v {
                    ast::Expr::Constant(c) => {
                        if let Constant::Str(s) = &c.value {
                            out.push_str(s);
                        } else {
                            break;
                        }
                    }
                    _ => break,
                }
            }
            if out.is_empty() {
                None
            } else {
                Some(out)
            }
        }
        _ => None,
    }
}

/// 返回绝对路径的完整目录前缀和段数。末尾片段只有以 `/` 结尾时才作为完整段保留。
fn prefix_segments(raw: &str) -> Option<(String, usize)> {
    if !raw.starts_with('/') {
        return None; // 相对前缀不切（workspace 根的相对面留给业务声明）
    }
    let mut segs: Vec<&str> = raw.split('/').filter(|s| !s.is_empty()).collect();
    let incomplete = !raw.ends_with('/');
    if incomplete {
        segs.pop();
    }
    if segs.is_empty() {
        return None;
    }
    Some((format!("/{}", segs.join("/")), segs.len()))
}

fn scheme_default_port(prefix: &str) -> Option<u16> {
    if prefix.starts_with("https://") {
        Some(443)
    } else if prefix.starts_with("http://") {
        Some(80)
    } else {
        None
    }
}

fn expr_line(source: &str, range: &rustpython_parser::text_size::TextRange) -> usize {
    let offset = range.start().to_usize();
    source[..offset.min(source.len())].matches('\n').count() + 1
}

fn parse_error_line(source: &str, e: &ParseError) -> usize {
    let off = e.offset.to_usize();
    source[..off.min(source.len())].matches('\n').count() + 1
}

struct BindCtx<'a> {
    callee: &'a str,
    line_no: usize,
}

enum Resolved {
    Str(String),
    /// 参数序列，解释为命令时首项是程序。
    List(Vec<String>),
    Dyn,
    /// 只能确认开头的字面文本。
    Prefix(String),
    Missing,
}

impl ArgRole {
    fn role_str(&self) -> &'static str {
        match self {
            ArgRole::Path => "路径",
            ArgRole::Url => "URL",
            ArgRole::Endpoint => "端点",
            ArgRole::Exe => "程序",
            ArgRole::Cmd => "命令",
            ArgRole::Mode => "mode",
            ArgRole::Shell => "shell",
            ArgRole::Port => "端口",
        }
    }
}

fn net_face(n: &crate::catalog::NetResource) -> String {
    let proto = n
        .protocol
        .map(|p| p.as_str().to_string())
        .unwrap_or_default();
    let ports = if n.ports.is_empty() {
        "任意端口".to_string()
    } else {
        n.ports
            .iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(",")
    };
    format!(
        "{}.{} {}({proto})",
        Domain::Net.as_str(),
        n.ops
            .iter()
            .map(|o| o.as_str())
            .collect::<Vec<_>>()
            .join("+"),
        ports
    )
}
