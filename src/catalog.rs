//! 读取并匹配语义目录。`symbols` 描述调用、配置键和无法静态解析的工具。
//! `modules` 描述导入时需要的文件和网络资源。目录加载时校验字段、ID 和能力模板。

use crate::domain;
use crate::ir::{Domain, Mode, ObjectKind, Op, Protocol, Scope};
use std::collections::BTreeMap;

/// 前端可用高置信度的符号规则推断授权，低置信度用于审计或诊断。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Confidence {
    High,
    Low,
}

/// 参数在能力推断中的用途。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArgRole {
    Path,
    Url,
    /// 接受 `(host, port)` 元组或列表，例如监听地址。
    Endpoint,
    Exe,
    /// 命令字符串或参数列表，只有定位到绝对路径时才可推断执行能力。
    Cmd,
    Mode,
    /// 执行方式开关，例如 `subprocess` 的 `shell`。
    Shell,
    /// 字面整数端口，可用于配置扫描。
    Port,
}

impl ArgRole {
    /// 配置扫描支持路径、URL 和端口三种取值。
    pub fn is_config_value_role(self) -> bool {
        matches!(self, ArgRole::Path | ArgRole::Url | ArgRole::Port)
    }
}

/// 从目录模板和实参确定能力范围。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CatalogScope {
    /// 含通配字符的路径用 `Glob`，其余用 `Exact`。
    Auto,
    Exact,
    Prefix,
    DomainDefault,
}

/// 导入依赖所需资源的范围。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourceScope {
    Exact,
    Prefix,
}

/// 将匹配的调用及绑定参数转换为能力的规则。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallRule {
    pub id: String,
    /// 精确名称，或以 `*` 结尾的前缀模式，如 `requests.*`。
    pub callee: String,
    pub conf: Confidence,
    pub ir: IrTemplate,
    pub bindings: Vec<CallBinding>,
}

/// 从实参中取出资源值。至少指定位置下标或关键字名之一，位置优先。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallBinding {
    pub role: ArgRole,
    pub at: Option<usize>,
    /// 按优先级列出的关键字名，与调用时的书写顺序无关。
    pub kws: Vec<String>,
    pub required: bool,
    /// `Mode` 角色用此表把模式字符映射为操作，例如 `w` 对应 `write`。
    pub map: BTreeMap<String, String>,
    pub default: Option<String>,
}

/// 根据点分配置键和值生成能力的规则。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigPathRule {
    pub id: String,
    /// `*` 可匹配单个键。模式以 `*` 开头时可匹配任意层级的前缀。
    pub pattern: String,
    pub conf: Confidence,
    pub ir: IrTemplate,
    pub value_role: ArgRole,
}

/// 将无法静态解析的命令标为审计项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FreeformRule {
    pub id: String,
    pub callee: String,
}

/// 能力的固定字段。前端从调用参数或配置中补充具体的资源位置。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IrTemplate {
    pub domain: Domain,
    pub ops: Vec<Op>,
    pub object: ObjectKind,
    pub protocol: Option<Protocol>,
    pub scope: CatalogScope,
    pub mode: Mode,
}

impl IrTemplate {
    pub(crate) fn resolve_scope(&self, path: &str) -> Scope {
        match self.scope {
            CatalogScope::Prefix => Scope::Prefix,
            CatalogScope::DomainDefault => domain::default_scope(self.domain, self.ops[0]),
            CatalogScope::Auto if path.contains(['*', '?', '[']) => Scope::Glob,
            CatalogScope::Auto | CatalogScope::Exact => Scope::Exact,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SymbolEntry {
    Call(CallRule),
    ConfigPath(ConfigPathRule),
    Freeform(FreeformRule),
}

impl SymbolEntry {
    pub fn id(&self) -> &str {
        match self {
            SymbolEntry::Call(r) => &r.id,
            SymbolEntry::ConfigPath(r) => &r.id,
            SymbolEntry::Freeform(r) => &r.id,
        }
    }

    pub fn kind_str(&self) -> &'static str {
        match self {
            SymbolEntry::Call(_) => "call",
            SymbolEntry::ConfigPath(_) => "config_path",
            SymbolEntry::Freeform(_) => "freeform",
        }
    }
}

/// 导入模块时可参考的文件与网络依赖。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleProfile {
    pub id: String,
    /// 匹配模块全名或以点为边界的前缀，例如 `urllib.request`。
    pub module: String,
    pub conf: Confidence,
    /// Python 前端据此生成文件读能力。
    pub fs: Vec<FsResource>,
    /// 网络依赖供诊断使用，实际授权由业务声明。
    pub net: Vec<NetResource>,
    /// 条目的依据或适用条件。
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsResource {
    pub path: String,
    pub scope: ResourceScope,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetResource {
    pub ops: Vec<Op>,
    pub protocol: Option<Protocol>,
    pub ports: Vec<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CatalogError {
    #[error("manifest JSON 解析失败: {0}")]
    Json(String),
    #[error("manifest schema 版本不匹配（期望 2，got {0}）")]
    Version(u64),
    #[error("manifest 缺字段: {0}")]
    MissingField(String),
    #[error("未知域: {0}")]
    UnknownDomain(String),
    #[error("未知操作: {0}")]
    UnknownOp(String),
    #[error("未知对象类别: {0}")]
    UnknownObject(String),
    #[error("未知 scope 规则: {0}")]
    UnknownScope(String),
    #[error("未知参数角色: {0}")]
    UnknownRole(String),
    #[error("未知 mode: {0}")]
    UnknownMode(String),
    #[error("未知置信度: {0}")]
    UnknownConfidence(String),
    #[error("未知资源范围: {0}")]
    UnknownResourceScope(String),
    #[error("参数绑定非法: {0}")]
    BadOverride(String),
    #[error("相容矩阵拒绝: ({domain}, {op}) × {object}")]
    Incompatible {
        domain: String,
        op: String,
        object: String,
    },
    #[error("条目 id 重复: {0}")]
    DupId(String),
}

/// 可供前端查询和合并的语义目录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemanticCatalog {
    pub runtime: String,
    pub symbols: Vec<SymbolEntry>,
    pub modules: Vec<ModuleProfile>,
    /// 明确不涉及资源访问的符号，例如 `os.path.join`。前端将其排除在缺口统计之外。
    pub non_resource: Vec<String>,
}

impl SemanticCatalog {
    /// Python 内置目录由调用规则和独立的运行时模块画像组成。
    pub fn embedded_python() -> Self {
        static CATALOG: std::sync::LazyLock<SemanticCatalog> = std::sync::LazyLock::new(|| {
            let shared = SemanticCatalog::from_json(include_str!("../manifest/python.json"))
                .expect("随仓库验证的 Python 扩展目录");
            let runtime =
                SemanticCatalog::from_json(include_str!("../manifest/python-runtime.json"))
                    .expect("随仓库验证的 Python 运行时种子");
            SemanticCatalog {
                modules: runtime.modules,
                ..shared
            }
        });
        CATALOG.clone()
    }

    pub fn embedded_toolcall() -> Self {
        Self::from_json(include_str!("../manifest/toolcall.json")).expect("随仓库验证的内置目录")
    }

    pub fn embedded_config() -> Self {
        Self::from_json(include_str!("../manifest/nginx.json")).expect("随仓库验证的内置目录")
    }

    /// 读取 schema 2 的 manifest，校验标识符、配置角色和能力模板。
    pub fn from_json(text: &str) -> Result<Self, CatalogError> {
        let raw: RawManifest =
            serde_json::from_str(text).map_err(|e| CatalogError::Json(e.to_string()))?;
        if raw.schema != 2 {
            return Err(CatalogError::Version(raw.schema.max(0) as u64));
        }
        if raw.runtime.is_empty() {
            return Err(CatalogError::MissingField("runtime 为空".into()));
        }
        let mut symbols = Vec::with_capacity(raw.symbols.len());
        for e in raw.symbols {
            symbols.push(parse_symbol(e)?);
        }
        let mut modules = Vec::with_capacity(raw.modules.len());
        for m in raw.modules {
            modules.push(parse_module(m)?);
        }
        if let Some(id) = dup_id(symbols.iter().map(SymbolEntry::id)) {
            return Err(CatalogError::DupId(id));
        }
        if let Some(id) = dup_id(modules.iter().map(|m| m.id.as_str())) {
            return Err(CatalogError::DupId(id));
        }
        let mut non_resource: Vec<String> = Vec::new();
        for s in raw.non_resource {
            let s = s.trim();
            if s.is_empty() {
                return Err(CatalogError::MissingField("non_resource 含空串".into()));
            }
            if !non_resource.contains(&s.to_string()) {
                non_resource.push(s.to_string());
            }
        }
        Ok(Self {
            runtime: raw.runtime,
            symbols,
            modules,
            non_resource,
        })
    }

    /// 同类型同 ID 的符号和同 ID 的模块原位覆盖，新条目按输入顺序追加。
    pub fn merge(&mut self, other: Self) {
        for entry in other.symbols {
            let id = entry.id().to_string();
            let kind = entry.kind_str();
            if let Some(slot) = self
                .symbols
                .iter_mut()
                .find(|e| e.id() == id.as_str() && e.kind_str() == kind)
            {
                *slot = entry;
            } else {
                self.symbols.push(entry);
            }
        }
        for profile in other.modules {
            let id = profile.id.clone();
            if let Some(slot) = self.modules.iter_mut().find(|m| m.id == id) {
                *slot = profile;
            } else {
                self.modules.push(profile);
            }
        }
        for s in other.non_resource {
            if !self.non_resource.contains(&s) {
                self.non_resource.push(s);
            }
        }
    }

    /// 精确调用名优先，其次取最长通配前缀。同等匹配取目录中的首项。
    pub fn match_call(&self, callee: &str) -> Option<&CallRule> {
        let mut best: Option<(&CallRule, usize)> = None; // (命中, 具体度)
        for entry in &self.symbols {
            let SymbolEntry::Call(rule) = entry else {
                continue;
            };
            let specificity = if rule.callee == callee {
                usize::MAX
            } else if let Some(prefix) = rule.callee.strip_suffix('*') {
                if callee.starts_with(prefix) {
                    prefix.len()
                } else {
                    continue;
                }
            } else {
                continue;
            };
            if best.is_none_or(|(_, s)| specificity > s) {
                best = Some((rule, specificity));
            }
        }
        best.map(|(r, _)| r)
    }

    /// 按模式段数和通配段数评分，平分时取目录中的首项。
    pub fn match_config_path(&self, path: &str) -> Option<&ConfigPathRule> {
        let mut best: Option<(&ConfigPathRule, usize)> = None;
        for entry in &self.symbols {
            let SymbolEntry::ConfigPath(rule) = entry else {
                continue;
            };
            if pattern_matches(&rule.pattern, path) {
                let score = pattern_score(&rule.pattern);
                if best.is_none_or(|(_, s)| score > s) {
                    best = Some((rule, score));
                }
            }
        }
        best.map(|(r, _)| r)
    }

    /// 精确匹配自由形式工具名，供前端记录盲区。
    pub fn match_freeform(&self, callee: &str) -> Option<&FreeformRule> {
        self.symbols.iter().find_map(|e| match e {
            SymbolEntry::Freeform(rule) if rule.callee == callee => Some(rule),
            _ => None,
        })
    }

    /// 返回模块全名及各级点分前缀匹配的全部画像，保留目录顺序。
    pub fn match_module(&self, module: &str) -> Vec<&ModuleProfile> {
        self.modules
            .iter()
            .filter(|m| {
                module == m.module.as_str() || module.starts_with(&format!("{}.", m.module))
            })
            .collect()
    }

    /// 接受精确符号名或尾部通配，例如 `os.path.*`。
    pub fn is_non_resource(&self, callee: &str) -> bool {
        self.non_resource.iter().any(|p| {
            p == callee
                || p.strip_suffix('*')
                    .is_some_and(|prefix| callee.starts_with(prefix))
        })
    }
}

/// `*` 匹配单个配置段。模式以 `*` 开头时按后缀对齐，例如 `*.root` 也匹配 `root`。
fn pattern_matches(pattern: &str, path: &str) -> bool {
    let p: Vec<&str> = pattern.split('.').collect();
    let s: Vec<&str> = path.split('.').collect();
    if p.first() == Some(&"*") {
        let suffix = &p[1..];
        if s.len() < suffix.len() {
            return false;
        }
        let tail = &s[s.len() - suffix.len()..];
        tail.iter().zip(suffix.iter()).all(|(a, b)| a == b)
    } else if p.len() == s.len() {
        p.iter().zip(s.iter()).all(|(a, b)| *a == "*" || a == b)
    } else {
        false
    }
}

fn pattern_score(pattern: &str) -> usize {
    let segs: Vec<&str> = pattern.split('.').collect();
    segs.len() * 10 - segs.iter().filter(|s| **s == "*").count()
}

fn dup_id<'a>(ids: impl Iterator<Item = &'a str>) -> Option<String> {
    let mut seen: Vec<&str> = Vec::new();
    for id in ids {
        if seen.contains(&id) {
            return Some(id.to_string());
        }
        seen.push(id);
    }
    None
}

// 反序列化类型保留清单的原始字段，加载后统一转换并校验。

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawManifest {
    schema: i64,
    runtime: String,
    #[serde(default)]
    symbols: Vec<RawSymbol>,
    #[serde(default)]
    modules: Vec<RawModule>,
    #[serde(default)]
    non_resource: Vec<String>,
}

#[derive(serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum RawSymbol {
    Call(RawCall),
    ConfigPath(RawConfigPath),
    Freeform(RawFreeform),
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCall {
    id: String,
    callee: String,
    conf: String,
    ir: RawIr,
    #[serde(default)]
    args: Vec<RawArg>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfigPath {
    id: String,
    pattern: String,
    conf: String,
    ir: RawIr,
    value_role: String,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFreeform {
    id: String,
    callee: String,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawArg {
    role: String,
    #[serde(default)]
    at: Option<usize>,
    #[serde(default)]
    kws: Vec<String>,
    #[serde(default)]
    required: bool,
    #[serde(default)]
    map: BTreeMap<String, String>,
    #[serde(default)]
    default: Option<String>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawIr {
    domain: String,
    #[serde(default)]
    ops: Vec<String>,
    object: String,
    #[serde(default)]
    protocol: Option<String>,
    scope: String,
    mode: String,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawModule {
    id: String,
    module: String,
    conf: String,
    #[serde(default)]
    fs: Vec<RawFsResource>,
    #[serde(default)]
    net: Vec<RawNetResource>,
    #[serde(default)]
    note: Option<String>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFsResource {
    path: String,
    scope: String,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawNetResource {
    #[serde(default)]
    ops: Vec<String>,
    #[serde(default)]
    protocol: Option<String>,
    #[serde(default)]
    ports: Vec<u16>,
}

fn parse_symbol(raw: RawSymbol) -> Result<SymbolEntry, CatalogError> {
    match raw {
        RawSymbol::Call(c) => Ok(SymbolEntry::Call(CallRule {
            id: c.id,
            callee: c.callee,
            conf: parse_conf(&c.conf)?,
            ir: parse_ir(c.ir)?,
            bindings: c
                .args
                .into_iter()
                .map(parse_arg)
                .collect::<Result<_, _>>()?,
        })),
        RawSymbol::ConfigPath(c) => {
            let value_role = parse_role(&c.value_role)?;
            if !value_role.is_config_value_role() {
                return Err(CatalogError::BadOverride(format!(
                    "config_path 的 value_role 只支持 path/url/port，got {}",
                    c.value_role
                )));
            }
            Ok(SymbolEntry::ConfigPath(ConfigPathRule {
                id: c.id,
                pattern: c.pattern,
                conf: parse_conf(&c.conf)?,
                ir: parse_ir(c.ir)?,
                value_role,
            }))
        }
        RawSymbol::Freeform(f) => Ok(SymbolEntry::Freeform(FreeformRule {
            id: f.id,
            callee: f.callee,
        })),
    }
}

fn parse_module(raw: RawModule) -> Result<ModuleProfile, CatalogError> {
    let mut fs = Vec::with_capacity(raw.fs.len());
    for r in raw.fs {
        if r.path.is_empty() {
            return Err(CatalogError::MissingField("fs.path 为空".into()));
        }
        fs.push(FsResource {
            path: r.path,
            scope: match r.scope.as_str() {
                "exact" => ResourceScope::Exact,
                "prefix" => ResourceScope::Prefix,
                other => {
                    return Err(CatalogError::UnknownResourceScope(other.to_string()));
                }
            },
        });
    }
    let mut net = Vec::with_capacity(raw.net.len());
    for r in raw.net {
        let mut ops = Vec::with_capacity(r.ops.len());
        for op in &r.ops {
            ops.push(Op::parse(op).ok_or_else(|| CatalogError::UnknownOp(op.clone()))?);
        }
        net.push(NetResource {
            ops,
            protocol: parse_protocol(r.protocol.as_deref())?,
            ports: r.ports,
        });
    }
    Ok(ModuleProfile {
        id: raw.id,
        module: raw.module,
        conf: parse_conf(&raw.conf)?,
        fs,
        net,
        note: raw.note,
    })
}

fn parse_protocol(value: Option<&str>) -> Result<Option<Protocol>, CatalogError> {
    value
        .map(|s| Protocol::parse(s).ok_or_else(|| CatalogError::UnknownObject(format!("协议 {s}"))))
        .transpose()
}

fn parse_conf(s: &str) -> Result<Confidence, CatalogError> {
    match s {
        "high" => Ok(Confidence::High),
        "low" => Ok(Confidence::Low),
        other => Err(CatalogError::UnknownConfidence(other.to_string())),
    }
}

fn parse_role(s: &str) -> Result<ArgRole, CatalogError> {
    match s {
        "path" => Ok(ArgRole::Path),
        "url" => Ok(ArgRole::Url),
        "endpoint" => Ok(ArgRole::Endpoint),
        "exe" => Ok(ArgRole::Exe),
        "cmd" => Ok(ArgRole::Cmd),
        "mode" => Ok(ArgRole::Mode),
        "shell" => Ok(ArgRole::Shell),
        "port" => Ok(ArgRole::Port),
        other => Err(CatalogError::UnknownRole(other.to_string())),
    }
}

fn parse_ir(raw: RawIr) -> Result<IrTemplate, CatalogError> {
    if raw.ops.is_empty() {
        return Err(CatalogError::MissingField("ir.ops 不能为空".into()));
    }
    let domain = Domain::parse(&raw.domain)
        .ok_or_else(|| CatalogError::UnknownDomain(raw.domain.clone()))?;
    let object = ObjectKind::parse(&raw.object)
        .ok_or_else(|| CatalogError::UnknownObject(raw.object.clone()))?;
    let mut ops = Vec::with_capacity(raw.ops.len());
    for op in &raw.ops {
        let op = Op::parse(op).ok_or_else(|| CatalogError::UnknownOp(op.clone()))?;
        // 加载时拒绝不相容的模板，避免前端使用时才丢掉目录规则。
        if !domain::compat(domain, op).contains(&object) {
            return Err(CatalogError::Incompatible {
                domain: raw.domain.clone(),
                op: op.as_str().to_string(),
                object: raw.object.clone(),
            });
        }
        ops.push(op);
    }
    let protocol = parse_protocol(raw.protocol.as_deref())?;
    Ok(IrTemplate {
        domain,
        ops,
        object,
        protocol,
        scope: match raw.scope.as_str() {
            "auto" => CatalogScope::Auto,
            "exact" => CatalogScope::Exact,
            "prefix" => CatalogScope::Prefix,
            "domain_default" => CatalogScope::DomainDefault,
            other => return Err(CatalogError::UnknownScope(other.to_string())),
        },
        mode: Mode::parse(&raw.mode).ok_or_else(|| CatalogError::UnknownMode(raw.mode.clone()))?,
    })
}

fn parse_arg(raw: RawArg) -> Result<CallBinding, CatalogError> {
    let role = parse_role(&raw.role)?;
    if raw.at.is_none() && raw.kws.is_empty() {
        return Err(CatalogError::BadOverride(format!(
            "role={} 的定位必须给 at 或 kws 至少一个",
            raw.role
        )));
    }
    if role != ArgRole::Mode && (!raw.map.is_empty() || raw.default.is_some()) {
        return Err(CatalogError::BadOverride(format!(
            "role={} 不允许 map/default（仅 mode 角色）",
            raw.role
        )));
    }
    if let Some(d) = &raw.default {
        if d != "read" && d != "write" {
            return Err(CatalogError::BadOverride(format!(
                "default 只支持 read/write，got {d}"
            )));
        }
    }
    Ok(CallBinding {
        role,
        at: raw.at,
        kws: raw.kws,
        required: raw.required,
        map: raw.map,
        default: raw.default,
    })
}
