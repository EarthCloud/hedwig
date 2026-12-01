//! 命令行入口及 CLI 与 MCP 共用的编译驱动。
//!
//! 本模块读取输入、探测运行时、写入产物并调用执行器。能力编译由
//! [`crate::compile::compile_capabilities`] 处理，输入和策略由本模块显式传入。

use crate::catalog::SemanticCatalog;
use crate::compile::bootstrap::{blind_spots, bootstrap_capabilities, BootstrapSchema, HostProbe};
use crate::compile::conflict::ConflictPolicy;
use crate::compile::project::{ProjectPolicy, TmpWrite};
use crate::compile::report::CompileReport;
use crate::compile::{compile_capabilities, Compilation};
use crate::diagnostics::Warning;
use crate::evolve::suggestions::{Suggestion, SuggestionStore};
use crate::frontends::audit::AuditFrontend;
use crate::frontends::conf::ConfFrontend;
use crate::frontends::config::ConfigFrontend;
use crate::frontends::elf::ElfFrontend;
use crate::frontends::python::PythonFrontend;
use crate::frontends::shell::ShellFrontend;
use crate::frontends::toolcall::ToolCallFrontend;
use crate::frontends::FrontendOutcome;
use crate::ir::Capability;
use crate::normalize::Normalizer;
use crate::observe::integrity::{diff, Diff};
use crate::observe::parser::{parse_audit, to_capability};
use crate::trust::{TaintExempts, TrustContext, TrustDomain};
use std::fmt;
#[cfg(unix)]
use std::os::unix::process::ExitStatusExt;
use std::process::Command;

const DEFAULT_STORE_PATH: &str = "suggestions.sqlite3";

/// `custom` 供 `sbx` 使用，`nono` 供 nono 使用。
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize, rmcp::schemars::JsonSchema)]
#[serde(rename_all = "lowercase")]
#[schemars(crate = "rmcp::schemars")]
pub enum OutputFormat {
    Custom,
    Nono,
}

/// 主输入的解析方式，CLI 默认使用 `toolcall`。
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize, rmcp::schemars::JsonSchema)]
#[serde(rename_all = "lowercase")]
#[schemars(crate = "rmcp::schemars")]
pub enum FrontendKind {
    Toolcall,
    Python,
    Shell,
    Elf,
    Audit,
    Config,
}

impl FrontendKind {
    pub fn as_str(self) -> &'static str {
        match self {
            FrontendKind::Toolcall => "toolcall",
            FrontendKind::Python => "python",
            FrontendKind::Shell => "shell",
            FrontendKind::Elf => "elf",
            FrontendKind::Audit => "audit",
            FrontendKind::Config => "config",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "toolcall" => Some(FrontendKind::Toolcall),
            "python" => Some(FrontendKind::Python),
            "shell" => Some(FrontendKind::Shell),
            "elf" => Some(FrontendKind::Elf),
            "audit" => Some(FrontendKind::Audit),
            "config" => Some(FrontendKind::Config),
            _ => None,
        }
    }
}

/// CLI 和 MCP 传给编译驱动的输入、策略和产物路径。
pub struct CompileArgs {
    /// 主输入的文件路径，格式由 `frontend` 选择。
    pub input: String,
    /// 输入中相对资源路径的基准，默认是 `/`。
    pub workspace_root: String,
    pub program: String,
    pub program_type: String,
    /// 输入来源的信任域，默认是 `agent`。
    pub trust: TrustDomain,
    pub conflict: ConflictPolicy,
    /// 待解析的能力级豁免。无效条目会使编译返回用法错误。
    pub allow_tainted: Vec<String>,
    pub refresh_bootstrap: bool,
    /// 运行时依赖的选择。Python 前端默认使用 `python3.11`。
    pub runtime: Option<String>,
    /// `~` 的展开基准，由 CLI 从 `HOME` 读取。
    pub home: Option<String>,
    pub frontend: FrontendKind,
    /// 叠加到内置语义目录的 manifest 文件。
    pub catalog_path: Option<String>,
    /// 主输入之外一起扫描的配置文件或目录。
    pub extra_confs: Vec<String>,
    pub format: OutputFormat,
    /// 规则文件路径。CLI 使用 `rules.json`，MCP 可覆盖。
    pub rule_out: String,
    /// 报告文件路径，默认是 `report.json`。
    pub report_out: String,
    /// 刷新运行时依赖时使用的探测器，默认读取宿主路径。
    pub probe: Option<Box<dyn HostProbe>>,
}

impl CompileArgs {
    /// 用默认策略和产物路径初始化编译参数。
    pub fn new(input: impl Into<String>, workspace_root: impl Into<String>) -> Self {
        Self {
            input: input.into(),
            workspace_root: workspace_root.into(),
            program: String::new(),
            program_type: String::new(),
            trust: TrustDomain::Agent,
            conflict: ConflictPolicy::Strict,
            allow_tainted: Vec::new(),
            refresh_bootstrap: false,
            runtime: None,
            home: None,
            frontend: FrontendKind::Toolcall,
            catalog_path: None,
            extra_confs: Vec::new(),
            format: OutputFormat::Custom,
            rule_out: "rules.json".to_string(),
            report_out: "report.json".to_string(),
            probe: None,
        }
    }
}

/// `run` 使用的编译参数、执行器与审计路径。
pub struct RunArgs {
    pub compile: CompileArgs,
    /// `sbx` 可执行文件的路径。
    pub sbx: String,
    /// 网络拦截器路径，空字符串会省略 `-I`。
    pub interpose: String,
    /// 传给 `compile.program` 对应执行目标的参数。
    pub argv: Vec<String>,
    /// 工单数据库路径，CLI 默认使用 `suggestions.sqlite3`。
    pub store_path: String,
    /// `sbx` 和拦截器写入的审计日志路径。
    pub audit_log: String,
}

impl RunArgs {
    /// `sbx -r RULES [-I INTERPOSE] [-o LOG] -- PROGRAM ARGV…`。
    pub fn sbx_command(&self) -> Command {
        let mut command = Command::new(&self.sbx);
        command.args(["-r", &self.compile.rule_out]);
        if !self.interpose.is_empty() {
            command.args(["-I", &self.interpose]);
        }
        if !self.audit_log.is_empty() {
            command.args(["-o", &self.audit_log]);
        }
        command.args(["--", &self.compile.program]).args(&self.argv);
        command
    }
}

/// 解析 argv 后要执行的命令。
pub enum Action {
    Help,
    Compile(CompileArgs),
    Run(RunArgs),
    Report(String),
    Serve,
}

/// 审计对账结果和本次写入的工单。
pub struct RunOutcome {
    pub diff: Diff,
    pub suggestions: Vec<Suggestion>,
    pub store_path: String,
}

/// CLI 和 MCP 共用的编译及审计错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BridgeError {
    /// 参数或输入格式无效。
    Usage(String),
    /// 策略检查阻止生成规则，报告保留已收集的诊断。
    CompileAborted(Box<CompileReport>),
    /// 宿主探测、文件 I/O 或工单存储失败。
    Storage(String),
}

impl BridgeError {
    pub fn exit_code(&self) -> i32 {
        match self {
            BridgeError::Usage(_) => 2,
            BridgeError::CompileAborted(_) => 1,
            BridgeError::Storage(_) => 3,
        }
    }
}

impl fmt::Display for BridgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BridgeError::Usage(m) => write!(f, "用法错误: {m}"),
            BridgeError::CompileAborted(r) => write!(
                f,
                "编译终止：错误 {} 项、违规 {} 项（不产出规则文件）",
                r.errors.len(),
                r.violations.len()
            ),
            BridgeError::Storage(m) => write!(f, "存储/I/O 错误: {m}"),
        }
    }
}

impl std::error::Error for BridgeError {}

/// 只探测已知的解释器、标准库、系统库和链接器缓存路径。
struct HostProbeImpl;

fn normalizer_for(args: &CompileArgs) -> Normalizer {
    match &args.home {
        Some(h) => Normalizer::with_home(&args.workspace_root, h),
        None => Normalizer::new(&args.workspace_root),
    }
}

/// 显式文件直接读取。目录递归扫描已知配置格式，最多取按名称顺序遍历得到的 32 个文件。
fn collect_conf_files(path: &str) -> Result<Vec<String>, BridgeError> {
    const EXT: &[&str] = &[
        "conf",
        "env",
        "ini",
        "cfg",
        "properties",
        "toml",
        "yaml",
        "yml",
    ];
    const LIMIT: usize = 32;
    let p = std::path::Path::new(path);
    if p.is_file() {
        return Ok(vec![path.to_string()]);
    }
    if !p.is_dir() {
        return Err(BridgeError::Storage(format!("配置路径不存在: {path}")));
    }
    Ok(walkdir::WalkDir::new(p)
        .sort_by_file_name()
        .into_iter()
        .filter_map(Result::ok)
        .filter(|entry| {
            let path = entry.path();
            !entry.file_type().is_dir()
                && (path.file_name().is_some_and(|name| name == ".env")
                    || path
                        .extension()
                        .and_then(|ext| ext.to_str())
                        .is_some_and(|ext| EXT.contains(&ext)))
        })
        .take(LIMIT)
        .map(|entry| entry.path().to_string_lossy().into_owned())
        .collect())
}

impl HostProbe for HostProbeImpl {
    fn interpreter_path(&self, runtime: &str) -> Option<String> {
        let p = format!("/usr/bin/{runtime}");
        if std::path::Path::new(&p).exists() {
            Some(p)
        } else {
            None
        }
    }

    fn stdlib_dirs(&self, runtime: &str) -> Vec<String> {
        let p = format!("/usr/lib/{runtime}");
        if std::path::Path::new(&p).is_dir() {
            vec![p]
        } else {
            Vec::new()
        }
    }

    fn ld_cache_targets(&self) -> Vec<String> {
        if std::path::Path::new("/etc/ld.so.cache").exists() {
            vec!["/etc/ld.so.cache".to_string()]
        } else {
            Vec::new()
        }
    }

    fn lib_dirs(&self) -> Vec<String> {
        crate::compile::bootstrap::STANDARD_LIB_DIRS
            .iter()
            .filter(|d| std::path::Path::new(d).is_dir())
            .map(|d| (*d).to_string())
            .collect()
    }
}

/// 合并前端能力与运行时依赖，再编译并写入规则和报告。
/// 合并后的能力统一应用信任策略。
pub fn run_compile(args: &CompileArgs) -> Result<CompileReport, BridgeError> {
    // ELF 前端直接读取二进制，其余前端接收文本。
    let raw = if args.frontend == FrontendKind::Elf {
        args.input.clone()
    } else {
        std::fs::read_to_string(&args.input)
            .map_err(|e| BridgeError::Storage(format!("读取输入 {} 失败: {e}", args.input)))?
    };
    let exempts = TaintExempts::parse(&args.allow_tainted)
        .map_err(|e| BridgeError::Usage(format!("--allow-tainted 解析失败: {e}")))?;

    let normalizer = normalizer_for(args);
    let outcome = match args.frontend {
        FrontendKind::Toolcall => {
            let catalog = load_catalog(args, SemanticCatalog::embedded_toolcall())?;
            ToolCallFrontend::with_catalog(normalizer, catalog).ingest(&raw)
        }
        FrontendKind::Python => {
            let catalog = load_catalog(args, SemanticCatalog::embedded_python())?;
            PythonFrontend::new(normalizer, catalog)
                .with_source_path(&args.input)
                .ingest(&raw)
        }
        FrontendKind::Shell => ShellFrontend::new(normalizer).ingest(&raw),
        FrontendKind::Elf => ElfFrontend::new(normalizer).ingest(&raw),
        FrontendKind::Audit => AuditFrontend::new(normalizer).ingest(&raw),
        FrontendKind::Config => {
            let catalog = load_catalog(args, SemanticCatalog::embedded_config())?;
            ConfigFrontend::new(normalizer, catalog).ingest(&raw)
        }
    };
    let FrontendOutcome {
        items: mut caps,
        warnings: mut all_warnings,
        misses: mut all_misses,
    } = outcome
        .map_err(|e| BridgeError::Usage(format!("{} 前端解析失败: {e}", args.frontend.as_str())))?;

    if !args.extra_confs.is_empty() {
        let conf = ConfFrontend::new(normalizer_for(args));
        for path in &args.extra_confs {
            for file in collect_conf_files(path)? {
                let text = std::fs::read_to_string(&file)
                    .map_err(|e| BridgeError::Storage(format!("读取配置 {file} 失败: {e}")))?;
                let FrontendOutcome {
                    items,
                    warnings,
                    misses,
                } = conf
                    .ingest_path(&file, &text)
                    .map_err(|e| BridgeError::Usage(format!("conf 前端解析失败（{file}）: {e}")))?;
                caps.extend(items);
                all_warnings.extend(warnings);
                all_misses.extend(misses);
            }
        }
    }

    // 选定运行时后加载内置基线，刷新时再补充宿主路径。
    let runtime = args
        .runtime
        .as_deref()
        .or((args.frontend == FrontendKind::Python).then_some("python3.11"));
    if let Some(runtime) = runtime {
        let schema = if args.refresh_bootstrap {
            let probe = args.probe.as_deref().unwrap_or(&HostProbeImpl);
            Some(
                BootstrapSchema::refresh(runtime, probe)
                    .map_err(|e| BridgeError::Storage(format!("bootstrap 刷新失败: {e}")))?,
            )
        } else {
            BootstrapSchema::embedded(runtime)
        };
        if let Some(schema) = schema {
            caps.extend(
                bootstrap_capabilities(&schema).map_err(|e| BridgeError::Storage(e.to_string()))?,
            );
        }
        if args.refresh_bootstrap {
            all_warnings.extend(blind_spots());
            all_warnings.push(Warning::new(
                crate::diagnostics::WarningKind::BlindSpot,
                None,
                format!("bootstrap schema 刷新完成: runtime={runtime}"),
            ));
        }
    }

    let trust = TrustContext {
        domain: args.trust,
        workspace_root: args.workspace_root.clone(),
        exempts,
    };
    let project = ProjectPolicy {
        program: effective_program(args),
        program_type: effective_program_type(args),
        tmp_write: match args.trust {
            TrustDomain::Trusted | TrustDomain::Agent => TmpWrite::Both,
            TrustDomain::Web | TrustDomain::Doc => TmpWrite::TmpOnly,
        },
        exec_target: policy_program(args),
    };
    let Compilation { rules, mut report } =
        match compile_capabilities(&caps, &trust, args.conflict, &project) {
            Ok(compiled) => compiled,
            Err(mut report) => {
                all_warnings.append(&mut report.warnings);
                report.warnings = all_warnings;
                write_report(&args.report_out, &report);
                return Err(BridgeError::CompileAborted(report));
            }
        };
    all_warnings.append(&mut report.warnings);
    let rules_text = match args.format {
        OutputFormat::Custom => rules.to_custom_json(),
        OutputFormat::Nono => crate::adapters::nono::to_nono(&rules).map(|output| {
            all_warnings.extend(output.warnings);
            output.text
        }),
    }
    .map_err(|e| BridgeError::Storage(format!("规则 JSON 序列化失败: {e}")))?;
    report.warnings = all_warnings;
    report.manifest_misses = all_misses;
    std::fs::write(&args.rule_out, rules_text)
        .map_err(|e| BridgeError::Storage(format!("写规则文件 {} 失败: {e}", args.rule_out)))?;
    write_report(&args.report_out, &report);
    Ok(report)
}

/// 用户 manifest 中的同 ID 条目覆盖内置条目。
fn load_catalog(
    args: &CompileArgs,
    embedded: SemanticCatalog,
) -> Result<SemanticCatalog, BridgeError> {
    let mut catalog = embedded;
    if let Some(path) = &args.catalog_path {
        let text = std::fs::read_to_string(path)
            .map_err(|e| BridgeError::Storage(format!("读目录 {path} 失败: {e}")))?;
        let user = SemanticCatalog::from_json(&text)
            .map_err(|e| BridgeError::Usage(format!("目录解析失败: {e}")))?;
        catalog.merge(user);
    }
    Ok(catalog)
}

fn write_report(path: &str, report: &CompileReport) {
    let text = match report.to_json() {
        Ok(text) => text,
        Err(e) => {
            eprintln!("警告: 序列化报告 {path} 失败: {e}");
            return;
        }
    };
    if let Err(e) = std::fs::write(path, text) {
        eprintln!("警告：写报告 {} 失败: {e}", path);
    }
}

/// 规则元数据使用目标程序名，默认记录 Python 解释器或输入路径。
fn effective_program(args: &CompileArgs) -> String {
    if args.program.is_empty() {
        match args.frontend {
            FrontendKind::Python => {
                let rt = args.runtime.as_deref().unwrap_or("python3");
                format!("/usr/bin/{rt}")
            }
            _ => args.input.clone(),
        }
    } else {
        args.program.clone()
    }
}

/// 将显式目标或 Python 解释器加入执行白名单。其余执行权限来自能力卡。
fn policy_program(args: &CompileArgs) -> Option<String> {
    if !args.program.is_empty() {
        return Some(args.program.clone());
    }
    match args.frontend {
        FrontendKind::Python => {
            let rt = args.runtime.as_deref().unwrap_or("python3");
            Some(format!("/usr/bin/{rt}"))
        }
        _ => None,
    }
}

/// 规则元数据的程序类型默认取前端名称。
fn effective_program_type(args: &CompileArgs) -> String {
    if args.program_type.is_empty() {
        args.frontend.as_str().to_string()
    } else {
        args.program_type.clone()
    }
}

/// 将可识别的审计记录与授权对账，更新报告并持久化待确认工单。
pub fn run_audit(args: &RunArgs, report: &CompileReport) -> Result<RunOutcome, BridgeError> {
    let normalizer = normalizer_for(&args.compile);
    let text = std::fs::read_to_string(&args.audit_log)
        .map_err(|e| BridgeError::Storage(format!("读审计日志 {} 失败: {e}", args.audit_log)))?;

    let mut observed = Vec::new();
    let mut denied_blind: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for line in text.lines() {
        let Ok(rec) = parse_audit(line) else {
            continue;
        };
        match to_capability(&rec, &normalizer) {
            Ok(cap) => {
                // 保留拒绝来源供工单区分动态盲区与其他越界观测。
                if rec.event == "deny" {
                    denied_blind.insert(cap.id().as_str().to_string());
                }
                observed.push(cap);
            }
            Err(e) => {
                // 已识别的审计记录必须归一化成功，才能完成对账。
                return Err(BridgeError::Storage(format!("审计行无法归一化: {e}")));
            }
        }
    }

    let d = diff(&observed, &report.authorized);
    let mut updated = report.clone();
    let used_ids: std::collections::BTreeSet<&str> =
        d.observed.iter().map(|c| c.id().as_str()).collect();
    let used = report
        .authorized
        .iter()
        .filter(|c| used_ids.contains(c.id().as_str()))
        .count();
    updated.tightness.used = used;
    updated.tightness.never_used = report.authorized.len().saturating_sub(used);
    updated.coverage = coverage_rows(&report.authorized, &d.observed);
    write_report(&args.compile.report_out, &updated);
    let mut store =
        SuggestionStore::open(&args.store_path).map_err(|e| BridgeError::Storage(e.to_string()))?;
    let suggestions = store
        .propose(&d, &denied_blind)
        .map_err(|e| BridgeError::Storage(e.to_string()))?;
    Ok(RunOutcome {
        diff: d,
        suggestions,
        store_path: SuggestionStore::database_path(std::path::Path::new(&args.store_path))
            .to_string_lossy()
            .into_owned(),
    })
}

/// 按权限域汇总授权和观测覆盖情况。
fn coverage_rows(
    authorized: &[Capability],
    observed: &[Capability],
) -> Vec<crate::compile::report::CoverageRow> {
    use crate::compile::report::Coverage;
    use crate::ir::Domain;
    let has_auth = |d: Domain| authorized.iter().any(|c| c.domain() == d);
    let has_obs = |d: Domain| observed.iter().any(|c| c.domain() == d);
    Domain::ALL
        .iter()
        .map(|&d| crate::compile::report::CoverageRow {
            domain: d,
            state: match (has_auth(d), has_obs(d)) {
                (true, true) => Coverage::Full,
                (true, false) => Coverage::Partial,
                _ => Coverage::None,
            },
        })
        .collect()
}

/// 解析包含程序名的 argv，并返回命令或用法错误。
pub fn parse_args(argv: &[String]) -> Result<Action, String> {
    let sub = argv
        .get(1)
        .ok_or_else(|| "缺子命令：compile | run | report | serve".to_string())?;
    let mut compile = CompileArgs::new("", "/");
    let mut sbx = "/opt/hedwig/bin/sbx".to_string();
    let mut interpose = "/opt/hedwig/bin/interpose.so".to_string();
    let mut positional = Vec::new();
    let mut help = false;

    for arg in &argv[2..] {
        // run 在程序路径之后把所有参数原样交给执行目标。
        if sub == "run" && positional.len() >= 2 {
            positional.push(arg.clone());
            continue;
        }
        match arg.split_once('=') {
            None if arg == "--refresh-bootstrap" => compile.refresh_bootstrap = true,
            None if arg == "--help" || arg == "-h" => help = true,
            Some(("--resolve", "deny")) => compile.conflict = ConflictPolicy::DenyWins,
            Some(("--resolve", v)) => return Err(format!("--resolve 只支持 deny，got {v:?}")),
            Some(("--allow-tainted", v)) => {
                compile.allow_tainted = v
                    .split(',')
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect();
            }
            Some(("--format", v)) => {
                compile.format = match v {
                    "custom" => OutputFormat::Custom,
                    "nono" => OutputFormat::Nono,
                    other => return Err(format!("未知格式: {other:?}")),
                };
            }
            Some(("--sbx", v)) => sbx = v.to_owned(),
            Some(("--interpose", v)) => interpose = v.to_owned(),
            Some(("--report", v)) => compile.report_out = v.to_owned(),
            Some(("--workspace", v)) => compile.workspace_root = v.to_owned(),
            Some(("--program", v)) => compile.program = v.to_owned(),
            Some(("--program-type", v)) => compile.program_type = v.to_owned(),
            Some(("--trust", v)) => {
                compile.trust =
                    TrustDomain::parse(v).ok_or_else(|| format!("未知信任域: {v:?}"))?;
            }
            Some(("--runtime", v)) => compile.runtime = Some(v.to_owned()),
            Some(("--frontend", v)) => {
                compile.frontend =
                    FrontendKind::parse(v).ok_or_else(|| format!("未知前端: {v:?}"))?;
            }
            Some(("--catalog", v)) => compile.catalog_path = Some(v.to_owned()),
            Some(("--extra", v)) => match v.split_once(':') {
                Some(("conf", "")) => {
                    return Err("--extra=conf: 缺路径（用法 --extra=conf:<文件或目录>）".into());
                }
                Some(("conf", path)) => compile.extra_confs.push(path.to_owned()),
                _ => return Err(format!("未知 --extra 前端: {v:?}（v1 只支持 conf:<路径>）")),
            },
            _ if arg.starts_with('-') => return Err(format!("未知开关: {arg}")),
            _ => positional.push(arg.clone()),
        }
    }
    if help {
        return Ok(Action::Help);
    }

    match sub.as_str() {
        "compile" => match positional.as_slice() {
            [] => Err("compile 缺输入文件（toolcall JSONL）".into()),
            [input] => {
                compile.input.clone_from(input);
                Ok(Action::Compile(compile))
            }
            [_, rest @ ..] => Err(format!("compile 多余位置参数: {rest:?}")),
        },
        "run" => {
            let [input, program, rest @ ..] = positional.as_slice() else {
                return Err("run 缺参数：run <输入.jsonl> <程序> [argv…]".into());
            };
            compile.input.clone_from(input);
            compile.program.clone_from(program);
            Ok(Action::Run(RunArgs {
                compile,
                sbx,
                interpose,
                argv: rest.to_vec(),
                store_path: DEFAULT_STORE_PATH.to_string(),
                audit_log: "audit.log".to_string(),
            }))
        }
        "report" => Ok(Action::Report(compile.report_out)),
        "serve" => Ok(Action::Serve),
        other => Err(format!(
            "未知子命令: {other:?}（compile | run | report | serve）"
        )),
    }
}

fn print_help() {
    println!(
        "hedwig —— Linux 进程级沙箱规则生成器\n\
         \n\
         usage（开关在位置参数之前）:\n\
         \x20 hedwig compile [开关] <input.jsonl>\n\
         \x20 hedwig run [开关] <input.jsonl> <程序> [argv…]\n\
         \x20 hedwig report [--report=report.json]\n\
         \x20 hedwig serve\n\
         \n\
         开关：--workspace=… / --program=… / --program-type=… / --trust=trusted|agent|web|doc\n\
         \x20     --resolve=deny / --allow-tainted=<id,模式串…> / --refresh-bootstrap\n\
         \x20     --format=custom|nono / --frontend=toolcall|python|shell|elf|audit|config\n\
         \x20     --catalog=<目录.json> / --sbx=<路径> / --interpose=<路径> / --report=<路径> / --runtime=<运行时>\n\
         \x20     --extra=conf:<文件或目录>（配置扫描，可重复）\n\
        退出码：0 成功（含风险/警告） / 1 编译终止 / 2 用法错误 / 3 I/O 错误\n\
        run 对账后返回执行器退出码。信号终止时返回 128 + 信号编号。"
    );
}

/// 执行从环境读取的命令并返回进程退出码。
pub fn main() -> i32 {
    let argv: Vec<String> = std::env::args().collect();
    let home = std::env::var("HOME").ok();
    let action = match parse_args(&argv) {
        Ok(a) => a,
        Err(msg) => {
            eprintln!("{msg}");
            return 2;
        }
    };
    match action {
        Action::Help => {
            print_help();
            0
        }
        Action::Compile(mut args) => {
            args.home = home;
            run_compile(&args)
                .map(|r| {
                    print!("{}", r.to_human());
                    0
                })
                .unwrap_or_else(|e| {
                    eprintln!("{e}");
                    e.exit_code()
                })
        }
        Action::Run(mut run) => {
            run.compile.home = home;
            match run_compile(&run.compile) {
                Ok(report) => {
                    let status = match run.sbx_command().status() {
                        Ok(status) => status,
                        Err(e) => {
                            eprintln!("运行 sbx 失败（{}）: {e}", run.sbx);
                            return 3;
                        }
                    };
                    #[cfg(unix)]
                    let code = status
                        .code()
                        .or_else(|| status.signal().map(|n| 128 + n))
                        .unwrap_or(1);
                    #[cfg(not(unix))]
                    let code = status.code().unwrap_or(1);
                    // 非零退出也可能留下有效审计。执行失败时优先保留执行状态。
                    match run_audit(&run, &report) {
                        Ok(out) => {
                            println!(
                                "对账：ok={} 违规={} 建议={}（存储 {}）",
                                out.diff.ok,
                                out.diff.violations.len(),
                                out.suggestions.len(),
                                out.store_path
                            );
                            for s in &out.suggestions {
                                println!(
                                    "工单 [{}] {} {} {}",
                                    s.status.as_str(),
                                    s.origin.as_str(),
                                    s.kind.as_str(),
                                    s.capability
                                );
                            }
                            code
                        }
                        Err(e) => {
                            eprintln!("{e}");
                            if code == 0 {
                                e.exit_code()
                            } else {
                                code
                            }
                        }
                    }
                }
                Err(e) => {
                    eprintln!("{e}");
                    e.exit_code()
                }
            }
        }
        Action::Report(path) => match std::fs::read_to_string(&path) {
            Ok(text) => {
                print!("{text}");
                0
            }
            Err(e) => {
                eprintln!("读报告 {path} 失败: {e}");
                3
            }
        },
        Action::Serve => match crate::bridge::mcpserver::serve(DEFAULT_STORE_PATH.to_owned()) {
            Ok(()) => 0,
            Err(error) => {
                eprintln!("MCP 服务失败: {error}");
                3
            }
        },
    }
}
