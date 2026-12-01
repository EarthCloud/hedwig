//! 将内置基线和可选的宿主探测结果转成运行时依赖能力。

use crate::diagnostics::{Warning, WarningKind};
use crate::ir::{Capability, Domain, Evidence, EvidenceKind, Mode, Object, ObjectKind, Op, Scope};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum SchemaEntry {
    /// 运行解释器需要读取和执行权限。
    Interpreter(String),
    /// 标准库目录只授子树读取权限。
    StdlibDir(String),
    LdCache(String),
    /// 动态库目录需要子树读取和执行权限。
    LibDir(String),
}

/// 覆盖常见发行版的系统库目录。执行器会跳过宿主上缺失的目录。
pub const STANDARD_LIB_DIRS: &[&str] = &[
    "/lib64",
    "/usr/lib64",
    "/usr/local/lib64",
    "/lib/x86_64-linux-gnu",
    "/usr/lib/x86_64-linux-gnu",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootstrapSchema {
    pub runtime: String,
    pub entries: Vec<SchemaEntry>,
}

/// 调用方提供宿主探测，实现可替换以便测试。
pub trait HostProbe {
    fn interpreter_path(&self, runtime: &str) -> Option<String>;
    fn stdlib_dirs(&self, runtime: &str) -> Vec<String>;
    fn ld_cache_targets(&self) -> Vec<String>;
    /// 系统库目录是可选的探测结果。
    fn lib_dirs(&self) -> Vec<String> {
        Vec::new()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SchemaError {
    #[error("未知运行时: {0}")]
    UnknownRuntime(String),
    #[error("schema 无条目")]
    EmptyEntries,
    #[error("schema 条目非法: {0}")]
    BadEntry(String),
}

impl BootstrapSchema {
    /// 查询指定运行时的内置基线。调用方可以选择对未收录的运行时尝试宿主探测。
    pub fn embedded(runtime: &str) -> Option<Self> {
        let (interp, stdlib) = match runtime {
            "python3.10" => ("/usr/bin/python3.10", "/usr/lib/python3.10"),
            "python3.11" => ("/usr/bin/python3.11", "/usr/lib/python3.11"),
            "python3.12" => ("/usr/bin/python3.12", "/usr/lib/python3.12"),
            _ => return None,
        };
        Some(Self {
            runtime: runtime.to_string(),
            entries: vec![
                SchemaEntry::Interpreter(interp.to_string()),
                SchemaEntry::StdlibDir(stdlib.to_string()),
                SchemaEntry::LdCache("/etc/ld.so.cache".to_string()),
            ]
            .into_iter()
            .chain(
                STANDARD_LIB_DIRS
                    .iter()
                    .map(|d| SchemaEntry::LibDir((*d).to_string())),
            )
            .collect(),
        })
    }

    /// 补充宿主探测结果并排序去重。没有内置基线时，宿主必须能定位解释器。
    pub fn refresh(runtime: &str, probe: &dyn HostProbe) -> Result<Self, SchemaError> {
        let mut schema = Self::embedded(runtime).unwrap_or_else(|| Self {
            runtime: runtime.to_string(),
            entries: Vec::new(),
        });
        if let Some(p) = probe.interpreter_path(runtime) {
            schema.entries.push(SchemaEntry::Interpreter(p));
        } else if schema.entries.is_empty() {
            return Err(SchemaError::UnknownRuntime(runtime.to_string()));
        }
        schema.entries.extend(
            probe
                .stdlib_dirs(runtime)
                .into_iter()
                .map(SchemaEntry::StdlibDir),
        );
        schema.entries.extend(
            probe
                .ld_cache_targets()
                .into_iter()
                .map(SchemaEntry::LdCache),
        );
        schema
            .entries
            .extend(probe.lib_dirs().into_iter().map(SchemaEntry::LibDir));
        schema.entries.sort();
        schema.entries.dedup();
        Ok(schema)
    }
}

/// 生成供编译器统一应用信任策略的读和执行能力。
pub fn bootstrap_capabilities(schema: &BootstrapSchema) -> Result<Vec<Capability>, SchemaError> {
    let mut caps = Vec::new();
    let loc = format!("bootstrap:{}", schema.runtime);
    for entry in &schema.entries {
        match entry {
            SchemaEntry::Interpreter(path) => {
                caps.push(fs_read(path, ObjectKind::File, Scope::Exact, &loc)?);
                let obj = Object::at_path(ObjectKind::Exe, path)
                    .map_err(|e| SchemaError::BadEntry(e.to_string()))?;
                caps.push(
                    Capability::single(
                        Domain::Proc,
                        obj,
                        Op::Execute,
                        Scope::Exact,
                        Mode::Allow,
                        vec![Evidence::new(EvidenceKind::Static, &loc).expect("loc 非空")],
                    )
                    .map_err(|e| SchemaError::BadEntry(e.to_string()))?,
                );
            }
            SchemaEntry::StdlibDir(path) => {
                caps.push(fs_read(path, ObjectKind::Dir, Scope::Prefix, &loc)?);
            }
            SchemaEntry::LdCache(path) => {
                caps.push(fs_read(path, ObjectKind::File, Scope::Exact, &loc)?);
            }
            SchemaEntry::LibDir(path) => {
                caps.push(fs_read_exec(path, Scope::Prefix, &loc)?);
            }
        }
    }
    if caps.is_empty() {
        return Err(SchemaError::EmptyEntries);
    }
    Ok(caps)
}

fn fs_read(
    path: &str,
    kind: ObjectKind,
    scope: Scope,
    loc: &str,
) -> Result<Capability, SchemaError> {
    let obj = Object::at_path(kind, path).map_err(|e| SchemaError::BadEntry(e.to_string()))?;
    Capability::single(
        Domain::Fs,
        obj,
        Op::Read,
        scope,
        Mode::Allow,
        vec![Evidence::new(EvidenceKind::Static, loc).expect("loc 非空")],
    )
    .map_err(|e| SchemaError::BadEntry(e.to_string()))
}

fn fs_read_exec(path: &str, scope: Scope, loc: &str) -> Result<Capability, SchemaError> {
    let obj =
        Object::at_path(ObjectKind::Dir, path).map_err(|e| SchemaError::BadEntry(e.to_string()))?;
    Capability::new(
        Domain::Fs,
        obj,
        [Op::Read, Op::Execute],
        scope,
        Mode::Allow,
        vec![Evidence::new(EvidenceKind::Static, loc).expect("loc 非空")],
    )
    .map_err(|e| SchemaError::BadEntry(e.to_string()))
}

/// 提醒调用方通过运行时审计补充这些未知依赖。
pub fn blind_spots() -> Vec<Warning> {
    [
        "dlopen/dlmopen：进程内动态装载无法静态枚举",
        "ctypes：libffi 动态类型调用",
        "JIT：解释器即时编译 / 字节码生成",
        "插件加载：C 扩展 / .so 插件",
        "schema 未覆盖的库目录（宿主 ld 缓存中未入 entries 者）",
    ]
    .iter()
    .map(|d| {
        Warning::new(
            WarningKind::BlindSpot,
            None,
            format!("{d} —— 默认拒绝 + 审计补采标记"),
        )
    })
    .collect()
}
