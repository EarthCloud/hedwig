//! 从 ELF 文件提取静态能力和依赖诊断。
//!
//! `goblin` 解析解释器、依赖名称和重定位符号。`.rodata` 路径字面量用于推断读权限。
//! 动态依赖规则使用固定的库目录和链接器缓存。依赖名称、URL 字面量和 API 引用用于诊断。

use super::{FrontendError, FrontendOutcome};
use crate::diagnostics::{Warning, WarningKind};
use crate::ir::{Capability, Domain, Evidence, EvidenceKind, Mode, Object, ObjectKind, Op, Scope};
use crate::normalize::{NormalizeError, Normalizer};
use crate::policy::{is_sensitive_path, BASELINE_EXEC_DENY};

/// 用于生成盲区诊断的重定位符号前缀，覆盖文件、网络、进程和动态加载操作。
const DANGEROUS_API: &[&str] = &[
    // 文件系统面
    "open",
    "openat",
    "creat",
    "unlink",
    "unlinkat",
    "remove",
    "mkdir",
    "mkdirat",
    "rmdir",
    "rename",
    "renameat",
    "truncate",
    "ftruncate",
    "chmod",
    "fchmod",
    "chown",
    "fchown",
    "stat",
    "fstat",
    "lstat",
    "statx",
    "access",
    "readlink",
    "opendir",
    "readdir",
    "closedir",
    "getxattr",
    "setxattr",
    "listxattr",
    "chdir",
    "fchdir",
    "mknod",
    "link",
    "symlink",
    "mount",
    "umount",
    // 网络面
    "socket",
    "connect",
    "bind",
    "listen",
    "accept",
    "send",
    "recv",
    "sendto",
    "recvfrom",
    "getaddrinfo",
    "gethostbyname",
    "getnameinfo",
    "dns",
    // 进程/装载面
    "execve",
    "execvp",
    "execl",
    "execlp",
    "system",
    "popen",
    "posix_spawn",
    "fork",
    "vfork",
    "clone",
    "dlopen",
    "dlmopen",
    "dlclose",
    "loadlibrary",
    "pty",
    "login_tty",
];

pub struct ElfFrontend {
    normalizer: Normalizer,
}

impl ElfFrontend {
    pub fn new(normalizer: Normalizer) -> Self {
        Self { normalizer }
    }

    /// 读取指定 ELF 文件并提取能力和诊断。
    pub fn ingest(&self, path: &str) -> Result<FrontendOutcome, FrontendError> {
        let bytes =
            std::fs::read(path).map_err(|e| FrontendError::Io(format!("读取 {path} 失败: {e}")))?;
        let mut items = Vec::new();
        let mut warnings = Vec::new();
        let loc = format!("elf:{path}");

        let elf: goblin::elf::Elf<'_> =
            goblin::elf::Elf::parse(&bytes).map_err(|e| FrontendError::Unparsable {
                line: 0,
                detail: format!("不是可解析的 ELF: {e}"),
            })?;

        let statically_linked = elf.interpreter.is_none() && elf.libraries.is_empty();

        // PT_INTERP 指定内核执行动态链接程序时启动的解释器。
        if let Some(interp) = elf.interpreter {
            if !interp.is_empty() {
                let abs = self
                    .normalizer
                    .path(interp)
                    .map_err(FrontendError::Normalize)?;
                let obj = Object::at_path(ObjectKind::Exe, abs)
                    .map_err(|e| FrontendError::Normalize(NormalizeError::InvalidObject(e)))?;
                items.push(
                    Capability::single(
                        Domain::Proc,
                        obj,
                        Op::Execute,
                        crate::domain::default_scope(Domain::Proc, Op::Execute),
                        Mode::Allow,
                        vec![Evidence::new(EvidenceKind::Static, &loc).expect("loc 非空")],
                    )
                    .map_err(|e| FrontendError::Normalize(NormalizeError::InvalidObject(e)))?,
                );
            }
        }

        // 执行器先施加限制再调用 execve，因此需要为符合基线的目标生成执行能力。
        let self_abs = self
            .normalizer
            .path(path)
            .unwrap_or_else(|_| path.to_string());
        if BASELINE_EXEC_DENY.contains(&self_abs.as_str()) {
            warnings.push(Warning::new(
                WarningKind::BlindSpot,
                None,
                format!("危险程序不自授（熔断基线）: {self_abs}"),
            ));
        } else if let Ok(obj) = Object::at_path(ObjectKind::Exe, self_abs.clone()) {
            if let Ok(cap) = Capability::single(
                Domain::Proc,
                obj,
                Op::Execute,
                crate::domain::default_scope(Domain::Proc, Op::Execute),
                Mode::Allow,
                vec![Evidence::new(EvidenceKind::Static, &loc).expect("loc 非空")],
            ) {
                items.push(cap);
            }
        }

        // 动态依赖使用固定的标准库目录和加载器缓存。sbx 跳过缺失目录并记录日志。
        if !statically_linked {
            for dir in crate::compile::bootstrap::STANDARD_LIB_DIRS {
                let Ok(obj) = Object::at_path(ObjectKind::Dir, *dir) else {
                    continue;
                };
                if let Ok(cap) = Capability::new(
                    Domain::Fs,
                    obj,
                    [Op::Read, Op::Execute],
                    Scope::Prefix,
                    Mode::Allow,
                    vec![Evidence::new(EvidenceKind::Static, &loc).expect("loc 非空")],
                ) {
                    items.push(cap);
                }
            }
            if let Ok(obj) = Object::at_path(ObjectKind::File, "/etc/ld.so.cache") {
                if let Ok(cap) = Capability::single(
                    Domain::Fs,
                    obj,
                    Op::Read,
                    Scope::Exact,
                    Mode::Allow,
                    vec![Evidence::new(EvidenceKind::Static, &loc).expect("loc 非空")],
                ) {
                    items.push(cap);
                }
            }
            warnings.push(Warning::new(
                WarningKind::BlindSpot,
                None,
                "动态依赖使用标准库目录和 ld.so.cache，未逐项解析共享库路径",
            ));
        }

        // 路径字符串可以用来推断读权限，实际写入由运行时观测补充。
        let rodata_paths = self.collect_rodata(&elf, &bytes);
        for p in &rodata_paths.paths {
            let abs = match self.normalizer.path(p) {
                Ok(x) => x,
                Err(_) => continue,
            };
            // 敏感路径仅记录诊断，以免输入中的字符串扩大授权。
            if is_sensitive_path(&abs) {
                warnings.push(Warning::new(
                    WarningKind::BlindSpot,
                    None,
                    format!(".rodata 命中敏感路径基线，不授权: {abs}"),
                ));
                continue;
            }
            let obj = match Object::at_path(ObjectKind::File, abs) {
                Ok(o) => o,
                Err(_) => continue,
            };
            if let Ok(cap) = Capability::single(
                Domain::Fs,
                obj,
                Op::Read,
                crate::domain::default_scope(Domain::Fs, Op::Read),
                Mode::Allow,
                vec![Evidence::new(EvidenceKind::Static, &loc).expect("loc 非空")],
            ) {
                items.push(cap);
            }
        }
        if !rodata_paths.urls.is_empty() {
            // 此扫描只保留 URL 的默认端口。拦截器按主机匹配，因此这里只记录诊断。
            warnings.push(Warning::new(
                WarningKind::BlindSpot,
                None,
                format!(
                    ".rodata URL 字面量 {} 个（host 不可表达，不产 net 规则；端口线索走观测补采）",
                    rodata_paths.urls.len()
                ),
            ));
        }
        if !rodata_paths.paths.is_empty() {
            warnings.push(Warning::new(
                WarningKind::BlindSpot,
                None,
                format!(
                    ".rodata 路径字面量 {} 个 → fs.read 卡（确定性证据；raw fopen 无读/写模式\n\
                     信息——写面若被沙箱拦截由观测补采，见工单通道）",
                    rodata_paths.paths.len()
                ),
            ));
        }

        // 符号引用只说明存在潜在调用，操作参数由运行时观测补充。
        let dangerous: Vec<String> = self
            .collect_reloc_symbols(&elf)
            .into_iter()
            .filter(|s| DANGEROUS_API.iter().any(|d| *s == *d || s.starts_with(d)))
            .collect();
        if !dangerous.is_empty() {
            warnings.push(Warning::new(
                WarningKind::BlindSpot,
                None,
                format!(
                    "危险 API 引用（重定位符号，仅盲区登记不授权）: {}",
                    dangerous.join(", ")
                ),
            ));
        }

        let names: Vec<String> = elf.libraries.iter().map(|s| s.to_string()).collect();
        if !names.is_empty() {
            warnings.push(Warning::new(
                WarningKind::BlindSpot,
                None,
                format!("DT_NEEDED 依赖名称 {}", names.join(", ")),
            ));
        }

        if statically_linked {
            warnings.push(Warning::new(
                WarningKind::BlindSpot,
                None,
                "静态链接二进制（无解释器/动态依赖）：资源面以 .rodata 与观测补采为准".to_string(),
            ));
        }

        if items.is_empty() && warnings.is_empty() {
            warnings.push(Warning::new(
                WarningKind::BlindSpot,
                None,
                "ELF 输入未产出任何能力（无解释器/非动态链接）",
            ));
        }
        Ok(FrontendOutcome {
            items,
            warnings,
            misses: Vec::new(),
        })
    }

    /// 扫描 `.rodata` 中至少四字节的可打印字符串并分类。
    fn collect_rodata(&self, elf: &goblin::elf::Elf<'_>, bytes: &[u8]) -> RoDataScan {
        let mut out = RoDataScan::default();
        let shstr = &elf.shdr_strtab;
        for sh in &elf.section_headers {
            let name = shstr.get_at(sh.sh_name).unwrap_or("<none>");
            if name != ".rodata" {
                continue;
            }
            let start = sh.sh_offset as usize;
            let end = (start + sh.sh_size as usize).min(bytes.len());
            let data = &bytes[start..end];
            let mut cur = String::new();
            for &b in data {
                if b == 0 {
                    push_rodata_str(&cur, &mut out);
                    cur.clear();
                } else if b.is_ascii_graphic()
                    || b == b' '
                    || b == b'/'
                    || b == b'.'
                    || b == b'-'
                    || b == b'_'
                    || b == b':'
                {
                    cur.push(b as char);
                } else {
                    push_rodata_str(&cur, &mut out);
                    cur.clear();
                }
            }
            push_rodata_str(&cur, &mut out);
        }
        out
    }

    /// 收集动态重定位引用的符号名，去重后按名称排序。
    fn collect_reloc_symbols(&self, elf: &goblin::elf::Elf<'_>) -> Vec<String> {
        let mut names = Vec::new();
        // 用动态符号表下标直接查找名称，避免对每个重定位重新扫描符号表。
        let sym_names: Vec<Option<String>> = elf
            .dynsyms
            .iter()
            .map(|sym| elf.dynstrtab.get_at(sym.st_name).map(|n| n.to_string()))
            .collect();
        for reloc in elf
            .dynrelas
            .iter()
            .chain(elf.dynrels.iter())
            .chain(elf.pltrelocs.iter())
        {
            // ELF 将符号下标 0 保留给未定义符号。
            let idx = reloc.r_sym;
            if idx == 0 {
                continue;
            }
            let Some(Some(name)) = sym_names.get(idx) else {
                continue;
            };
            if !name.is_empty() && !names.contains(name) {
                names.push(name.clone());
            }
        }
        names.sort();
        names
    }
}

/// `.rodata` 中可识别的路径和 URL 端口。
#[derive(Default)]
struct RoDataScan {
    /// 去重后的绝对路径字面量。
    paths: Vec<String>,
    /// 去重后的 URL 默认端口。
    urls: Vec<u16>,
}

/// 将可打印的 ASCII 字符串分类为路径或 URL 端口。
fn push_rodata_str(s: &str, out: &mut RoDataScan) {
    if s.len() < 4 {
        return;
    }
    if let Some(rest) = s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"))
    {
        if rest.is_empty()
            || rest.contains('/') && rest.split('/').next().is_some_and(|h| h.is_empty())
        {
            return;
        }
        let port = if s.starts_with("https://") { 443 } else { 80 };
        if !out.urls.contains(&port) {
            out.urls.push(port);
        }
        return;
    }
    if s.starts_with('/') && s.matches('/').count() >= 1 {
        // 过滤嵌入的帮助文本和格式串，例如 `/DIRED-OPTIONS/ --quoting-style=%s`。
        let noisy = s.chars().any(|c| {
            c.is_whitespace() || matches!(c, '%' | '=' | '"' | '\'' | ',' | ';' | '(' | ')')
        });
        let segs: Vec<&str> = s.split('/').filter(|x| !x.is_empty()).collect();
        if !noisy
            && segs.len() >= 2
            && segs.iter().all(|x| !x.starts_with('-'))
            && !out.paths.contains(&s.to_string())
        {
            out.paths.push(s.to_string());
        }
    }
}
