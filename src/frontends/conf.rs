//! 从简单的键值配置推断连接、监听和文件能力。键表用来区分已知路径的读写方向。
//! 未知方向的路径会记录诊断。`ingest_path` 还会为业务读取配置文件本身生成能力。

use super::{FrontendError, FrontendOutcome};
use crate::diagnostics::{Warning, WarningKind};
use crate::ir::{
    Capability, Domain, Evidence, EvidenceKind, Mode, Object, ObjectKind, Op, Protocol, Scope,
};
use crate::normalize::Normalizer;

const BIND_KEYS: &[&str] = &[
    "port",
    "http_port",
    "server_port",
    "listen_port",
    "bind_port",
    "app_port",
    "service_port",
    "listen",
];

const WRITE_KEYS: &[&str] = &[
    "log_file",
    "logfile",
    "log_path",
    "log_dir",
    "access_log",
    "error_log",
    "data_dir",
    "datadir",
    "output_dir",
    "outputdir",
    "output_csv",
    "output_file",
    "output_path",
    "report_file",
    "report_dir",
    "result_file",
    "csv_file",
    "data_file",
    "write_path",
    "state_dir",
    "cache_dir",
    "upload_dir",
    "download_dir",
    "backup_dir",
    "spool_dir",
    "tmp_dir",
    "work_dir",
    "runtime_dir",
];

const READ_KEYS: &[&str] = &[
    "input_dir",
    "inputdir",
    "input_file",
    "config_file",
    "conf_file",
    "config_dir",
    "env_file",
    "static_dir",
    "static_root",
    "root_dir",
    "root",
    "template_dir",
    "read_path",
    "cert_file",
    "key_file",
];

pub struct ConfFrontend {
    normalizer: Normalizer,
}

impl ConfFrontend {
    pub fn new(normalizer: Normalizer) -> Self {
        Self { normalizer }
    }

    /// 分析配置文本，适用于调用方只提供内容的情况。
    pub fn ingest_text(&self, raw: &str) -> Result<FrontendOutcome, FrontendError> {
        self.ingest_inner(None, raw)
    }

    /// 额外生成配置文件的读能力，供目标程序加载配置。
    pub fn ingest_path(&self, path: &str, raw: &str) -> Result<FrontendOutcome, FrontendError> {
        self.ingest_inner(Some(path), raw)
    }

    fn ingest_inner(
        &self,
        source_path: Option<&str>,
        raw: &str,
    ) -> Result<FrontendOutcome, FrontendError> {
        let mut items = Vec::new();
        let mut warnings = Vec::new();

        if let Some(path) = source_path {
            let abs = self
                .normalizer
                .path(path)
                .map_err(FrontendError::Normalize)?;
            if let Ok(obj) = Object::at_path(ObjectKind::File, abs) {
                if let Ok(cap) = Capability::single(
                    Domain::Fs,
                    obj,
                    Op::Read,
                    Scope::Exact,
                    Mode::Allow,
                    vec![Evidence::new(EvidenceKind::Static, format!("conf:{path}"))
                        .expect("loc 非空")],
                ) {
                    items.push(cap);
                }
            }
        }

        for (idx, line) in raw.lines().enumerate() {
            let line_no = idx + 1;
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with(['#', ';', '[', '/', '-']) {
                continue;
            }
            let Some((key, value)) = split_kv(trimmed) else {
                continue;
            };
            let key_norm = normalize_key(key);
            let value = clean_value(value);
            if value.is_empty() {
                continue;
            }
            let loc = format!("conf:{line_no}");

            // 地址值优先识别为连接目标，监听键仅在值是端口时生效。
            if let Some((host, port)) = url_target(&self.normalizer, &value) {
                if let Ok(obj) = Object::endpoint(host, port, Protocol::Tcp) {
                    items.extend(self.card(Domain::Net, obj, Op::Connect, Scope::Exact, &loc));
                }
                continue;
            }
            if BIND_KEYS.contains(&key_norm.as_str()) {
                if let Ok(port) = value.parse::<u16>() {
                    if let Ok(obj) = Object::endpoint("0.0.0.0", Some(port), Protocol::Tcp) {
                        items.extend(self.card(Domain::Net, obj, Op::Bind, Scope::Exact, &loc));
                    }
                }
                continue;
            }
            if !value.starts_with('/') {
                continue;
            }
            // 配置值属于静态证据，敏感路径仍需显式授权。
            if crate::policy::is_sensitive_path(&value) {
                warnings.push(Warning::new(
                    WarningKind::BlindSpot,
                    None,
                    format!("配置项 {key}（第 {line_no} 行）命中敏感路径基线，不授权: {value}"),
                ));
                continue;
            }
            let write = WRITE_KEYS.contains(&key_norm.as_str())
                || key_norm.ends_with("_dir") && !READ_KEYS.contains(&key_norm.as_str());
            let read = READ_KEYS.contains(&key_norm.as_str());
            let Ok(abs) = self.normalizer.path(&value) else {
                continue;
            };
            if write {
                let is_dir = key_norm.ends_with("_dir") || value.ends_with('/');
                if is_dir {
                    // 用父目录上的 `mkdir` 能力表达在目录内创建条目的权限。
                    if let Ok(obj) = Object::at_path(ObjectKind::Dir, abs.clone()) {
                        items.extend(self.card(Domain::Fs, obj, Op::Mkdir, Scope::Prefix, &loc));
                    }
                } else if let Ok(obj) = Object::at_path(ObjectKind::File, abs.clone()) {
                    items.extend(self.card(Domain::Fs, obj, Op::Write, Scope::Exact, &loc));
                    // 创建或改名文件还需要父目录权限。
                    if let Some(parent) = parent_dir(&abs) {
                        if let Ok(pobj) = Object::at_path(ObjectKind::Dir, parent) {
                            items.extend(self.card(
                                Domain::Fs,
                                pobj,
                                Op::Mkdir,
                                Scope::Prefix,
                                &loc,
                            ));
                        }
                    }
                }
            } else if read {
                let is_dir = key_norm.ends_with("_dir") || value.ends_with('/');
                let kind = if is_dir {
                    ObjectKind::Dir
                } else {
                    ObjectKind::File
                };
                let scope = if is_dir { Scope::Prefix } else { Scope::Exact };
                if let Ok(obj) = Object::at_path(kind, abs.clone()) {
                    items.extend(self.card(Domain::Fs, obj, Op::Read, scope, &loc));
                }
            } else {
                warnings.push(Warning::new(
                    WarningKind::BlindSpot,
                    None,
                    format!("配置项 {key}（第 {line_no} 行）方向未知，不产卡：{value}"),
                ));
            }
        }

        if items.is_empty() && warnings.is_empty() {
            warnings.push(Warning::new(
                WarningKind::BlindSpot,
                None,
                "配置扫描未取得可产卡的条目（无 URL / 路径值）",
            ));
        }
        Ok(FrontendOutcome {
            items,
            warnings,
            misses: Vec::new(),
        })
    }

    fn card(
        &self,
        domain: Domain,
        obj: Object,
        op: Op,
        scope: Scope,
        loc: &str,
    ) -> Vec<Capability> {
        Capability::single(
            domain,
            obj,
            op,
            scope,
            Mode::Allow,
            vec![Evidence::new(EvidenceKind::Static, loc).expect("loc 非空")],
        )
        .map(|c| vec![c])
        .unwrap_or_default()
    }
}

/// 接受 `K = V` 和 `K: V`。键名形状检查用于跳过普通文本。
fn split_kv(line: &str) -> Option<(&str, &str)> {
    let pos = line.find(['=', ':'])?;
    let key = line[..pos].trim();
    let value = line[pos + 1..].trim();
    if key.is_empty() || value.is_empty() {
        return None;
    }
    let mut chars = key.chars();
    let first = chars.next()?;
    if !(first.is_ascii_alphabetic() || first == '_') {
        return None;
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-')) {
        return None;
    }
    Some((key, value))
}

fn normalize_key(key: &str) -> String {
    key.to_ascii_lowercase().replace(['-', '.'], "_")
}

/// 处理常见引号、行尾注释和尾逗号，适用于此处的简单键值扫描。
fn clean_value(value: &str) -> String {
    let mut v = value.trim().to_string();
    if let Some(idx) = v.find(" #") {
        v.truncate(idx);
    }
    let v = v.trim().trim_end_matches(',').trim();
    let v = v.strip_prefix('"').unwrap_or(v);
    let v = v.strip_suffix('"').unwrap_or(v);
    let v = v.strip_prefix('\'').unwrap_or(v);
    v.strip_suffix('\'').unwrap_or(v).trim().to_string()
}

fn url_target(n: &Normalizer, value: &str) -> Option<(String, Option<u16>)> {
    if value.contains("://") {
        let (authority, default_port) = super::split_url(value);
        if authority.is_empty() {
            return None;
        }
        let (host, port) = n.host_port(authority).ok()?;
        return Some((host, port.or(default_port)));
    }
    // 无 URL 协议时，只将带端口的 IPv4 地址识别为连接目标。
    let (head, tail) = value.split_once(':')?;
    let host_ok = head.split('.').count() == 4 && head.split('.').all(|s| s.parse::<u8>().is_ok());
    if host_ok {
        if let Ok(port) = tail.trim().parse::<u16>() {
            return Some((head.to_string(), Some(port)));
        }
    }
    None
}

fn parent_dir(path: &str) -> Option<String> {
    let idx = path.rfind('/')?;
    if idx == 0 {
        return None;
    }
    Some(path[..idx].to_string())
}
