//! 对资源位置作词法归一化。相对路径和 `~` 的基准由调用方提供，符号链接保持字面表示。

use crate::ir::{Object, Protocol};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NormalizeError {
    /// 输入路径为空。
    #[error("路径为空")]
    EmptyPath,
    #[error("路径含 NUL 字节")]
    NulInPath,
    /// 仅支持 `~` 和 `~/…`。指定用户名需要查询宿主，超出词法归一化范围。
    #[error("不支持 `~{0}` 形式的用户主目录展开（只支持 `~` 与 `~/…`）")]
    UnsupportedHomeUser(String),
    #[error("主机不能为空")]
    EmptyHost,
    #[error("端口 `{0}` 不是 0..=65535 的十进制数")]
    InvalidPort(String),
    /// 规范化后的字段不满足对象模型约束。
    #[error("端点对象构造失败: {0}")]
    InvalidObject(crate::ir::ModelError),
}

/// 保存相对路径和 `~` 的解析基准，缺少 home 时两者均使用工作区根。
pub struct Normalizer {
    workspace_root: String,
    home: Option<String>,
}

impl Normalizer {
    pub fn new(workspace_root: impl Into<String>) -> Self {
        Self {
            workspace_root: clean_root(&workspace_root.into()),
            home: None,
        }
    }

    /// 调用方提供用于展开 `~` 的绝对路径。
    pub fn with_home(workspace_root: impl Into<String>, home: impl Into<String>) -> Self {
        Self {
            workspace_root: clean_root(&workspace_root.into()),
            home: Some(home.into()),
        }
    }

    pub fn workspace_root(&self) -> &str {
        &self.workspace_root
    }

    /// 返回绝对路径，消去重复分隔符、`.` 和 `..`，根路径保留 `/`。
    pub fn path(&self, raw: &str) -> Result<String, NormalizeError> {
        resolve(raw, &self.workspace_root, self.home.as_deref())
    }

    /// 主机名转为小写。调用方决定是否为缺省端口补值。
    pub fn host_port(&self, raw: &str) -> Result<(String, Option<u16>), NormalizeError> {
        let s = raw.trim_matches(|c: char| c.is_ascii_whitespace());
        let (host_raw, port) = split_host_port(s)?;
        let host = host_raw.to_ascii_lowercase();
        if host.is_empty() {
            return Err(NormalizeError::EmptyHost);
        }
        Ok((host, port))
    }

    /// Unix 端点按文件路径解析，其他协议按主机和端口解析。
    pub fn endpoint(&self, raw: &str, protocol: Protocol) -> Result<Object, NormalizeError> {
        match protocol {
            Protocol::Unix => {
                let p = self.path(raw)?;
                Object::unix_socket(p).map_err(NormalizeError::InvalidObject)
            }
            _ => {
                let (host, port) = self.host_port(raw)?;
                Object::endpoint(host, port, protocol).map_err(NormalizeError::InvalidObject)
            }
        }
    }
}

fn clean_root(root: &str) -> String {
    if root.is_empty() {
        return "/".to_string();
    }
    let mut segs: Vec<&str> = Vec::new();
    for part in root.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                segs.pop();
            }
            p => segs.push(p),
        }
    }
    if segs.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", segs.join("/"))
    }
}

fn resolve(raw: &str, root: &str, home: Option<&str>) -> Result<String, NormalizeError> {
    if raw.contains('\0') {
        return Err(NormalizeError::NulInPath);
    }
    if raw.is_empty() {
        return Err(NormalizeError::EmptyPath);
    }

    // 先识别原始输入中的 `~`，因而 `\~` 保留字面含义。
    let expanded: String = if let Some(tail) = raw.strip_prefix('~') {
        if tail.is_empty() || tail.starts_with('/') {
            let base = home.unwrap_or(root);
            format!("{base}{tail}")
        } else {
            let user = tail.split('/').next().unwrap_or("").to_string();
            return Err(NormalizeError::UnsupportedHomeUser(user));
        }
    } else {
        raw.to_string()
    };

    let abs = if expanded.starts_with('/') {
        expanded
    } else {
        format!("{root}/{expanded}")
    };

    let mut segs: Vec<String> = Vec::new();
    for part in abs.split('/') {
        if part.is_empty() {
            continue;
        }
        let seg = unescape(part);
        match seg.as_str() {
            "." => {}
            ".." => {
                segs.pop(); // 已在根则忽略（`/..` = `/`）
            }
            _ => segs.push(seg),
        }
    }

    if segs.is_empty() {
        Ok("/".to_string())
    } else {
        Ok(format!("/{}", segs.join("/")))
    }
}

/// 还原转义字符。末尾单独的反斜杠按字面保留。
fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some(n) => out.push(n),
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// 端口用冒号分隔。IPv6 要带端口时必须使用方括号。
fn split_host_port(s: &str) -> Result<(&str, Option<u16>), NormalizeError> {
    if s.starts_with('[') {
        // 括号未闭合时保留整个主机字符串。
        return match s.find(']') {
            Some(end) => {
                let host = &s[1..end];
                let rest = &s[end + 1..];
                if rest.is_empty() {
                    Ok((host, None))
                } else if let Some(p) = rest.strip_prefix(':') {
                    Ok((host, Some(parse_port(p)?)))
                } else {
                    Err(NormalizeError::InvalidPort(rest.to_string()))
                }
            }
            None => Ok((s, None)),
        };
    }
    let colons = s.matches(':').count();
    match colons {
        0 => Ok((s, None)),
        1 => {
            let idx = s.find(':').unwrap();
            let host = &s[..idx];
            if host.is_empty() {
                return Err(NormalizeError::EmptyHost);
            }
            Ok((host, Some(parse_port(&s[idx + 1..])?)))
        }
        _ => Ok((s, None)),
    }
}

fn parse_port(p: &str) -> Result<u16, NormalizeError> {
    p.parse::<u16>()
        .map_err(|_| NormalizeError::InvalidPort(p.to_string()))
}
