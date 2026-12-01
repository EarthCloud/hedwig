//! 解析拦截器记录的网络和执行事件。批量读取与跳过普通日志是调用方的职责。

use crate::domain;
use crate::ir::{
    Capability, Domain, Evidence, EvidenceKind, Mode, Object, ObjectKind, Op, Protocol,
};
use crate::normalize::{NormalizeError, Normalizer};
use std::fmt;

/// 保留对账所需的事件、操作、目标和原始证据。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRecord {
    pub event: String,
    pub op: String,
    /// 网络地址与端口，或目标程序路径。
    pub target: String,
    /// 原始审计行，供定位观测证据。
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    /// 空行 / 仅空白
    EmptyLine,
    /// `event` 不是 `allow` / `deny`
    UnknownEvent(String),
    /// `op` 不是 `connect` / `bind` / `execve`
    UnknownOp(String),
    /// 目标字段缺失、`host:port` 无法拆分、端口非法
    BadTarget(String),
    Normalize(NormalizeError),
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ParseError::EmptyLine => write!(f, "空行"),
            ParseError::UnknownEvent(e) => write!(f, "未知审计事件: {e}"),
            ParseError::UnknownOp(o) => write!(f, "未知审计操作: {o}"),
            ParseError::BadTarget(t) => write!(f, "目标非法: {t}"),
            ParseError::Normalize(e) => write!(f, "目标归一化失败: {e}"),
        }
    }
}

impl std::error::Error for ParseError {}

/// 解析一条审计行，依次校验事件、操作和目标。接受带 `[SBX-NET]` 标记的拦截器输出。
pub fn parse_audit(line: &str) -> Result<AuditRecord, ParseError> {
    let line = line.trim();
    if line.is_empty() {
        return Err(ParseError::EmptyLine);
    }
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.len() < 4 {
        return Err(ParseError::BadTarget(format!(
            "列数不足（{} 列，期望 ≥4）: {line}",
            tokens.len()
        )));
    }
    // 以标记定位事件起点，兼容无时间戳及带日志前缀的记录。
    let base = tokens
        .iter()
        .position(|t| t.contains("[SBX-NET]"))
        .map(|i| i + 1)
        .unwrap_or(0);
    let (event_tok, op_tok, target) =
        match (tokens.get(base), tokens.get(base + 1), tokens.get(base + 2)) {
            (Some(e), Some(o), Some(t)) => (*e, *o, *t),
            _ => {
                return Err(ParseError::BadTarget(format!(
                    "列数不足（事件起点 {base}，期望 ≥3 列）: {line}"
                )))
            }
        };
    let event = event_tok.to_ascii_lowercase();
    if event != "allow" && event != "deny" {
        return Err(ParseError::UnknownEvent(event_tok.to_string()));
    }
    let op = op_tok.to_ascii_lowercase();
    if !["connect", "bind", "execve"].contains(&op.as_str()) {
        return Err(ParseError::UnknownOp(op_tok.to_string()));
    }
    match op.as_str() {
        "connect" | "bind" => validate_host_port(target)?,
        "execve" => {
            if target.is_empty() {
                return Err(ParseError::BadTarget("execve 目标为空".into()));
            }
        }
        _ => unreachable!("op 已校验为三值之一"),
    }
    Ok(AuditRecord {
        event,
        op,
        target: target.to_string(),
        detail: line.to_string(),
    })
}

/// 生成与授权侧可直接比较的能力 ID。实际允许或拒绝状态保留在原始证据中。
pub fn to_capability(rec: &AuditRecord, n: &Normalizer) -> Result<Capability, ParseError> {
    let loc = rec.detail.clone();
    let evidence = Evidence::new(EvidenceKind::Observed, &loc)
        .map_err(|e| ParseError::Normalize(NormalizeError::InvalidObject(e)))?;

    match rec.op.as_str() {
        "connect" | "bind" => {
            // 日志不区分网络传输协议，按授权侧的 TCP 表示对账。
            let (host, port) = n.host_port(&rec.target).map_err(ParseError::Normalize)?;
            let obj = Object::endpoint(host, port, Protocol::Tcp)
                .map_err(|e| ParseError::Normalize(NormalizeError::InvalidObject(e)))?;
            let op = if rec.op == "connect" {
                Op::Connect
            } else {
                Op::Bind
            };
            Capability::single(
                Domain::Net,
                obj,
                op,
                domain::default_scope(Domain::Net, op),
                Mode::Allow,
                vec![evidence],
            )
            .map_err(|e| ParseError::Normalize(NormalizeError::InvalidObject(e)))
        }
        "execve" => {
            let path = n.path(&rec.target).map_err(ParseError::Normalize)?;
            let obj = Object::at_path(ObjectKind::Exe, path)
                .map_err(|e| ParseError::Normalize(NormalizeError::InvalidObject(e)))?;
            let op = Op::Execute;
            Capability::single(
                Domain::Proc,
                obj,
                op,
                domain::default_scope(Domain::Proc, op),
                Mode::Allow,
                vec![evidence],
            )
            .map_err(|e| ParseError::Normalize(NormalizeError::InvalidObject(e)))
        }
        other => Err(ParseError::UnknownOp(other.to_string())),
    }
}

/// 先校验端口结构和数值范围。主机归一化留到构造观测能力时处理。
fn validate_host_port(target: &str) -> Result<(), ParseError> {
    let s = target.trim();
    if s.is_empty() {
        return Err(ParseError::BadTarget("目标为空".into()));
    }
    let host: &str;
    let port_part: Option<&str>;
    if s.starts_with('[') {
        match s.find(']') {
            Some(end) => {
                host = &s[1..end];
                let rest = &s[end + 1..];
                port_part = rest.strip_prefix(':').filter(|p| !p.is_empty());
            }
            None => {
                host = s;
                port_part = None;
            }
        }
    } else {
        let colons = s.matches(':').count();
        match colons {
            0 => {
                host = s;
                port_part = None;
            }
            1 => {
                let idx = s.find(':').unwrap();
                host = &s[..idx];
                port_part = Some(&s[idx + 1..]);
            }
            _ => {
                // 裸 IPv6，整串为 host
                host = s;
                port_part = None;
            }
        }
    }
    if host.is_empty() {
        return Err(ParseError::BadTarget("host 不能为空".into()));
    }
    if let Some(p) = port_part {
        p.parse::<u16>()
            .map_err(|_| ParseError::BadTarget(format!("端口非法: {p}")))?;
    }
    Ok(())
}
