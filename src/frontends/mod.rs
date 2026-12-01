//! 将不同输入转换成编译器可用的能力和诊断。审计前端提供观测证据，其他前端提供静态或意图证据。

pub mod audit;
pub mod conf;
pub mod config;
pub mod elf;
pub mod python;
pub mod shell;
pub mod toolcall;

use crate::diagnostics::Warning;
use crate::ir::Capability;
use crate::normalize::NormalizeError;

/// 前端交给编译驱动的结果。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FrontendOutcome {
    pub items: Vec<Capability>,
    pub warnings: Vec<Warning>,
    /// 语义目录可补充的符号缺口。
    pub misses: Vec<SymbolMiss>,
}

/// 报告中的目录未命中记录。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct SymbolMiss {
    pub symbol: String,
    pub loc: String,
    pub kind: MissKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MissKind {
    Call,
    Import,
    Tool,
}

impl MissKind {
    pub fn as_str(self) -> &'static str {
        match self {
            MissKind::Call => "call",
            MissKind::Import => "import",
            MissKind::Tool => "tool",
        }
    }
}

/// 无法读取、解析或归一化输入时返回的错误。语义不确定时，前端可返回诊断或审计能力。
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FrontendError {
    /// 输入的结构或语法无法解析。
    #[error("第 {line} 行不是可解析的工具调用: {detail}")]
    Unparsable { line: usize, detail: String },
    /// 无法规范化输入中的资源位置。
    #[error("参数归一化失败: {0}")]
    Normalize(NormalizeError),
    #[error("输入文件读取失败: {0}")]
    Io(String),
}

/// 提取 URL 的主机与端口部分。HTTP 和 HTTPS 分别补全默认端口 80 和 443。
pub(crate) fn split_url(url: &str) -> (&str, Option<u16>) {
    let rest = match url.find("://") {
        Some(i) => &url[i + 3..],
        None => url,
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    let default = if url.starts_with("https://") {
        Some(443)
    } else if url.starts_with("http://") {
        Some(80)
    } else {
        None
    };
    (authority, default)
}
