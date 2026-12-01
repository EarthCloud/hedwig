//! CLI 和 MCP 的入口，共用编译驱动和工单存储。

pub mod cli;
mod mcpserver;

pub use cli::{
    parse_args, run_audit, run_compile, Action, BridgeError, CompileArgs, OutputFormat, RunArgs,
};
