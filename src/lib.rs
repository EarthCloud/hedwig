//! 从程序、配置和调用记录生成沙箱规则，并对账运行时观测。
//! [`Capability`] 是前端、编译与审计共享的数据模型。CLI 和 MCP 入口在 [`bridge`]。

pub mod adapters;
pub mod bridge;
pub mod catalog;
pub mod compile;
pub mod diagnostics;
pub mod domain;
pub mod evolve;
pub mod frontends;
pub mod ir;
mod json;
pub mod normalize;
pub mod observe;
pub mod policy;
pub mod sha256;
pub mod trust;

pub use ir::Capability;
