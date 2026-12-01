//! 能力和对象的构造校验错误。可投影能力的降级由编译器诊断。

use super::enums::{Domain, ObjectKind, Op};

/// 构造期校验失败。
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ModelError {
    /// 证据位置为空或纯空白
    #[error("证据位置 loc 不能为空或纯空白")]
    EmptyEvidenceLoc,
    /// 能力至少需要一个来源证据。
    #[error("lineage 不能为空（C3 可溯源）")]
    EmptyLineage,
    /// 操作集为空
    #[error("操作集不能为空")]
    EmptyOps,
    /// 操作不属于该域词表
    #[error("操作 {op} 不属于 {domain} 域词表")]
    OpNotInDomain { domain: Domain, op: Op },
    /// 相容矩阵拒绝：(域, 操作) × 对象类别
    #[error("相容矩阵拒绝：({domain}, {op}) × {kind}")]
    Incompatible {
        domain: Domain,
        op: Op,
        kind: ObjectKind,
    },
    /// tcp/udp 端点至少要有 host 或 port
    #[error("tcp/udp 端点至少要有 host 或 port（port=None 表示任意）")]
    EndpointNeedsHostOrPort,
    /// unix 端点必须带 path（AF_UNIX 即路径）
    #[error("unix 端点必须带 path（AF_UNIX 即路径）")]
    UnixEndpointNeedsPath,
    /// unix 端点不得带 host/port
    #[error("unix 端点不得带 host/port")]
    UnixEndpointHasHostOrPort,
    /// tcp/udp 端点不得带 path（path 只用于 unix 端点；且它不参与语义却会进 id 键）
    #[error("tcp/udp 端点不得带 path（path 只用于 unix 端点）")]
    EndpointHasUnexpectedPath,
    /// syscall 对象必须带 syscall 名
    #[error("syscall 对象必须带 syscall 名")]
    SyscallNeedsName,
    /// syscall 对象不得带 path/host/port
    #[error("syscall 对象不得带 path/host/port")]
    SyscallObjectHasLocation,
    /// fs/proc 对象必须带 path
    #[error("fs/proc 对象必须带 path")]
    LocationNeedsPath,
    /// fs/proc 对象不得带 host/port
    #[error("fs/proc 对象不得带 host/port")]
    LocationHasHostOrPort,
    /// 非 endpoint 对象的协议只能是 any
    #[error("非 endpoint 对象的协议只能是 any")]
    NonEndpointProtocol,
}
