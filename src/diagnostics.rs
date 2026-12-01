//! 编译和观测共享的诊断类型。报告保留警告、违规和编译错误，由命令入口决定退出状态。

use crate::ir::CapabilityId;
use std::fmt;

/// 报告和测试使用的稳定警告分类。
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WarningKind {
    /// glob 不可枚举，降级为最近公共前缀
    GlobDegraded,
    /// append 无内核原语，降级为 write
    AppendDegraded,
    /// meta 多数后端无强制位 → 审计级
    MetaAuditOnly,
    /// 在规则集中保留 UDP 条目，并提示旧的 Landlock ABI 无法落实对应限制。
    UdpNotProjectable,
    /// Landlock 网络规则可限制端口，主机条件需由其他机制落实。
    HostNotExpressible,
    /// sys 家族档声明放行（粗粒度）
    FamilyCoarse,
    /// 静态盲区（dlopen / 自由命令 / 未知工具…）
    BlindSpot,
    /// fs 面冲突 / DenyWins 剔除条目
    Conflict,
    /// ref 不可投影
    RefDegraded,
    /// truncate / ioctl_dev 仅 fd 绑定语义
    FdBoundOnly,
    /// scope=Any 不产出规则
    ScopeAnyDropped,
    /// 当前投影无法处理其他系统调用的允许声明。
    SyscallReserved,
    /// 文件拒绝通过收紧允许列表实现，直接投影此类拒绝时仅记录警告。
    FsDenyDerived,
    /// 宿主 ABI 不足（如 unix bind）
    AbiUnsupported,
}

impl WarningKind {
    pub fn as_str(self) -> &'static str {
        match self {
            WarningKind::GlobDegraded => "glob_degraded",
            WarningKind::AppendDegraded => "append_degraded",
            WarningKind::MetaAuditOnly => "meta_audit_only",
            WarningKind::UdpNotProjectable => "udp_not_projectable",
            WarningKind::HostNotExpressible => "host_not_expressible",
            WarningKind::FamilyCoarse => "family_coarse",
            WarningKind::BlindSpot => "blind_spot",
            WarningKind::Conflict => "conflict",
            WarningKind::RefDegraded => "ref_degraded",
            WarningKind::FdBoundOnly => "fd_bound_only",
            WarningKind::ScopeAnyDropped => "scope_any_dropped",
            WarningKind::SyscallReserved => "syscall_reserved",
            WarningKind::FsDenyDerived => "fs_deny_derived",
            WarningKind::AbiUnsupported => "abi_unsupported",
        }
    }
}

impl fmt::Display for WarningKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// 可附有能力 ID 的警告。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Warning {
    pub kind: WarningKind,
    pub capability: Option<CapabilityId>,
    pub detail: String,
}

impl Warning {
    pub fn new(
        kind: WarningKind,
        capability: Option<CapabilityId>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            kind,
            capability,
            detail: detail.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ViolationReason {
    /// 授权被输入信任策略移除。
    TaintDegrade,
    /// 观测能力超出授权范围。
    Unauthorized,
    /// 对熔断项声明 allow
    MeltdownDeclared,
    Other(String),
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Violation {
    #[serde(serialize_with = "serialize_reason")]
    pub reason: ViolationReason,
    pub capability: CapabilityId,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub enum CompileErrorKind {
    /// 执行或系统调用能力的授权和拒绝重叠。
    AllowDenyConflict,
    /// 对熔断档声明 allow
    MeltdownGrant,
    /// 操作与对象类别不相容。
    OpsIncompatible,
}

/// 可导致编译中止的诊断。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct CompileError {
    pub kind: CompileErrorKind,
    pub capability: CapabilityId,
    pub detail: String,
}

fn serialize_reason<S: serde::Serializer>(
    reason: &ViolationReason,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.collect_str(&format_args!("{reason:?}"))
}
