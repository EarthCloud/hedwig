//! 规则生成使用的系统调用、可执行程序和敏感路径基线。能力模型与这些策略独立。

pub mod exec;
pub mod syscall;

pub use exec::{is_sensitive_path, BASELINE_EXEC_DENY, SENSITIVE_PATHS};
pub use syscall::{
    syscall_tier, SyscallTier, EXTRA_NAMED_SYSCALLS, FAMILY_SYSCALLS, MELTDOWN_GROUPS,
    MELTDOWN_SYSCALLS,
};
