//! 将系统调用划入常驻拒绝、家族规则和普通声明三类，供冲突检查及投影使用。

/// 按用途分组的常驻拒绝项。变更时同步下面供编译器使用的平面列表。
pub const MELTDOWN_GROUPS: &[(&str, &[&str])] = &[
    (
        "namespace_escape",
        &[
            "mount",
            "umount2",
            "pivot_root",
            "chroot",
            "setns",
            "unshare",
        ],
    ),
    (
        "kernel_surface",
        &[
            "bpf",
            "perf_event_open",
            "keyctl",
            "init_module",
            "finit_module",
            "delete_module",
            "kexec_load",
            "kexec_file_load",
        ],
    ),
    (
        "machine_control",
        &[
            "ptrace",
            "reboot",
            "sethostname",
            "acct",
            "swapon",
            "swapoff",
            "quotactl",
        ],
    ),
    ("path_bypass", &["name_to_handle_at", "open_by_handle_at"]),
];

/// 随规则常驻拒绝的系统调用。显式允许其中任何一项都会使编译失败。
pub const MELTDOWN_SYSCALLS: &[&str] = &[
    // namespace_escape
    "mount",
    "umount2",
    "pivot_root",
    "chroot",
    "setns",
    "unshare",
    // kernel_surface
    "bpf",
    "perf_event_open",
    "keyctl",
    "init_module",
    "finit_module",
    "delete_module",
    "kexec_load",
    "kexec_file_load",
    // machine_control
    "ptrace",
    "reboot",
    "sethostname",
    "acct",
    "swapon",
    "swapoff",
    "quotactl",
    // path_bypass
    "name_to_handle_at",
    "open_by_handle_at",
];

/// 文件权限相关的调用家族。投影对显式允许给出粗粒度诊断。
/// `fchmodat2` 需要 Linux 6.5 或更新版本。
pub const FAMILY_SYSCALLS: &[&str] = &[
    "chmod",
    "fchmod",
    "fchmodat",
    "fchmodat2",
    "chown",
    "fchown",
    "lchown",
    "fchownat",
];

/// 可按名称加入规则的常见附加项。
pub const EXTRA_NAMED_SYSCALLS: &[&str] = &[
    "iopl",
    "ioperm",
    "create_module",
    "get_kernel_syms",
    "nfsservctl",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyscallTier {
    Meltdown,
    Family,
    Other,
}

pub fn syscall_tier(name: &str) -> SyscallTier {
    if MELTDOWN_SYSCALLS.contains(&name) {
        SyscallTier::Meltdown
    } else if FAMILY_SYSCALLS.contains(&name) {
        SyscallTier::Family
    } else {
        SyscallTier::Other
    }
}
