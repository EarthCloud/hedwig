//! 程序执行和敏感路径的拒绝基线。执行拒绝随每份规则一并投影。

/// ELF 字符串和配置路径只是静态线索。对敏感路径仅记录诊断，防止输入内容直接扩大授权。
/// 工具调用声明和审计观测分别由信任检查和对账流程处理。
pub const SENSITIVE_PATHS: &[&str] = &[
    "/etc/shadow",
    "/etc/gshadow",
    "/etc/sudoers",
    "/etc/crontab",
    "/etc/cron.d",
    "/etc/cron.daily",
    "/etc/cron.hourly",
    "/etc/ssh",
    "/etc/pki/private",
    "/root",
];

/// 按完整路径段匹配敏感路径及其后代。
pub fn is_sensitive_path(path: &str) -> bool {
    SENSITIVE_PATHS
        .iter()
        .any(|p| path == *p || path.starts_with(&format!("{p}/")))
}

pub const BASELINE_EXEC_DENY: &[&str] = &[
    "/bin/bash",
    "/bin/sh",
    "/usr/bin/bash",
    "/usr/bin/sh",
    "/usr/bin/sudo",
    "/usr/bin/su",
    "/usr/bin/systemd-run",
    "/usr/bin/pkexec",
    "/usr/bin/passwd",
    "/usr/bin/chsh",
    "/usr/bin/ssh",
    "/usr/bin/scp",
    "/usr/bin/curl",
    "/usr/bin/wget",
    "/usr/bin/nc",
    "/usr/bin/ncat",
    "/usr/bin/socat",
];
