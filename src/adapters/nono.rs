//! 将规则转换为 nono profile。格式按 `nono profile schema` v0.77 验证。
//!
//! 只读路径统一写到 `filesystem.read`，以便接收文件、目录和 ELF 推断中类型不确定的路径。
//! IP 网络按端口授权，主机条件无法保留。端口过滤需要 Landlock ABI V4，旧 ABI 下退回整网阻断。
//! Unix socket 使用 `filesystem.unix_socket`，工作目录额外权限保持关闭。
//! nono 的命令过滤只在启动时生效，无法表达对子进程的执行拒绝。执行和系统调用拒绝的限制通过诊断报告。

use crate::compile::project::{FsAccess, NetOp, RuleSet};
use crate::diagnostics::{Warning, WarningKind};
use crate::ir::{ObjectKind, Protocol};
use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterOutcome {
    pub text: String,
    pub warnings: Vec<Warning>,
}

/// 生成 nono profile，并报告转换时丢失或放宽的规则条件。
pub fn to_nono(rules: &RuleSet) -> serde_json::Result<AdapterOutcome> {
    // nono 通过读取权限覆盖可执行文件。
    let mut read_dir: BTreeSet<_> = rules.exec_allow.iter().map(String::as_str).collect();
    let mut write_dir = BTreeSet::new();
    let mut write_file = BTreeSet::new();
    let mut allow_file = BTreeSet::new();
    let mut unix_socket = BTreeSet::new();
    let mut connect_ports = BTreeSet::new();
    let mut listen_ports = BTreeSet::new();
    let mut warnings = Vec::new();

    for rule in &rules.fs {
        let dir = rule.kind == ObjectKind::Dir;
        let paths = match (rule.access, dir) {
            (FsAccess::Read | FsAccess::ReadExec | FsAccess::Exec, _)
            | (FsAccess::ReadWrite | FsAccess::Walk, true) => &mut read_dir,
            (FsAccess::Write, true) => &mut write_dir,
            (FsAccess::Write, false) => &mut write_file,
            (FsAccess::ReadWrite, false) => &mut allow_file,
            (FsAccess::Walk, false) => continue,
        };
        paths.insert(rule.path.as_str());
    }
    for n in &rules.net {
        match n.op {
            NetOp::Connect => match n.protocol {
                Protocol::Unix => {
                    unix_socket.insert(n.host.as_str());
                }
                _ => match n.port {
                    Some(p) => {
                        connect_ports.insert(p);
                    }
                    None => warnings.push(summary(
                        "host 级 connect",
                        &format!(
                            "`{}` 无端口 → nono 端口白名单无法表达（域名过滤需 network_profile/代理；本出口不带代理）",
                            if n.host.is_empty() { "<any>" } else { &n.host }
                        ),
                    )),
                },
            },
            NetOp::Bind => match n.port {
                Some(p) => {
                    listen_ports.insert(p);
                }
                None => warnings.push(summary(
                    "bind 无端口",
                    "nono 的 listen_port 需要具体端口 → 不产出",
                )),
            },
        }
    }
    if !connect_ports.is_empty() {
        warnings.push(summary(
            "端口级网络过滤的内核要求",
            "connect_port 需 Landlock ABI V4+（Linux 6.7+）；更老内核 nono 退化为整网阻断",
        ));
    }
    if !rules.exec_deny.is_empty() {
        warnings.push(summary(
            "exec.deny 不产出",
            &format!(
                "nono 的 commands.allow/deny 自 v0.33 起 deprecated（仅启动期、不约束子进程）；\
                 {} 条危险程序由『未授权即拒绝』覆盖",
                rules.exec_deny.len()
            ),
        ));
    }
    if !rules.syscall_deny.is_empty() {
        warnings.push(summary(
            "nono 无 syscall 列",
            &format!("syscall_deny {} 条不产出", rules.syscall_deny.len()),
        ));
    }
    warnings.sort_by(|a, b| (a.kind.as_str(), &a.detail).cmp(&(b.kind.as_str(), &b.detail)));

    let text = crate::json::pretty(&NonoProfile {
        meta: ProfileMeta {
            name: format!("{}-hedwig", rules.program),
        },
        workdir: Workdir { access: "none" },
        filesystem: Filesystem {
            read: read_dir,
            read_file: [],
            write: write_dir,
            write_file,
            allow_file,
            unix_socket,
        },
        network: Network {
            block: true,
            connect_port: connect_ports,
            listen_port: listen_ports,
        },
    })?;
    Ok(AdapterOutcome { text, warnings })
}

#[derive(serde::Serialize)]
struct NonoProfile<'a> {
    meta: ProfileMeta,
    workdir: Workdir,
    filesystem: Filesystem<'a>,
    network: Network,
}

#[derive(serde::Serialize)]
struct ProfileMeta {
    name: String,
}

#[derive(serde::Serialize)]
struct Workdir {
    access: &'static str,
}

#[derive(serde::Serialize)]
struct Filesystem<'a> {
    read: BTreeSet<&'a str>,
    // 避免把从二进制推断出的目录误按文件处理。
    read_file: [&'static str; 0],
    write: BTreeSet<&'a str>,
    write_file: BTreeSet<&'a str>,
    allow_file: BTreeSet<&'a str>,
    unix_socket: BTreeSet<&'a str>,
}

#[derive(serde::Serialize)]
struct Network {
    block: bool,
    connect_port: BTreeSet<u16>,
    listen_port: BTreeSet<u16>,
}

fn summary(kind: &str, detail: &str) -> Warning {
    Warning::new(
        WarningKind::BlindSpot,
        None,
        format!("{kind}：{detail}（nono 出口不产该面，不静默）"),
    )
}
