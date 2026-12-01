//! 将能力映射为执行器和拦截器使用的规则。无法保留的语义通过结构化诊断说明。
//! 规则排序与 JSON 字段布局保持稳定。

use crate::diagnostics::{Warning, WarningKind};
use crate::ir::{Capability, Domain, Mode, ObjectKind, Op, Protocol, Scope};
use crate::policy::{BASELINE_EXEC_DENY, MELTDOWN_SYSCALLS};
use std::fmt;

// 以下类型表示规则语义，文件格式由序列化结构定义。

/// 执行器识别的文件和目录访问模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum FsAccess {
    Read,
    Write,
    ReadWrite,
    ReadExec,
    Exec,
    Walk,
}

impl FsAccess {
    pub fn as_str(self) -> &'static str {
        match self {
            FsAccess::Read => "read",
            FsAccess::Write => "write",
            FsAccess::ReadWrite => "read_write",
            FsAccess::ReadExec => "read_exec",
            FsAccess::Exec => "exec",
            FsAccess::Walk => "walk",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct FsRule {
    pub path: String,
    pub access: FsAccess,
    pub kind: ObjectKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum NetOp {
    Connect,
    Bind,
}

/// 网络端点规则。缺省端口表示任意端口。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct NetRule {
    pub host: String,
    pub port: Option<u16>,
    pub protocol: Protocol,
    pub op: NetOp,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RuleSet {
    pub program: String,
    pub program_type: String,
    pub fs: Vec<FsRule>,
    pub net: Vec<NetRule>,
    pub exec_allow: Vec<String>,
    pub exec_deny: Vec<String>,
    pub syscall_deny: Vec<String>,
}

/// 临时目录写权限由调用方选定，以便按输入的信任域收窄。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TmpWrite {
    /// 允许写入 `/tmp` 和 `/var/tmp`。
    Both,
    /// 仅允许写入 `/tmp`。
    TmpOnly,
    /// 库层默认值，临时目录写权限由调用方显式选择。
    #[default]
    None,
}

/// 调用方提供的程序标识和附加授权。时间与环境均不参与规则生成。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectPolicy {
    pub program: String,
    pub program_type: String,
    pub tmp_write: TmpWrite,
    /// 可选的执行目标。只有符合拒绝基线的绝对路径才加入执行白名单。
    pub exec_target: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProjectOutcome {
    pub ruleset: RuleSet,
    pub warnings: Vec<Warning>,
}

/// 将检查后的授权和拒绝映射到执行器规则。
pub fn project(
    authorized: &[Capability],
    denials: &[Capability],
    policy: &ProjectPolicy,
) -> ProjectOutcome {
    let mut ruleset = RuleSet {
        program: policy.program.clone(),
        program_type: policy.program_type.clone(),
        ..RuleSet::default()
    };
    let mut warnings = Vec::new();

    for cap in authorized {
        if cap.mode() != Mode::Allow {
            continue;
        }
        project_authorized(cap, &mut ruleset, &mut warnings);
    }
    for cap in denials {
        project_denial(cap, &mut ruleset, &mut warnings);
    }

    // 每份规则均包含常驻拒绝基线。
    ruleset
        .syscall_deny
        .extend(MELTDOWN_SYSCALLS.iter().map(|s| s.to_string()));
    ruleset
        .exec_deny
        .extend(BASELINE_EXEC_DENY.iter().map(|s| s.to_string()));

    // 执行器施加限制后才启动目标，因此目标绝对路径也要进入白名单。拒绝基线仍优先。
    if let Some(target) = &policy.exec_target {
        if target.starts_with('/') && !BASELINE_EXEC_DENY.contains(&target.as_str()) {
            ruleset.exec_allow.push(target.clone());
        }
    }

    let tmp_dirs: &[&str] = match policy.tmp_write {
        TmpWrite::Both => &["/tmp", "/var/tmp"],
        TmpWrite::TmpOnly => &["/tmp"],
        TmpWrite::None => &[],
    };
    for dir in tmp_dirs {
        ruleset.fs.push(FsRule {
            path: (*dir).to_string(),
            access: FsAccess::Write,
            kind: ObjectKind::Dir,
        });
    }

    // 固定集合顺序，便于比较不同编译结果。
    ruleset.fs.sort();
    ruleset.fs.dedup();
    ruleset.net.sort();
    ruleset.net.dedup();
    ruleset.exec_allow.sort();
    ruleset.exec_allow.dedup();
    ruleset.exec_deny.sort();
    ruleset.exec_deny.dedup();
    ruleset.syscall_deny.sort();
    ruleset.syscall_deny.dedup();
    warnings.sort_by(|a, b| {
        (
            a.kind.as_str(),
            a.capability
                .as_ref()
                .map(|c| c.as_str().to_string())
                .unwrap_or_default(),
            &a.detail,
        )
            .cmp(&(
                b.kind.as_str(),
                b.capability
                    .as_ref()
                    .map(|c| c.as_str().to_string())
                    .unwrap_or_default(),
                &b.detail,
            ))
    });
    ProjectOutcome { ruleset, warnings }
}

fn project_authorized(cap: &Capability, rs: &mut RuleSet, warnings: &mut Vec<Warning>) {
    match cap.domain() {
        Domain::Fs => project_fs(cap, rs, warnings),
        Domain::Net => project_net(cap, rs, warnings),
        Domain::Proc => {
            let path = cap.object().path().to_string();
            rs.exec_allow.push(path);
        }
        Domain::Sys => project_sys_allow(cap, rs, warnings),
    }
}

fn project_fs(cap: &Capability, rs: &mut RuleSet, warnings: &mut Vec<Warning>) {
    let path = cap.object().path();
    let kind = cap.object().kind();
    match cap.scope() {
        Scope::Glob => {
            return warn(
                cap,
                WarningKind::GlobDegraded,
                "scope=Glob 不应在投影期出现",
                warnings,
            )
        }
        Scope::Any => {
            return warn(
                cap,
                WarningKind::ScopeAnyDropped,
                "scope=Any 不给权",
                warnings,
            )
        }
        _ => {}
    }

    let ops = cap.ops();
    if ops.contains(&Op::Execute) {
        if kind == ObjectKind::Dir {
            // 目录的执行权限用于遍历，常与读取权限一起用于加载动态库。
            let access = if ops.contains(&Op::Read) {
                FsAccess::ReadExec
            } else {
                FsAccess::Walk
            };
            rs.fs.push(FsRule {
                path: path.to_string(),
                access,
                kind,
            });
        } else {
            rs.exec_allow.push(path.to_string());
        }
        return;
    }
    if ops.contains(&Op::Meta) {
        return warn(cap, WarningKind::MetaAuditOnly, "meta 降级为审计", warnings);
    }
    if ops.contains(&Op::Append) {
        rs.fs.push(FsRule {
            path: path.to_string(),
            access: FsAccess::Write,
            kind: file_kind(kind),
        });
        return warn(
            cap,
            WarningKind::AppendDegraded,
            "append 无内核原语，降级为 write",
            warnings,
        );
    }
    if ops.contains(&Op::Ref) {
        rs.fs.push(FsRule {
            path: path.to_string(),
            access: FsAccess::Write,
            kind: ObjectKind::Dir,
        });
        return warn(
            cap,
            WarningKind::RefDegraded,
            "ref 不可投影，降级为目录写",
            warnings,
        );
    }
    if ops.contains(&Op::Truncate) || ops.contains(&Op::IoctlDev) {
        return warn(
            cap,
            WarningKind::FdBoundOnly,
            "仅 fd 绑定，路径规则无法表达",
            warnings,
        );
    }
    let has_read = ops.contains(&Op::Read);
    let has_write =
        ops.contains(&Op::Write) || ops.contains(&Op::Mkdir) || ops.contains(&Op::Remove);
    let access = match (has_read, has_write) {
        (true, true) => FsAccess::ReadWrite,
        (true, false) => FsAccess::Read,
        (false, true) => FsAccess::Write,
        (false, false) => return,
    };
    rs.fs.push(FsRule {
        path: path.to_string(),
        access,
        kind: file_kind(kind),
    });
    // 创建或改名也需要父目录权限。在 Linux 6.6 的实测中，Landlock 曾以 EINVAL 拒绝单文件写规则。
    // 因此为文件写补充父目录规则。
    if matches!(access, FsAccess::Write | FsAccess::ReadWrite)
        && file_kind(kind) == ObjectKind::File
    {
        if let Some(parent) = parent_dir(path) {
            rs.fs.push(FsRule {
                path: parent,
                access: FsAccess::Write,
                kind: ObjectKind::Dir,
            });
        }
    }
}

/// 按路径文本取父目录。根路径和单段路径没有可用于投影的父目录。
fn parent_dir(path: &str) -> Option<String> {
    let idx = path.rfind('/')?;
    if idx == 0 {
        return None;
    }
    Some(path[..idx].to_string())
}

fn project_net(cap: &Capability, rs: &mut RuleSet, warnings: &mut Vec<Warning>) {
    let obj = cap.object();
    let op = if cap.ops().contains(&Op::Bind) {
        NetOp::Bind
    } else {
        NetOp::Connect
    };
    match obj.protocol() {
        Protocol::Any => warn(
            cap,
            WarningKind::ScopeAnyDropped,
            "protocol=Any 不给权",
            warnings,
        ),
        Protocol::Unix => {
            if op == NetOp::Bind {
                warn(
                    cap,
                    WarningKind::AbiUnsupported,
                    "unix bind 无落点，不扩 JSON 格式",
                    warnings,
                );
            } else {
                rs.net.push(NetRule {
                    host: obj.path().to_string(),
                    port: None,
                    protocol: Protocol::Unix,
                    op,
                });
            }
        }
        Protocol::Udp => {
            rs.net.push(NetRule {
                host: obj.host().to_string(),
                port: obj.port(),
                protocol: Protocol::Udp,
                op,
            });
            warn(
                cap,
                WarningKind::UdpNotProjectable,
                "udp ABI<10 不可投影",
                warnings,
            );
        }
        Protocol::Tcp => {
            rs.net.push(NetRule {
                host: obj.host().to_string(),
                port: obj.port(),
                protocol: Protocol::Tcp,
                op,
            });
            warn(
                cap,
                WarningKind::HostNotExpressible,
                "host 在 Landlock 不可表达（端口可投影）",
                warnings,
            );
        }
    }
}

fn project_sys_allow(cap: &Capability, _rs: &mut RuleSet, warnings: &mut Vec<Warning>) {
    let name = cap.object().syscall();
    if ops_contains_use(cap) {
        if MELTDOWN_SYSCALLS.contains(&name) {
            // 冲突检查通常已拦截此类授权。保留检查以支持直接调用投影入口。
            return;
        }
        if crate::policy::FAMILY_SYSCALLS.contains(&name) {
            warn(
                cap,
                WarningKind::FamilyCoarse,
                "家族档声明放行（粗粒度）",
                warnings,
            );
        } else {
            warn(
                cap,
                WarningKind::SyscallReserved,
                "其余档 v1 预留，不产出规则",
                warnings,
            );
        }
    }
}

fn project_denial(cap: &Capability, rs: &mut RuleSet, warnings: &mut Vec<Warning>) {
    if cap.mode() != Mode::Deny {
        return;
    }
    match cap.domain() {
        Domain::Proc => rs.exec_deny.push(cap.object().path().to_string()),
        Domain::Sys => {
            let name = cap.object().syscall().to_string();
            rs.syscall_deny.push(name);
        }
        Domain::Fs => {
            // Landlock 通过缩减文件允许集实现拒绝，无法在这里生成显式拒绝规则。
            warn(
                cap,
                WarningKind::FsDenyDerived,
                "fs deny 无落地位（Landlock allow-only）",
                warnings,
            );
        }
        Domain::Net => { /* 网络规则按允许列表生成。 */ }
    }
}

fn warn(cap: &Capability, kind: WarningKind, detail: &str, warnings: &mut Vec<Warning>) {
    warnings.push(Warning::new(
        kind,
        Some(cap.id().clone()),
        detail.to_string(),
    ));
}

fn ops_contains_use(cap: &Capability) -> bool {
    cap.ops().contains(&Op::Use)
}

/// `sbx` 只区分目录和其他文件对象。
fn file_kind(kind: ObjectKind) -> ObjectKind {
    if kind == ObjectKind::Dir {
        ObjectKind::Dir
    } else {
        ObjectKind::File
    }
}

impl fmt::Display for FsAccess {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(serde::Serialize)]
struct CustomRules<'a> {
    schema: u8,
    meta: CustomMeta<'a>,
    program: &'a str,
    program_type: &'a str,
    filesystem: Vec<CustomFs<'a>>,
    network: CustomNetwork<'a>,
    exec: CustomExec<'a>,
    syscall_deny: &'a [String],
}

#[derive(serde::Serialize)]
struct CustomMeta<'a> {
    generator: &'static str,
    version: u8,
    format: &'static str,
    program: &'a str,
    program_type: &'a str,
    generated_at: &'static str,
    mode: &'static str,
}

#[derive(serde::Serialize)]
struct CustomFs<'a> {
    path: &'a str,
    access: &'static str,
    kind: &'static str,
}

#[derive(Default, serde::Serialize)]
struct CustomNetwork<'a> {
    connect: Vec<CustomConnect<'a>>,
    bind: Vec<CustomBind<'a>>,
    unix_connect: Vec<&'a str>,
}

#[derive(serde::Serialize)]
struct CustomConnect<'a> {
    host: &'a str,
    port: Option<u16>,
}

#[derive(serde::Serialize)]
struct CustomBind<'a> {
    addr: &'a str,
    port: Option<u16>,
}

#[derive(serde::Serialize)]
struct CustomExec<'a> {
    allow: &'a [String],
    deny: &'a [String],
}

impl RuleSet {
    /// 生成执行器读取的 custom JSON。时间字段留空，便于对比规则。
    pub fn to_custom_json(&self) -> serde_json::Result<String> {
        let mut network = CustomNetwork::default();
        for rule in &self.net {
            match (rule.protocol, rule.op) {
                (Protocol::Tcp, NetOp::Connect) => network.connect.push(CustomConnect {
                    host: &rule.host,
                    port: rule.port,
                }),
                (Protocol::Tcp, NetOp::Bind) => network.bind.push(CustomBind {
                    addr: &rule.host,
                    port: rule.port,
                }),
                (Protocol::Unix, NetOp::Connect) => network.unix_connect.push(&rule.host),
                _ => {}
            }
        }
        crate::json::pretty(&CustomRules {
            schema: 1,
            meta: CustomMeta {
                generator: "hedwig",
                version: 1,
                format: "custom",
                program: &self.program,
                program_type: &self.program_type,
                generated_at: "",
                mode: "default",
            },
            program: &self.program,
            program_type: &self.program_type,
            filesystem: self
                .fs
                .iter()
                .map(|rule| CustomFs {
                    path: &rule.path,
                    access: rule.access.as_str(),
                    kind: if rule.kind == ObjectKind::Dir {
                        "dir"
                    } else {
                        "file"
                    },
                })
                .collect(),
            network,
            exec: CustomExec {
                allow: &self.exec_allow,
                deny: &self.exec_deny,
            },
            syscall_deny: &self.syscall_deny,
        })
    }
}
