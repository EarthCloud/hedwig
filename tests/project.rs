//! project 模块测试：能力到规则的投影。
//! 跑法：`cargo test --test project`

use hedwig::compile::project::{
    project, FsAccess, NetOp, ProjectOutcome, ProjectPolicy, RuleSet, TmpWrite,
};
use hedwig::diagnostics::WarningKind;
use hedwig::ir::{
    Capability, Domain, Evidence, EvidenceKind, Mode, Object, ObjectKind, Op, Protocol, Scope,
};

fn ev(kind: EvidenceKind, loc: &str) -> Evidence {
    Evidence::new(kind, loc).unwrap()
}
fn double() -> Vec<Evidence> {
    vec![ev(EvidenceKind::Intent, "i"), ev(EvidenceKind::Static, "s")]
}

fn fs_cap(op: Op, kind: ObjectKind, path: &str, scope: Scope, mode: Mode) -> Capability {
    Capability::single(
        Domain::Fs,
        Object::at_path(kind, path).unwrap(),
        op,
        scope,
        mode,
        double(),
    )
    .unwrap()
}

fn proc_exec(path: &str, mode: Mode) -> Capability {
    Capability::single(
        Domain::Proc,
        Object::at_path(ObjectKind::Exe, path).unwrap(),
        Op::Execute,
        Scope::Exact,
        mode,
        vec![ev(EvidenceKind::Intent, "i")],
    )
    .unwrap()
}

fn sys_use(name: &str, mode: Mode) -> Capability {
    Capability::single(
        Domain::Sys,
        Object::for_syscall(name).unwrap(),
        Op::Use,
        Scope::Exact,
        mode,
        double(),
    )
    .unwrap()
}

fn net_tcp(host: &str, port: Option<u16>, op: Op) -> Capability {
    Capability::single(
        Domain::Net,
        Object::endpoint(host, port, Protocol::Tcp).unwrap(),
        op,
        Scope::Exact,
        Mode::Allow,
        double(),
    )
    .unwrap()
}

fn policy() -> ProjectPolicy {
    ProjectPolicy {
        program: "app".to_string(),
        program_type: "python".to_string(),
        tmp_write: TmpWrite::None,
        exec_target: None,
    }
}

fn policy_with(program: &str, tmp: TmpWrite) -> ProjectPolicy {
    ProjectPolicy {
        program: program.to_string(),
        program_type: "auto".to_string(),
        tmp_write: tmp,
        exec_target: if program.starts_with('/') {
            Some(program.to_string())
        } else {
            None
        },
    }
}

// ---------------------------------------------------------------------------
// 自身执行 / 临时目录写面 / read_exec 目录映射
// ---------------------------------------------------------------------------

#[test]
fn project_program_self_exec_only_for_absolute_path() {
    // 绝对路径（run 时被执行的程序）→ 并入 exec 白名单
    let out = project(&[], &[], &policy_with("/usr/local/bin/app", TmpWrite::None));
    assert_eq!(out.ruleset.exec_allow, vec!["/usr/local/bin/app"]);
    // 相对 / 空 / None → 一律不注入（"给谁发卡"由驱动层决定）
    let out2 = project(&[], &[], &policy_with("app", TmpWrite::None));
    assert!(out2.ruleset.exec_allow.is_empty());
    let out3 = project(&[], &[], &policy_with("", TmpWrite::None));
    assert!(out3.ruleset.exec_allow.is_empty());
    let mut p4 = policy_with("app", TmpWrite::None);
    p4.exec_target = None;
    assert!(project(&[], &[], &p4).ruleset.exec_allow.is_empty());
}

#[test]
fn project_program_in_meltdown_baseline_not_granted() {
    let out = project(&[], &[], &policy_with("/bin/bash", TmpWrite::None));
    assert!(
        out.ruleset.exec_allow.is_empty(),
        "熔断基线不给执行卡: {:?}",
        out.ruleset.exec_allow
    );
}

#[test]
fn project_tmp_write_policy_matrix() {
    let none = project(&[], &[], &policy_with("app", TmpWrite::None));
    assert!(none.ruleset.fs.is_empty());

    let only = project(&[], &[], &policy_with("app", TmpWrite::TmpOnly));
    let paths: Vec<&str> = only.ruleset.fs.iter().map(|r| r.path.as_str()).collect();
    assert_eq!(paths, vec!["/tmp"]);
    assert_eq!(only.ruleset.fs[0].access, FsAccess::Write);
    assert_eq!(only.ruleset.fs[0].kind, ObjectKind::Dir);

    let both = project(&[], &[], &policy_with("app", TmpWrite::Both));
    let paths: Vec<&str> = both.ruleset.fs.iter().map(|r| r.path.as_str()).collect();
    assert_eq!(paths, vec!["/tmp", "/var/tmp"]);
}

#[test]
fn project_dir_read_plus_exec_is_read_exec() {
    let cap = Capability::new(
        Domain::Fs,
        Object::at_path(ObjectKind::Dir, "/lib64").unwrap(),
        [Op::Read, Op::Execute],
        Scope::Prefix,
        Mode::Allow,
        double(),
    )
    .unwrap();
    let out = project(&[cap], &[], &policy_with("app", TmpWrite::None));
    assert_eq!(out.ruleset.fs.len(), 1);
    assert_eq!(out.ruleset.fs[0].access, FsAccess::ReadExec);
    assert_eq!(out.ruleset.fs[0].kind, ObjectKind::Dir);
}

#[test]
fn project_table_row_by_row() {
    let caps = [
        fs_cap(
            Op::Read,
            ObjectKind::File,
            "/data/a",
            Scope::Exact,
            Mode::Allow,
        ),
        fs_cap(
            Op::Read,
            ObjectKind::Dir,
            "/data",
            Scope::Prefix,
            Mode::Allow,
        ),
        fs_cap(Op::Write, ObjectKind::File, "/w", Scope::Exact, Mode::Allow),
        fs_cap(
            Op::Execute,
            ObjectKind::Dir,
            "/dir",
            Scope::Exact,
            Mode::Allow,
        ),
        proc_exec("/usr/bin/app", Mode::Allow),
    ];
    let out = project(&caps, &[], &policy());
    let rs = &out.ruleset;
    assert!(rs
        .fs
        .iter()
        .any(|r| r.path == "/data/a" && r.access == FsAccess::Read && r.kind == ObjectKind::File));
    assert!(rs
        .fs
        .iter()
        .any(|r| r.path == "/data" && r.access == FsAccess::Read && r.kind == ObjectKind::Dir));
    assert!(rs
        .fs
        .iter()
        .any(|r| r.path == "/w" && r.access == FsAccess::Write));
    assert!(rs
        .fs
        .iter()
        .any(|r| r.path == "/dir" && r.access == FsAccess::Walk));
    assert!(rs.exec_allow.contains(&"/usr/bin/app".to_string()));
}

#[test]
fn project_append_degrades_with_warning() {
    let cap = fs_cap(
        Op::Append,
        ObjectKind::File,
        "/log",
        Scope::Exact,
        Mode::Allow,
    );
    let id = cap.id().clone();
    let out = project(std::slice::from_ref(&cap), &[], &policy());
    assert!(out
        .ruleset
        .fs
        .iter()
        .any(|r| r.path == "/log" && r.access == FsAccess::Write));
    assert!(out
        .warnings
        .iter()
        .any(|w| w.kind == WarningKind::AppendDegraded && w.capability.as_ref() == Some(&id)));
}

#[test]
fn project_meta_audit_only() {
    let cap = fs_cap(Op::Meta, ObjectKind::File, "/x", Scope::Exact, Mode::Allow);
    let out = project(std::slice::from_ref(&cap), &[], &policy());
    assert!(out.ruleset.fs.is_empty());
    assert!(out
        .warnings
        .iter()
        .any(|w| w.kind == WarningKind::MetaAuditOnly));
}

#[test]
fn project_udp_not_projectable_warns() {
    let cap = Capability::single(
        Domain::Net,
        Object::endpoint("h", Some(53), Protocol::Udp).unwrap(),
        Op::Connect,
        Scope::Exact,
        Mode::Allow,
        double(),
    )
    .unwrap();
    let out = project(&[cap], &[], &policy());
    assert!(out
        .warnings
        .iter()
        .any(|w| w.kind == WarningKind::UdpNotProjectable));
    assert!(out.ruleset.net.iter().any(|r| r.protocol == Protocol::Udp));
}

#[test]
fn project_host_not_expressible_warns() {
    let cap = net_tcp("example.com", Some(443), Op::Connect);
    let out = project(&[cap], &[], &policy());
    assert!(out
        .warnings
        .iter()
        .any(|w| w.kind == WarningKind::HostNotExpressible));
    assert!(out
        .ruleset
        .net
        .iter()
        .any(|r| r.op == NetOp::Connect && r.host == "example.com" && r.port == Some(443)));
}

#[test]
fn project_fs_deny_not_emitted() {
    let d = fs_cap(Op::Write, ObjectKind::File, "/x", Scope::Exact, Mode::Deny);
    // C2 输出不含 fs deny；此处防御性验证不产出 + FsDenyDerived
    let out = project(&[], &[d], &policy());
    assert!(out.ruleset.fs.is_empty());
    assert!(out
        .warnings
        .iter()
        .any(|w| w.kind == WarningKind::FsDenyDerived));
}

#[test]
fn project_meltdown_always_denied() {
    let d = sys_use("mount", Mode::Deny);
    let out = project(&[], &[d], &policy());
    for m in ["mount", "bpf", "ptrace", "unshare"] {
        assert!(
            out.ruleset.syscall_deny.contains(&m.to_string()),
            "熔断基线缺 {m}"
        );
    }
    assert_eq!(out.ruleset.syscall_deny.len(), 23);
}

#[test]
fn baseline_exec_deny_always_merged() {
    let out = project(&[], &[], &policy());
    for b in ["/bin/bash", "/usr/bin/sudo", "/usr/bin/curl"] {
        assert!(
            out.ruleset.exec_deny.contains(&b.to_string()),
            "exec 基线缺 {b}"
        );
    }
    assert_eq!(out.ruleset.exec_deny.len(), 17);
}

#[test]
fn project_deterministic_bytes_and_order() {
    let caps = [
        fs_cap(Op::Read, ObjectKind::File, "/a", Scope::Exact, Mode::Allow),
        fs_cap(Op::Write, ObjectKind::File, "/b", Scope::Exact, Mode::Allow),
        net_tcp("h", Some(80), Op::Connect),
    ];
    let a = project(&caps, &[], &policy());
    let b = project(&caps, &[], &policy());
    assert_eq!(
        a.ruleset.to_custom_json().unwrap(),
        b.ruleset.to_custom_json().unwrap()
    );
    // 输入乱序不改输出
    let shuffled = project(
        &[caps[2].clone(), caps[0].clone(), caps[1].clone()],
        &[],
        &policy(),
    );
    assert_eq!(
        a.ruleset.to_custom_json().unwrap(),
        shuffled.ruleset.to_custom_json().unwrap()
    );
}

#[test]
fn project_collections_sorted_unique() {
    let caps = [
        proc_exec("/z", Mode::Allow),
        proc_exec("/a", Mode::Allow),
        proc_exec("/m", Mode::Allow),
    ];
    let out = project(&caps, &[], &policy());
    assert!(out.ruleset.exec_allow.windows(2).all(|w| w[0] <= w[1]));
}

#[test]
fn project_carries_program_meta() {
    let p = policy();
    let out = project(&[], &[], &p);
    assert_eq!(out.ruleset.program, "app");
    assert_eq!(out.ruleset.program_type, "python");
    let json = out.ruleset.to_custom_json().unwrap();
    assert!(json.contains("\"program\": \"app\""));
    assert!(json.contains("\"program_type\": \"python\""));
    assert!(json.contains("\"generated_at\": \"\""));
}

/// B2 缺陷回归：to_custom_json 输出必须可被 JSON 解析器往返（曾以双闭括号收尾，非法 JSON）。
#[test]
fn project_custom_json_is_valid_json() {
    let cap = fs_cap(
        Op::Write,
        ObjectKind::File,
        "/ws/a.txt",
        Scope::Exact,
        Mode::Allow,
    );
    let exec = proc_exec("/bin/echo", Mode::Allow);
    let net = net_tcp("h", Some(443), Op::Connect);
    let out = project(&[cap, exec, net], &[], &policy());
    let json = out.ruleset.to_custom_json().unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&json).expect("custom JSON 必须可解析");
    // 顶层键序与旧 emit_custom 形状一致（按行取缩进 2 的顶层键，逐序比对）
    let top_keys: Vec<&str> = json
        .lines()
        .filter(|l| l.starts_with("  \"") && !l.starts_with("    "))
        .map(|l| {
            l.trim()
                .trim_start_matches('"')
                .split('"')
                .next()
                .unwrap_or("")
        })
        .collect();
    assert_eq!(
        top_keys,
        vec![
            "schema",
            "meta",
            "program",
            "program_type",
            "filesystem",
            "network",
            "exec",
            "syscall_deny"
        ]
    );
    // 规则内容保全
    assert_eq!(parsed["filesystem"][0]["access"], "write");
    assert_eq!(parsed["network"]["connect"][0]["port"], 443);
    assert!(parsed["exec"]["deny"].as_array().unwrap().len() >= 17);
    assert!(parsed["syscall_deny"].as_array().unwrap().len() >= 23);
}

#[test]
fn unix_bind_warns_and_produces_nothing() {
    let cap = Capability::single(
        Domain::Net,
        Object::unix_socket("/run/x.sock").unwrap(),
        Op::Bind,
        Scope::Exact,
        Mode::Allow,
        double(),
    )
    .unwrap();
    let out = project(&[cap], &[], &policy());
    assert!(out
        .warnings
        .iter()
        .any(|w| w.kind == WarningKind::AbiUnsupported));
    assert!(!out.ruleset.net.iter().any(|r| r.op == NetOp::Bind));
}

#[test]
fn net_port_none_serialized_null() {
    let cap = net_tcp("h", None, Op::Connect);
    let out = project(&[cap], &[], &policy());
    assert!(out
        .ruleset
        .to_custom_json()
        .unwrap()
        .contains("\"port\": null"));
}

#[test]
fn family_allow_not_in_syscall_deny() {
    let a = sys_use("chmod", Mode::Allow);
    let out = project(&[a], &[], &policy());
    assert!(!out.ruleset.syscall_deny.contains(&"chmod".to_string()));
    assert!(out
        .warnings
        .iter()
        .any(|w| w.kind == WarningKind::FamilyCoarse));
}

#[test]
fn project_outcome_type_exposed() {
    let _: ProjectOutcome = project(&[], &[], &policy());
    let _: RuleSet = RuleSet::default();
}
