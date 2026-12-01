//! adapters/nono 测试：输出 schema 与 nono 官方 profile 对齐。
//!
//! 输出 schema = **真 nono profile**（`nono profile schema` v0.77）：
//! `meta / workdir / filesystem{read,read_file(留空),write,write_file,allow_file,unix_socket} /
//! network{block,connect_port,listen_port}`。
//!
//! 跑法：`cargo test --test adapters`

use hedwig::adapters::to_nono;
use hedwig::compile::project::{project, NetOp, NetRule, ProjectPolicy, RuleSet, TmpWrite};
use hedwig::ir::{
    Capability, Domain, Evidence, EvidenceKind, Mode, Object, ObjectKind, Op, Protocol, Scope,
};
use hedwig::policy::BASELINE_EXEC_DENY;

fn ev() -> Vec<Evidence> {
    vec![
        Evidence::new(EvidenceKind::Intent, "t:1").unwrap(),
        Evidence::new(EvidenceKind::Static, "s:1").unwrap(),
    ]
}

fn fs_cap(op: Op, kind: ObjectKind, path: &str, scope: Scope) -> Capability {
    Capability::single(
        Domain::Fs,
        Object::at_path(kind, path).unwrap(),
        op,
        scope,
        Mode::Allow,
        ev(),
    )
    .unwrap()
}

fn proc_exec(path: &str) -> Capability {
    Capability::single(
        Domain::Proc,
        Object::at_path(ObjectKind::Exe, path).unwrap(),
        Op::Execute,
        Scope::Exact,
        Mode::Allow,
        ev(),
    )
    .unwrap()
}

fn policy() -> ProjectPolicy {
    ProjectPolicy {
        program: "app".into(),
        program_type: "python".into(),
        tmp_write: TmpWrite::None,
        exec_target: None,
    }
}

fn strings(v: &serde_json::Value, path: &[&str]) -> Vec<String> {
    let mut cur = v;
    for p in path {
        cur = &cur[*p];
    }
    cur.as_array()
        .unwrap()
        .iter()
        .map(|x| {
            x.as_str()
                .map(|s| s.to_string())
                .unwrap_or_else(|| x.to_string())
        })
        .collect()
}

#[test]
fn adapter_nono_real_profile_shape() {
    // 顶层与子对象键名/键序与 nono v0.77 schema 对齐（可被 `nono profile validate` 接受）
    let rs = RuleSet {
        program: "app".into(),
        ..RuleSet::default()
    };
    let a = to_nono(&rs).unwrap();
    let json: serde_json::Value = serde_json::from_str(&a.text).expect("nono 输出必须可 parse");
    let keys = |v: &serde_json::Value| -> Vec<String> {
        let mut k: Vec<String> = v.as_object().unwrap().keys().cloned().collect();
        k.sort();
        k
    };
    assert_eq!(
        keys(&json),
        vec!["filesystem", "meta", "network", "workdir"]
    );
    assert_eq!(
        keys(&json["filesystem"]),
        vec![
            "allow_file",
            "read",
            "read_file",
            "unix_socket",
            "write",
            "write_file"
        ]
    );
    assert_eq!(
        keys(&json["network"]),
        vec!["block", "connect_port", "listen_port"]
    );
    assert_eq!(keys(&json["meta"]), vec!["name"]);
    assert_eq!(json["meta"]["name"], "app-hedwig");
    // 默认拒绝：网络 block + workdir 不给
    assert_eq!(json["network"]["block"], true);
    assert_eq!(json["workdir"]["access"], "none");
    // 文本键序 = 手写顺序（serde_json Map 会排序，故按字符串位置断言）
    let pos = |k: &str| a.text.find(&format!("\"{k}\"")).expect("键存在");
    assert!(pos("meta") < pos("workdir"));
    assert!(pos("workdir") < pos("filesystem"));
    assert!(pos("filesystem") < pos("network"));
}

#[test]
fn adapter_nono_table_rows() {
    let caps = vec![
        fs_cap(Op::Read, ObjectKind::File, "/etc/a.conf", Scope::Exact),
        fs_cap(Op::Read, ObjectKind::Dir, "/var/log/app", Scope::Prefix),
        fs_cap(Op::Write, ObjectKind::File, "/data/out.csv", Scope::Exact),
        fs_cap(Op::Mkdir, ObjectKind::Dir, "/data/new", Scope::Prefix),
    ];
    let out = project(&caps, &[], &policy());
    let a = to_nono(&out.ruleset).unwrap();
    let json: serde_json::Value = serde_json::from_str(&a.text).unwrap();
    // 读面统一走 dir-tolerant 的 `read`（kind 只是猜测，目录不能进 read_file）
    assert_eq!(
        strings(&json, &["filesystem", "read"]),
        vec!["/etc/a.conf", "/var/log/app"]
    );
    assert!(strings(&json, &["filesystem", "read_file"]).is_empty());
    // 文件写 → write_file；父目录写（G13d 平台兼容）→ write（只写目录）
    assert_eq!(
        strings(&json, &["filesystem", "write_file"]),
        vec!["/data/out.csv"]
    );
    assert_eq!(
        strings(&json, &["filesystem", "write"]),
        vec!["/data", "/data/new"]
    );
}

#[test]
fn adapter_nono_exec_maps_to_read() {
    // 实测：nono 里 read 即可执行；exec.deny 无列（nono 的 commands.* 已 deprecated）
    let out = project(&[proc_exec("/bin/echo")], &[], &policy());
    let a = to_nono(&out.ruleset).unwrap();
    let json: serde_json::Value = serde_json::from_str(&a.text).unwrap();
    assert_eq!(strings(&json, &["filesystem", "read"]), vec!["/bin/echo"]);

    let rs = RuleSet {
        program: "app".into(),
        exec_deny: BASELINE_EXEC_DENY.iter().map(|s| s.to_string()).collect(),
        ..RuleSet::default()
    };
    let b = to_nono(&rs).unwrap();
    assert!(
        b.warnings.iter().any(|w| w.detail.contains("exec.deny")),
        "{:?}",
        b.warnings
    );
    let json2: serde_json::Value = serde_json::from_str(&b.text).unwrap();
    assert!(json2.get("commands").is_none(), "commands 面不产出");
}

#[test]
fn adapter_nono_network_rows() {
    let rs = RuleSet {
        program: "app".into(),
        net: vec![
            NetRule {
                host: "api.example.com".into(),
                port: Some(443),
                protocol: Protocol::Tcp,
                op: NetOp::Connect,
            },
            NetRule {
                host: "/run/app.sock".into(),
                port: None,
                protocol: Protocol::Unix,
                op: NetOp::Connect,
            },
            NetRule {
                host: "0.0.0.0".into(),
                port: Some(8080),
                protocol: Protocol::Tcp,
                op: NetOp::Bind,
            },
        ],
        syscall_deny: vec!["mount".into()],
        ..RuleSet::default()
    };
    let a = to_nono(&rs).unwrap();
    let json: serde_json::Value = serde_json::from_str(&a.text).unwrap();
    // 端口必须是数字（nono 的 schema 是 u16）：字符串形态会被 nono 拒绝加载。
    assert_eq!(json["network"]["connect_port"], serde_json::json!([443]));
    assert_eq!(json["network"]["listen_port"], serde_json::json!([8080]));
    assert_eq!(
        strings(&json, &["filesystem", "unix_socket"]),
        vec!["/run/app.sock"]
    );
    // 不可表达面：syscall_deny + 端口过滤的内核要求
    assert!(a.warnings.iter().any(|w| w.detail.contains("syscall_deny")));
    assert!(a
        .warnings
        .iter()
        .any(|w| w.detail.contains("Landlock ABI V4")));
}

#[test]
fn adapter_deterministic_and_sorted() {
    let caps = vec![
        fs_cap(Op::Read, ObjectKind::File, "/b.txt", Scope::Exact),
        fs_cap(Op::Read, ObjectKind::File, "/a.txt", Scope::Exact),
    ];
    let out = project(&caps, &[], &policy());
    let a = to_nono(&out.ruleset).unwrap();
    let b = to_nono(&out.ruleset).unwrap();
    assert_eq!(a, b, "同 RuleSet 双跑必须字节一致");
    let json: serde_json::Value = serde_json::from_str(&a.text).unwrap();
    assert_eq!(
        strings(&json, &["filesystem", "read"]),
        vec!["/a.txt", "/b.txt"]
    );
    assert!(strings(&json, &["filesystem", "write"]).is_empty());
}
