//! 数据模型集成测试：相容矩阵逐格 / 词表计数 / 构造校验 / capability_id 稳定性。
//!
//! 跑法：`cargo test`

use std::collections::HashSet;

use hedwig::domain::{compat, default_scope};
use hedwig::ir::{
    canonical, capability_id, Domain, Evidence, EvidenceKind, Mode, ModelError, Object, ObjectKind,
    Op, Protocol, Scope,
};
use hedwig::policy::{
    syscall_tier, SyscallTier, BASELINE_EXEC_DENY, EXTRA_NAMED_SYSCALLS, FAMILY_SYSCALLS,
    MELTDOWN_GROUPS, MELTDOWN_SYSCALLS,
};
use hedwig::Capability;

// ---------------------------------------------------------------------------
// 测试脚手架
// ---------------------------------------------------------------------------

fn intent(loc: &str) -> Vec<Evidence> {
    vec![Evidence::new(EvidenceKind::Intent, loc).unwrap()]
}

fn observed(loc: &str) -> Evidence {
    Evidence::new(EvidenceKind::Observed, loc).unwrap()
}

/// 每个对象类别的最小合法对象。
fn obj(kind: ObjectKind) -> Object {
    match kind {
        ObjectKind::Endpoint => Object::endpoint("example.com", Some(80), Protocol::Tcp).unwrap(),
        ObjectKind::Syscall => Object::for_syscall("chmod").unwrap(),
        k => Object::at_path(k, "/data/a.txt").unwrap(),
    }
}

/// 按 (域, 操作, 类别) 构造单操作能力。
fn cap(domain: Domain, op: Op, kind: ObjectKind) -> Result<Capability, ModelError> {
    Capability::single(
        domain,
        obj(kind),
        op,
        default_scope(domain, op),
        Mode::Allow,
        intent("tool_use:test"),
    )
}

// ---------------------------------------------------------------------------
// 相容矩阵
// ---------------------------------------------------------------------------

#[test]
fn compat_matrix_every_cell() {
    for domain in Domain::ALL {
        for &op in domain.ops() {
            let allowed = compat(domain, op);
            assert!(!allowed.is_empty(), "词表操作缺矩阵行: ({domain}, {op})");
            for kind in ObjectKind::ALL {
                let result = cap(domain, op, kind);
                if allowed.contains(&kind) {
                    assert!(
                        result.is_ok(),
                        "({domain},{op})×{kind} 应合法，却报 {:?}",
                        result.err()
                    );
                } else {
                    assert_eq!(
                        result,
                        Err(ModelError::Incompatible { domain, op, kind }),
                        "({domain},{op})×{kind} 应被矩阵拒绝"
                    );
                }
            }
        }
    }
}

#[test]
fn enum_and_op_counts() {
    assert_eq!(Domain::Fs.ops().len(), 10);
    assert_eq!(Domain::Net.ops().len(), 2);
    assert_eq!(Domain::Proc.ops().len(), 1);
    assert_eq!(Domain::Sys.ops().len(), 1);
    assert_eq!(Domain::ALL.len(), 4);
    assert_eq!(ObjectKind::ALL.len(), 7);
    assert_eq!(EvidenceKind::ALL.len(), 3);
}

#[test]
fn enum_parse_roundtrip() {
    for d in Domain::ALL {
        assert_eq!(Domain::parse(d.as_str()), Some(d));
    }
    for k in ObjectKind::ALL {
        assert_eq!(ObjectKind::parse(k.as_str()), Some(k));
    }
    for e in EvidenceKind::ALL {
        assert_eq!(EvidenceKind::parse(e.as_str()), Some(e));
    }
    for s in [Scope::Exact, Scope::Prefix, Scope::Glob, Scope::Any] {
        assert_eq!(Scope::parse(s.as_str()), Some(s));
    }
    for m in [Mode::Allow, Mode::Deny, Mode::Audit] {
        assert_eq!(Mode::parse(m.as_str()), Some(m));
    }
    for p in [Protocol::Tcp, Protocol::Udp, Protocol::Unix, Protocol::Any] {
        assert_eq!(Protocol::parse(p.as_str()), Some(p));
    }
    for domain in Domain::ALL {
        for &op in domain.ops() {
            assert_eq!(Op::parse(op.as_str()), Some(op));
        }
    }
}

#[test]
fn default_scope_values() {
    assert_eq!(default_scope(Domain::Fs, Op::Truncate), Scope::Exact);
    assert_eq!(default_scope(Domain::Fs, Op::IoctlDev), Scope::Exact);
    assert_eq!(default_scope(Domain::Fs, Op::Mkdir), Scope::Prefix);
    assert_eq!(default_scope(Domain::Fs, Op::Remove), Scope::Prefix);
    assert_eq!(default_scope(Domain::Fs, Op::Ref), Scope::Prefix);
    assert_eq!(default_scope(Domain::Proc, Op::Execute), Scope::Exact);
    assert_eq!(default_scope(Domain::Fs, Op::Read), Scope::Exact);
    assert_eq!(default_scope(Domain::Net, Op::Connect), Scope::Exact);
}

#[test]
fn default_scope_all_pairs_are_concrete() {
    // 默认范围只能是 exact / prefix：glob 要展开、any 是不给权，都不能当默认
    for domain in Domain::ALL {
        for &op in domain.ops() {
            let scope = default_scope(domain, op);
            assert!(
                matches!(scope, Scope::Exact | Scope::Prefix),
                "({domain},{op}) 默认范围不合法: {scope}"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// sys 域词表三档
// ---------------------------------------------------------------------------

#[test]
fn meltdown_table() {
    assert_eq!(MELTDOWN_SYSCALLS.len(), 23);
    assert_eq!(
        MELTDOWN_GROUPS.iter().map(|(_, g)| g.len()).sum::<usize>(),
        23
    );
    let flat: Vec<&str> = MELTDOWN_GROUPS
        .iter()
        .flat_map(|(_, g)| g.iter().copied())
        .collect();
    assert_eq!(flat.len(), 23);
    assert_eq!(flat.iter().copied().collect::<HashSet<_>>().len(), 23);
    assert_eq!(
        flat.iter().copied().collect::<HashSet<_>>(),
        MELTDOWN_SYSCALLS.iter().copied().collect::<HashSet<_>>()
    );
}

#[test]
fn meltdown_names_match_sbx_c() {
    // 与旧仓库 hedwig/sandbox/sbx.c 的 DANGEROUS_SYSCALLS 名字集一致
    let sbx: HashSet<&str> = [
        "ptrace",
        "mount",
        "umount2",
        "swapon",
        "swapoff",
        "reboot",
        "sethostname",
        "init_module",
        "delete_module",
        "quotactl",
        "chroot",
        "pivot_root",
        "acct",
        "kexec_load",
        "keyctl",
        "setns",
        "unshare",
        "perf_event_open",
        "name_to_handle_at",
        "open_by_handle_at",
        "finit_module",
        "kexec_file_load",
        "bpf",
    ]
    .into_iter()
    .collect();
    assert_eq!(
        MELTDOWN_SYSCALLS.iter().copied().collect::<HashSet<_>>(),
        sbx
    );
}

#[test]
fn family_disjoint_from_meltdown() {
    assert_eq!(FAMILY_SYSCALLS.len(), 8);
    let meltdown: HashSet<&str> = MELTDOWN_SYSCALLS.iter().copied().collect();
    for name in FAMILY_SYSCALLS {
        assert!(!meltdown.contains(name), "{name} 不应同时属于熔断档");
    }
}

#[test]
fn syscall_tier_classification() {
    assert_eq!(syscall_tier("ptrace"), SyscallTier::Meltdown);
    assert_eq!(syscall_tier("bpf"), SyscallTier::Meltdown);
    assert_eq!(syscall_tier("chmod"), SyscallTier::Family);
    assert_eq!(syscall_tier("fchmodat2"), SyscallTier::Family);
    assert_eq!(syscall_tier("openat"), SyscallTier::Other);
}

#[test]
fn extra_named_syscalls_table() {
    // 规则文件可按名追加的旧接口：5 项、互不重复、与熔断/家族档不相交、定档 Other
    assert_eq!(EXTRA_NAMED_SYSCALLS.len(), 5);
    let uniq: HashSet<&str> = EXTRA_NAMED_SYSCALLS.iter().copied().collect();
    assert_eq!(uniq.len(), 5);
    let meltdown: HashSet<&str> = MELTDOWN_SYSCALLS.iter().copied().collect();
    let family: HashSet<&str> = FAMILY_SYSCALLS.iter().copied().collect();
    for name in EXTRA_NAMED_SYSCALLS {
        assert!(!meltdown.contains(name), "{name} 与熔断档重叠");
        assert!(!family.contains(name), "{name} 与家族档重叠");
        assert_eq!(syscall_tier(name), SyscallTier::Other);
    }
}

// ---------------------------------------------------------------------------
// Object 构造校验
// ---------------------------------------------------------------------------

#[test]
fn unix_endpoint_uses_path() {
    assert!(Object::unix_socket("/run/app.sock").is_ok());
    assert_eq!(
        Object::new(ObjectKind::Endpoint, "", "", None, Protocol::Unix, ""),
        Err(ModelError::UnixEndpointNeedsPath)
    );
    assert_eq!(
        Object::new(
            ObjectKind::Endpoint,
            "/run/x",
            "ignored",
            None,
            Protocol::Unix,
            ""
        ),
        Err(ModelError::UnixEndpointHasHostOrPort)
    );
    assert_eq!(
        Object::new(
            ObjectKind::Endpoint,
            "/run/x",
            "",
            Some(9),
            Protocol::Unix,
            ""
        ),
        Err(ModelError::UnixEndpointHasHostOrPort)
    );
}

#[test]
fn baseline_exec_deny_table() {
    // 危险程序熔断基线（旧 DEFAULT_EXEC_DENY 17 条）：绝对路径、互不重复
    assert_eq!(BASELINE_EXEC_DENY.len(), 17);
    let uniq: HashSet<&str> = BASELINE_EXEC_DENY.iter().copied().collect();
    assert_eq!(uniq.len(), 17);
    assert!(BASELINE_EXEC_DENY.iter().all(|p| p.starts_with('/')));
    for name in ["/bin/bash", "/usr/bin/sudo", "/usr/bin/curl", "/usr/bin/nc"] {
        assert!(BASELINE_EXEC_DENY.contains(&name), "缺基线项 {name}");
    }
}

#[test]
fn tcp_endpoint_needs_host_or_port() {
    assert_eq!(
        Object::new(ObjectKind::Endpoint, "", "", None, Protocol::Tcp, ""),
        Err(ModelError::EndpointNeedsHostOrPort)
    );
    assert!(Object::endpoint("h", None, Protocol::Tcp).is_ok());
    assert!(Object::endpoint("", Some(80), Protocol::Udp).is_ok());
}

#[test]
fn tcp_endpoint_rejects_path() {
    // path 只属于 unix 端点：它不参与 tcp/udp 语义，却会进 capability_id 的键
    assert_eq!(
        Object::new(ObjectKind::Endpoint, "/x", "h", Some(80), Protocol::Tcp, ""),
        Err(ModelError::EndpointHasUnexpectedPath)
    );
    assert_eq!(
        Object::new(ObjectKind::Endpoint, "/x", "", Some(80), Protocol::Udp, ""),
        Err(ModelError::EndpointHasUnexpectedPath)
    );
}

#[test]
fn evidence_loc_rules() {
    assert_eq!(
        Evidence::new(EvidenceKind::Intent, ""),
        Err(ModelError::EmptyEvidenceLoc)
    );
    assert_eq!(
        Evidence::new(EvidenceKind::Intent, "   "),
        Err(ModelError::EmptyEvidenceLoc)
    );
    assert!(Evidence::new(EvidenceKind::Observed, "log:1").is_ok());
}

#[test]
fn syscall_object_rules() {
    assert_eq!(
        Object::new(ObjectKind::Syscall, "", "", None, Protocol::Any, ""),
        Err(ModelError::SyscallNeedsName)
    );
    assert_eq!(
        Object::new(
            ObjectKind::Syscall,
            "/etc/passwd",
            "",
            None,
            Protocol::Any,
            "chmod"
        ),
        Err(ModelError::SyscallObjectHasLocation)
    );
}

#[test]
fn fs_object_rules() {
    assert_eq!(
        Object::new(ObjectKind::File, "", "", None, Protocol::Any, ""),
        Err(ModelError::LocationNeedsPath)
    );
    assert_eq!(
        Object::new(ObjectKind::File, "/x", "h", None, Protocol::Any, ""),
        Err(ModelError::LocationHasHostOrPort)
    );
    assert_eq!(
        Object::new(ObjectKind::File, "/x", "", None, Protocol::Tcp, ""),
        Err(ModelError::NonEndpointProtocol)
    );
    // 端点类别不能走路径构造
    assert_eq!(
        Object::at_path(ObjectKind::Endpoint, "/x"),
        Err(ModelError::EndpointNeedsHostOrPort)
    );
}

// ---------------------------------------------------------------------------
// Capability 构造校验
// ---------------------------------------------------------------------------

#[test]
fn ops_must_belong_to_domain() {
    assert_eq!(
        Capability::single(
            Domain::Fs,
            obj(ObjectKind::File),
            Op::Connect,
            Scope::Exact,
            Mode::Allow,
            intent("x")
        ),
        Err(ModelError::OpNotInDomain {
            domain: Domain::Fs,
            op: Op::Connect
        })
    );
}

#[test]
fn empty_ops_and_lineage_rejected() {
    assert_eq!(
        Capability::new(
            Domain::Fs,
            obj(ObjectKind::File),
            Vec::<Op>::new(),
            Scope::Exact,
            Mode::Allow,
            intent("x")
        ),
        Err(ModelError::EmptyOps)
    );
    assert_eq!(
        Capability::single(
            Domain::Fs,
            obj(ObjectKind::File),
            Op::Read,
            Scope::Exact,
            Mode::Allow,
            vec![]
        ),
        Err(ModelError::EmptyLineage)
    );
}

#[test]
fn cross_domain_incompatible_cells() {
    for (domain, op, kind) in [
        (Domain::Proc, Op::Execute, ObjectKind::File),
        (Domain::Proc, Op::Execute, ObjectKind::Dir),
        (Domain::Sys, Op::Use, ObjectKind::File),
        (Domain::Net, Op::Connect, ObjectKind::File),
        (Domain::Fs, Op::Mkdir, ObjectKind::Dev),
    ] {
        assert_eq!(
            cap(domain, op, kind),
            Err(ModelError::Incompatible { domain, op, kind }),
            "({domain},{op})×{kind} 应被拒绝"
        );
    }
}

#[test]
fn multi_op_capability_normalizes_order() {
    let a = Capability::new(
        Domain::Fs,
        obj(ObjectKind::File),
        [Op::Write, Op::Read],
        Scope::Exact,
        Mode::Allow,
        intent("x"),
    )
    .unwrap();
    let b = Capability::new(
        Domain::Fs,
        obj(ObjectKind::File),
        [Op::Read, Op::Read, Op::Write],
        Scope::Exact,
        Mode::Allow,
        intent("x"),
    )
    .unwrap();
    assert_eq!(a.ops(), &[Op::Read, Op::Write]);
    assert_eq!(a.id(), b.id());
}

// ---------------------------------------------------------------------------
// capability_id
// ---------------------------------------------------------------------------

#[test]
fn id_is_deterministic_and_hex16() {
    let a = cap(Domain::Fs, Op::Read, ObjectKind::File).unwrap();
    let b = cap(Domain::Fs, Op::Read, ObjectKind::File).unwrap();
    assert_eq!(a.id(), b.id());
    assert_eq!(
        a.id(),
        &capability_id(a.domain(), a.object(), a.ops(), a.scope(), a.mode())
    );
    let id = a.id().as_str();
    assert_eq!(id.len(), 16);
    assert!(id
        .chars()
        .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
}

#[test]
fn id_discriminates_every_key_dimension() {
    let base = cap(Domain::Fs, Op::Read, ObjectKind::File).unwrap();
    let mk = |domain: Domain, object: Object, scope: Scope, mode: Mode| {
        // 按域取一个合法操作（net→connect / sys→use / 其余→read）
        let op = match domain {
            Domain::Net => Op::Connect,
            Domain::Sys => Op::Use,
            _ => Op::Read,
        };
        Capability::single(domain, object, op, scope, mode, intent("x")).unwrap()
    };

    // 端口
    let p8000 = mk(
        Domain::Net,
        Object::endpoint("h", Some(8000), Protocol::Tcp).unwrap(),
        Scope::Exact,
        Mode::Allow,
    );
    let p9999 = mk(
        Domain::Net,
        Object::endpoint("h", Some(9999), Protocol::Tcp).unwrap(),
        Scope::Exact,
        Mode::Allow,
    );
    assert_ne!(p8000.id(), p9999.id());

    // 协议
    let tcp = mk(
        Domain::Net,
        Object::endpoint("h", Some(80), Protocol::Tcp).unwrap(),
        Scope::Exact,
        Mode::Allow,
    );
    let udp = mk(
        Domain::Net,
        Object::endpoint("h", Some(80), Protocol::Udp).unwrap(),
        Scope::Exact,
        Mode::Allow,
    );
    assert_ne!(tcp.id(), udp.id());

    // unix 端点 = 路径
    let sock_a = mk(
        Domain::Net,
        Object::unix_socket("/run/a.sock").unwrap(),
        Scope::Exact,
        Mode::Allow,
    );
    let sock_b = mk(
        Domain::Net,
        Object::unix_socket("/run/b.sock").unwrap(),
        Scope::Exact,
        Mode::Allow,
    );
    assert_ne!(sock_a.id(), sock_b.id());

    // 类别
    let file = cap(Domain::Fs, Op::Read, ObjectKind::File).unwrap();
    let exe = cap(Domain::Fs, Op::Read, ObjectKind::Exe).unwrap();
    assert_ne!(file.id(), exe.id());

    // 范围 / 模式
    let prefix = Capability::single(
        Domain::Fs,
        obj(ObjectKind::File),
        Op::Read,
        Scope::Prefix,
        Mode::Allow,
        intent("x"),
    )
    .unwrap();
    let deny = Capability::single(
        Domain::Fs,
        obj(ObjectKind::File),
        Op::Read,
        Scope::Exact,
        Mode::Deny,
        intent("x"),
    )
    .unwrap();
    assert_ne!(base.id(), prefix.id());
    assert_ne!(base.id(), deny.id());
}

#[test]
fn id_ignores_lineage() {
    let a = cap(Domain::Fs, Op::Read, ObjectKind::File).unwrap();
    let b = Capability::single(
        Domain::Fs,
        obj(ObjectKind::File),
        Op::Read,
        Scope::Exact,
        Mode::Allow,
        vec![observed("log:12")],
    )
    .unwrap();
    assert_eq!(a.id(), b.id(), "同五元组异证据应同 id");

    let merged = a
        .with_lineage(vec![
            Evidence::new(EvidenceKind::Intent, "x").unwrap(),
            observed("log:12"),
        ])
        .unwrap();
    assert_eq!(a.id(), merged.id());
    assert_eq!(merged.lineage().len(), 2);
}

#[test]
fn canonical_and_display() {
    let c = cap(Domain::Fs, Op::Read, ObjectKind::File).unwrap();
    let canon = canonical(c.domain(), c.object(), c.ops(), c.scope(), c.mode());
    assert_eq!(c.to_string(), canon);
    assert_eq!(canon, "fs|file|/data/a.txt|||any||read|exact|allow");

    let sock = Capability::single(
        Domain::Net,
        Object::unix_socket("/run/a.sock").unwrap(),
        Op::Connect,
        Scope::Exact,
        Mode::Allow,
        intent("x"),
    )
    .unwrap();
    assert_eq!(
        canonical(
            sock.domain(),
            sock.object(),
            sock.ops(),
            sock.scope(),
            sock.mode()
        ),
        "net|endpoint|/run/a.sock|||unix||connect|exact|allow"
    );
}

#[test]
fn canonical_escapes_separators() {
    // 历史碰撞向量：canonical 用 `|` 分隔却不转义，而自由文本字段（path/host/syscall）
    // 里可以合法出现 `|` → 不同五元组可能拼出同一串、得到同一 id。两道防线：
    // ① tcp/udp 端点禁止带 path（不参与语义的字段不进键）；② 自由文本字段转义。
    assert_eq!(
        Object::new(
            ObjectKind::Endpoint,
            "/a|b",
            "",
            Some(80),
            Protocol::Tcp,
            ""
        ),
        Err(ModelError::EndpointHasUnexpectedPath)
    );

    // fs 路径里的 `|` 被转义：不同路径不会撞 id，且转义可见
    let a = cap_path("/data/a|b");
    let b = cap_path("/data/a");
    assert_ne!(a.id(), b.id());
    let canon = canonical(a.domain(), a.object(), a.ops(), a.scope(), a.mode());
    assert!(canon.contains(r"/data/a\|b"), "canonical 未转义: {canon}");

    // 反斜杠同样转义，避免 `\|` 与 `\\|` 混淆
    assert_ne!(cap_path(r"/data/a\b").id(), cap_path("/data/a").id());
}

fn cap_path(path: &str) -> Capability {
    Capability::single(
        Domain::Fs,
        Object::at_path(ObjectKind::File, path).unwrap(),
        Op::Read,
        Scope::Exact,
        Mode::Allow,
        intent("x"),
    )
    .unwrap()
}
