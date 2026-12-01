//! bootstrap 模块测试：内置依赖、宿主刷新与能力生成。
//! 跑法：`cargo test --test bootstrap`

use hedwig::compile::bootstrap::{
    blind_spots, bootstrap_capabilities, BootstrapSchema, HostProbe, SchemaEntry, SchemaError,
    STANDARD_LIB_DIRS,
};
use hedwig::diagnostics::WarningKind;
use hedwig::ir::{Domain, Mode, Op, Scope};

struct FakeProbe;
impl HostProbe for FakeProbe {
    fn interpreter_path(&self, _runtime: &str) -> Option<String> {
        Some("/usr/bin/python3.11".to_string())
    }
    fn stdlib_dirs(&self, _runtime: &str) -> Vec<String> {
        vec![
            "/usr/lib/python3.11".to_string(),
            "/opt/python3.11".to_string(),
        ]
    }
    fn ld_cache_targets(&self) -> Vec<String> {
        vec!["/etc/ld.so.cache".to_string()]
    }
}

#[test]
fn bootstrap_embedded_known_runtime() {
    let s = BootstrapSchema::embedded("python3.11").unwrap();
    assert_eq!(s.runtime, "python3.11");
    assert!(s
        .entries
        .contains(&SchemaEntry::Interpreter("/usr/bin/python3.11".to_string())));
}

#[test]
fn bootstrap_unknown_runtime_none() {
    assert!(BootstrapSchema::embedded("ruby3").is_none());
}

#[test]
fn refresh_uses_runtime_and_probe() {
    let mut expected = BootstrapSchema::embedded("python3.11").unwrap();
    expected
        .entries
        .push(SchemaEntry::StdlibDir("/opt/python3.11".to_string()));
    expected.entries.sort();
    assert_eq!(
        BootstrapSchema::refresh("python3.11", &FakeProbe).unwrap(),
        expected
    );
    // 未收录 runtime + probe 也说不认识 → UnknownRuntime
    struct EmptyProbe;
    impl HostProbe for EmptyProbe {
        fn interpreter_path(&self, _r: &str) -> Option<String> {
            None
        }
        fn stdlib_dirs(&self, _r: &str) -> Vec<String> {
            vec![]
        }
        fn ld_cache_targets(&self) -> Vec<String> {
            vec![]
        }
    }
    assert!(matches!(
        BootstrapSchema::refresh("unknown-x", &EmptyProbe),
        Err(SchemaError::UnknownRuntime(_))
    ));
}

#[test]
fn bootstrap_refresh_idempotent() {
    let a = BootstrapSchema::refresh("python3.11", &FakeProbe).unwrap();
    let b = BootstrapSchema::refresh("python3.11", &FakeProbe).unwrap();
    assert_eq!(a, b);
}

#[test]
fn bootstrap_capabilities_read_exec_only() {
    let s = BootstrapSchema::embedded("python3.11").unwrap();
    let caps = bootstrap_capabilities(&s).unwrap();
    for c in &caps {
        assert!(
            matches!(c.domain(), Domain::Fs | Domain::Proc),
            "意外域 {}",
            c.domain()
        );
        assert!(
            c.ops()
                .iter()
                .all(|op| matches!(op, Op::Read | Op::Execute)),
            "bootstrap 面只授读/执行"
        );
        assert_eq!(c.mode(), Mode::Allow);
        // 证据 = Static @ bootstrap:<runtime>
        assert_eq!(c.lineage()[0].kind().as_str(), "static");
        assert!(c.lineage()[0].loc().starts_with("bootstrap:"));
    }
    // 解释器 → read + execute 两条；stdlib → prefix read；ld 缓存 → exact read；
    // 标准库目录 → 每条一卡（read+execute prefix）
    assert_eq!(caps.len(), 4 + STANDARD_LIB_DIRS.len());
    let stdlib = caps
        .iter()
        .find(|c| c.scope() == Scope::Prefix && c.object().path() == "/usr/lib/python3.11")
        .expect("stdlib 目录能力");
    assert!(matches!(stdlib.ops()[0], Op::Read));
    // 标准库目录 = 读 + 遍历（read_exec 投影为 LX_READ_DIR|READ_FILE|EXECUTE）
    let lib = caps
        .iter()
        .find(|c| c.object().path() == "/lib64")
        .expect("标准库目录能力");
    assert_eq!(lib.scope(), Scope::Prefix);
    assert!(lib.ops().contains(&Op::Read) && lib.ops().contains(&Op::Execute));
}

#[test]
fn bootstrap_capabilities_no_internal_trust() {
    // 不做内部降级：web 域也照常产出（降级由驱动层统一 trust::apply）
    let s = BootstrapSchema::embedded("python3.11").unwrap();
    let caps = bootstrap_capabilities(&s).unwrap();
    assert!(!caps.is_empty());
}

#[test]
fn bootstrap_blind_spot_denied_not_granted() {
    let s = BootstrapSchema::embedded("python3.11").unwrap();
    let caps_before = bootstrap_capabilities(&s).unwrap().len();
    let warnings = blind_spots();
    assert!(!warnings.is_empty());
    assert!(warnings.iter().all(|w| w.kind == WarningKind::BlindSpot));
    // 盲区不改变能力集
    assert_eq!(bootstrap_capabilities(&s).unwrap().len(), caps_before);
}

#[test]
fn bootstrap_deterministic() {
    let s = BootstrapSchema::embedded("python3.11").unwrap();
    let a = bootstrap_capabilities(&s).unwrap();
    let b = bootstrap_capabilities(&s).unwrap();
    assert_eq!(a, b);
    let w1 = blind_spots();
    let w2 = blind_spots();
    assert_eq!(w1, w2);
}
