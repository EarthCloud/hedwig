//! normalize 模块测试：路径、主机与端点的词法归一化。
//!
//! 跑法：`cargo test --test normalize`

use hedwig::ir::Protocol;
use hedwig::normalize::{NormalizeError, Normalizer};

fn ws() -> Normalizer {
    Normalizer::new("/ws")
}

fn ws_home(home: &str) -> Normalizer {
    Normalizer::with_home("/ws", home)
}

// ---------------------------------------------------------------------------
// path：相对基准 / `~` / 转义
// ---------------------------------------------------------------------------

#[test]
fn relative_path_uses_workspace_root() {
    assert_eq!(ws().path("a/b").unwrap(), "/ws/a/b");
    assert_eq!(ws().path("./x").unwrap(), "/ws/x");
}

#[test]
fn tilde_expands_to_workspace_root_when_no_home() {
    assert_eq!(ws().path("~/x").unwrap(), "/ws/x");
    assert_eq!(ws().path("~").unwrap(), "/ws");
    assert_eq!(ws().path("~/").unwrap(), "/ws");
}

#[test]
fn tilde_expands_to_injected_home() {
    let n = ws_home("/home/u");
    assert_eq!(n.path("~/x").unwrap(), "/home/u/x");
    assert_eq!(n.path("~").unwrap(), "/home/u");
    // 未注入时退化 workspace 根（对比）
    assert_eq!(ws().path("~/x").unwrap(), "/ws/x");
}

#[test]
fn escaped_tilde_is_not_expanded() {
    assert_eq!(ws().path(r"\~/x").unwrap(), "/ws/~/x");
    // `\~root` 转义后是字面，不报 UnsupportedHomeUser
    assert_eq!(ws().path(r"\~root").unwrap(), "/ws/~root");
}

#[test]
fn home_user_form_rejected() {
    assert_eq!(
        ws().path("~root/x"),
        Err(NormalizeError::UnsupportedHomeUser("root".to_string()))
    );
    assert_eq!(
        ws().path("~anon"),
        Err(NormalizeError::UnsupportedHomeUser("anon".to_string()))
    );
}

#[test]
fn dot_and_dotdot_segments_are_removed() {
    assert_eq!(ws().path("/a/./b/../c").unwrap(), "/a/c");
    assert_eq!(ws().path("a/./b/./c").unwrap(), "/ws/a/b/c");
}

#[test]
fn dotdot_above_root_clamps_to_root() {
    assert_eq!(ws().path("/../../x").unwrap(), "/x");
    assert_eq!(ws().path("/..").unwrap(), "/");
    assert_eq!(ws().path("../x").unwrap(), "/x");
}

#[test]
fn trailing_slash_removed_except_root() {
    assert_eq!(ws().path("/a/b/").unwrap(), "/a/b");
    assert_eq!(ws().path("/").unwrap(), "/");
    assert_eq!(ws().path("a/b/").unwrap(), "/ws/a/b");
}

#[test]
fn duplicate_separators_collapsed() {
    assert_eq!(ws().path("/a//b").unwrap(), "/a/b");
    assert_eq!(ws().path("a///b").unwrap(), "/ws/a/b");
}

#[test]
fn shell_escapes_restored() {
    assert_eq!(ws().path(r"a\ b").unwrap(), "/ws/a b");
    assert_eq!(ws().path(r"a\\b").unwrap(), r"/ws/a\b");
    // 末尾孤立反斜杠保留为字面
    assert_eq!(ws().path("/x/a\\").unwrap(), "/x/a\\");
}

#[test]
fn path_is_idempotent_without_backslash_literals() {
    // 幂等性例外（normalize.md §8-4）：含字面反斜杠的输出不纳入样本集
    let samples = [
        "/a/b/c", "/a", "/", "/ws/~/x", // 字面波浪号（转义产物），输出稳定
        "/ws/a b", "/x", "a/b/../c", "../a",
    ];
    for s in samples {
        let once = ws().path(s).unwrap();
        let twice = ws().path(&once).unwrap();
        assert_eq!(once, twice, "样本 {s:?} 不幂等: {once:?} -> {twice:?}");
    }
}

#[test]
fn path_is_pure_lexical_missing_file_ok() {
    assert_eq!(ws().path("/no/such/path/../x").unwrap(), "/no/such/x");
}

#[test]
fn symlink_not_resolved() {
    assert_eq!(ws().path("/a/link/../b").unwrap(), "/a/b");
}

#[test]
fn empty_path_rejected() {
    assert_eq!(ws().path(""), Err(NormalizeError::EmptyPath));
}

#[test]
fn nul_in_path_rejected() {
    assert_eq!(ws().path("a\0b"), Err(NormalizeError::NulInPath));
}

#[test]
fn normalize_is_deterministic() {
    for s in ["a/b", "~/x", "/a/./b", "h:80", "Example.com:8080"] {
        let n = ws();
        assert_eq!(n.path(s).unwrap(), n.path(s).unwrap());
        assert_eq!(n.host_port(s).unwrap(), n.host_port(s).unwrap());
    }
}

// ---------------------------------------------------------------------------
// host_port
// ---------------------------------------------------------------------------

#[test]
fn host_lowercased_and_port_split() {
    assert_eq!(
        ws().host_port("Example.COM:8080").unwrap(),
        ("example.com".to_string(), Some(8080))
    );
}

#[test]
fn port_absent_is_none() {
    assert_eq!(
        ws().host_port("example.com").unwrap(),
        ("example.com".to_string(), None)
    );
}

#[test]
fn host_is_trimmed() {
    assert_eq!(
        ws().host_port("  h:80  ").unwrap(),
        ("h".to_string(), Some(80))
    );
}

#[test]
fn port_out_of_range_rejected() {
    assert_eq!(
        ws().host_port("h:65536"),
        Err(NormalizeError::InvalidPort("65536".to_string()))
    );
    assert_eq!(
        ws().host_port("h:-1"),
        Err(NormalizeError::InvalidPort("-1".to_string()))
    );
    assert_eq!(
        ws().host_port("h:abc"),
        Err(NormalizeError::InvalidPort("abc".to_string()))
    );
    assert_eq!(
        ws().host_port("h:"),
        Err(NormalizeError::InvalidPort(String::new()))
    );
}

#[test]
fn empty_host_rejected() {
    assert_eq!(ws().host_port(":80"), Err(NormalizeError::EmptyHost));
    assert_eq!(ws().host_port(""), Err(NormalizeError::EmptyHost));
}

#[test]
fn ip_literal_unchanged() {
    assert_eq!(
        ws().host_port("192.0.2.7:443").unwrap(),
        ("192.0.2.7".to_string(), Some(443))
    );
    // FQDN 尾点保留、大小写折叠
    assert_eq!(
        ws().host_port("Example.COM.").unwrap(),
        ("example.com.".to_string(), None)
    );
}

#[test]
fn ipv6_bracket_form_strips_brackets() {
    assert_eq!(
        ws().host_port("[::1]:443").unwrap(),
        ("::1".to_string(), Some(443))
    );
    assert_eq!(ws().host_port("[::1]").unwrap(), ("::1".to_string(), None));
    // 裸 IPv6（无方括号）→ 整串 host，无端口
    assert_eq!(ws().host_port("::1").unwrap(), ("::1".to_string(), None));
}

// ---------------------------------------------------------------------------
// endpoint
// ---------------------------------------------------------------------------

#[test]
fn unix_endpoint_uses_path() {
    let obj = ws().endpoint("/tmp/s.sock", Protocol::Unix).unwrap();
    assert_eq!(obj.protocol(), Protocol::Unix);
    assert_eq!(obj.path(), "/tmp/s.sock");
    assert_eq!(obj.host(), "");
    assert_eq!(obj.port(), None);
    assert_eq!(obj.kind().as_str(), "endpoint");
}

#[test]
fn tcp_endpoint_builds_object() {
    let obj = ws().endpoint("h:80", Protocol::Tcp).unwrap();
    assert_eq!(obj.protocol(), Protocol::Tcp);
    assert_eq!(obj.host(), "h");
    assert_eq!(obj.port(), Some(80));
    // 相对路径形态的 unix 端点可复用 path 归一化
    let u = ws().endpoint("rel/../s.sock", Protocol::Unix).unwrap();
    assert_eq!(u.path(), "/ws/s.sock");
}

#[test]
fn endpoint_propagates_errors() {
    assert_eq!(
        ws().endpoint(":80", Protocol::Tcp),
        Err(NormalizeError::EmptyHost)
    );
    assert_eq!(
        ws().endpoint("", Protocol::Any),
        Err(NormalizeError::EmptyHost)
    );
    // InvalidObject 只兜底模型层拒绝，正常输入不可达（host_port 已保证 host 非空、
    // 端口合法）——此处验证 Protocol::Any 与 host 组合是合法构造
    let obj = ws().endpoint("h:80", Protocol::Any).unwrap();
    assert_eq!(obj.protocol(), Protocol::Any);
    assert_eq!(obj.host(), "h");
    assert_eq!(obj.port(), Some(80));
}

// ---------------------------------------------------------------------------
// 构造与访问器
// ---------------------------------------------------------------------------

#[test]
fn workspace_root_accessor_returns_normalized_root() {
    assert_eq!(Normalizer::new("/ws/").workspace_root(), "/ws");
    assert_eq!(Normalizer::new("").workspace_root(), "/");
    assert_eq!(Normalizer::new("/a//b/./c").workspace_root(), "/a/b/c");
}
