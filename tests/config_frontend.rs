//! config 前端测试（tree-sitter-nginx → config_path 条目）。
//!
//! 跑法：`cargo test --test config_frontend`

use hedwig::catalog::SemanticCatalog;
use hedwig::frontends::config::ConfigFrontend;
use hedwig::ir::{Domain, EvidenceKind, Mode, ObjectKind, Op, Protocol, Scope};
use hedwig::normalize::Normalizer;

fn run(raw: &str) -> hedwig::frontends::FrontendOutcome {
    ConfigFrontend::new(Normalizer::new("/ws"), SemanticCatalog::embedded_config())
        .ingest(raw)
        .expect("ingest 应成功")
}

const SAMPLE: &str = r#"
worker_processes 2;
http {
    server {
        listen 8080;
        root /var/www/html;
        access_log /var/log/nginx/access.log;
        error_log /var/log/nginx/error.log;
        include conf.d/*.conf;
    }
}
"#;

#[test]
fn config_nginx_listen_binds_port() {
    let r = run(SAMPLE);
    let listen = r
        .items
        .iter()
        .find(|c| c.domain() == Domain::Net)
        .expect("应有 net 卡");
    assert_eq!(listen.ops(), &[Op::Bind]);
    assert_eq!(listen.object().kind(), ObjectKind::Endpoint);
    assert_eq!(listen.object().protocol(), Protocol::Tcp);
    assert_eq!(listen.object().port(), Some(8080));
    assert_eq!(listen.object().host(), "");
    assert_eq!(listen.scope(), Scope::Exact);
    assert_eq!(listen.mode(), Mode::Allow);
    assert_eq!(listen.lineage()[0].kind(), EvidenceKind::Static);
    assert!(listen.lineage()[0].loc().starts_with("config:"));
}

#[test]
fn config_nginx_fs_directives() {
    let r = run(SAMPLE);
    // root → fs.read × dir prefix
    let root = r
        .items
        .iter()
        .find(|c| c.object().path() == "/var/www/html")
        .expect("root 卡");
    assert_eq!(root.domain(), Domain::Fs);
    assert_eq!(root.ops(), &[Op::Read]);
    assert_eq!(root.object().kind(), ObjectKind::Dir);
    assert_eq!(root.scope(), Scope::Prefix);
    // access_log → fs.write × file exact
    let log = r
        .items
        .iter()
        .find(|c| c.object().path() == "/var/log/nginx/access.log")
        .expect("access_log 卡");
    assert_eq!(log.ops(), &[Op::Write]);
    assert_eq!(log.scope(), Scope::Exact);
    // error_log 同
    assert!(r
        .items
        .iter()
        .any(|c| c.object().path() == "/var/log/nginx/error.log"));
    // include → fs.read exact
    let inc = r
        .items
        .iter()
        .find(|c| c.object().path() == "/ws/conf.d/*.conf")
        .expect("include 卡");
    assert_eq!(inc.ops(), &[Op::Read]);
}

#[test]
fn config_nginx_unmatched_directives_no_card() {
    // worker_processes 等非资源指令不产卡、不警告噪音
    let r = run(SAMPLE);
    assert!(!r.items.iter().any(|c| c.object().path().contains("worker")));
}

#[test]
fn config_bad_syntax_unparsable() {
    // notaport 不是合法 listen 参数 → 树含 ERROR → Unparsable（不静默）
    let err = ConfigFrontend::new(Normalizer::new("/ws"), SemanticCatalog::embedded_config())
        .ingest("http { server { listen notaport; } }")
        .unwrap_err();
    assert!(matches!(
        err,
        hedwig::frontends::FrontendError::Unparsable { .. }
    ));
}

#[test]
fn config_no_trailing_newline_ok() {
    // 缺分号才是 ERROR；文件末尾缺换行只产生 MISSING `_newline`
    // （nginx 本身接受）→ 不应拒绝（回归：MISSING 曾误触发 Unparsable）
    let r =
        run("http {\n    server {\n        listen 8080;\n        root /var/www/html;\n    }\n}");
    assert!(r.items.iter().any(|c| c.domain() == Domain::Net));
    assert!(r.items.iter().any(|c| c.object().path() == "/var/www/html"));
}

#[test]
fn config_deterministic() {
    let a = run(SAMPLE);
    let b = run(SAMPLE);
    assert_eq!(a, b);
    // listen + root + access_log + error_log + include = 5 卡
    assert_eq!(a.items.len(), 5);
}
