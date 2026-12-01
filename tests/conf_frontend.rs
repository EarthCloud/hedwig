//! conf 前端测试：键值配置扫描。
//!
//! 跑法：`cargo test --test conf_frontend`

use hedwig::frontends::conf::ConfFrontend;
use hedwig::frontends::FrontendOutcome;
use hedwig::ir::{Domain, ObjectKind, Op, Protocol, Scope};
use hedwig::normalize::Normalizer;

fn run(raw: &str) -> FrontendOutcome {
    ConfFrontend::new(Normalizer::new("/ws"))
        .ingest_text(raw)
        .expect("ingest 应成功")
}

fn find_net(out: &FrontendOutcome, op: Op) -> Vec<&hedwig::ir::Capability> {
    out.items
        .iter()
        .filter(|c| c.domain() == Domain::Net && c.ops().contains(&op))
        .collect()
}

#[test]
fn conf_url_to_connect() {
    let r = run("API_URL=http://127.0.0.1:8000/data\n");
    let nets = find_net(&r, Op::Connect);
    assert_eq!(nets.len(), 1, "warnings={:?}", r.warnings);
    assert_eq!(nets[0].object().host(), "127.0.0.1");
    assert_eq!(nets[0].object().port(), Some(8000));
    assert_eq!(nets[0].object().protocol(), Protocol::Tcp);
    assert!(nets[0].lineage()[0].loc().starts_with("conf:"));
}

#[test]
fn conf_https_default_port() {
    let r = run("BASE_URL=\"https://api.example.com/v1\"\n");
    let nets = find_net(&r, Op::Connect);
    assert_eq!(nets[0].object().host(), "api.example.com");
    assert_eq!(nets[0].object().port(), Some(443));
}

#[test]
fn conf_ip_port_to_connect() {
    let r = run("CALLBACK=10.0.0.1:4444 # 回连地址\n");
    let nets = find_net(&r, Op::Connect);
    assert_eq!(nets.len(), 1);
    assert_eq!(nets[0].object().host(), "10.0.0.1");
    assert_eq!(nets[0].object().port(), Some(4444));
}

#[test]
fn conf_output_csv_write_and_parent_dir() {
    let r = run("OUTPUT_CSV=/var/data/output.csv\n");
    let fs: Vec<_> = r
        .items
        .iter()
        .filter(|c| c.domain() == Domain::Fs)
        .collect();
    assert_eq!(fs.len(), 2, "文件写 + 父目录写: {:?}", fs);
    let file = fs
        .iter()
        .find(|c| c.object().kind() == ObjectKind::File)
        .expect("文件写卡");
    assert_eq!(file.object().path(), "/var/data/output.csv");
    assert_eq!(file.ops(), &[Op::Write]);
    assert_eq!(file.scope(), Scope::Exact);
    let dir = fs
        .iter()
        .find(|c| c.object().kind() == ObjectKind::Dir)
        .expect("父目录写卡");
    assert_eq!(dir.object().path(), "/var/data");
    assert_eq!(dir.scope(), Scope::Prefix);
    assert_eq!(dir.ops(), &[Op::Mkdir]); // 目录写 = mkdir（对象是父目录）
}

#[test]
fn conf_data_dir_write_prefix() {
    let r = run("DATA_DIR=/data\n");
    let fs: Vec<_> = r
        .items
        .iter()
        .filter(|c| c.domain() == Domain::Fs)
        .collect();
    assert_eq!(fs.len(), 1);
    assert_eq!(fs[0].object().kind(), ObjectKind::Dir);
    assert_eq!(fs[0].scope(), Scope::Prefix);
    assert_eq!(fs[0].ops(), &[Op::Mkdir]);
}

#[test]
fn conf_static_dir_read_prefix() {
    let r = run("STATIC_DIR=/srv/www/static\n");
    let fs: Vec<_> = r
        .items
        .iter()
        .filter(|c| c.domain() == Domain::Fs)
        .collect();
    assert_eq!(fs.len(), 1);
    assert_eq!(fs[0].object().path(), "/srv/www/static");
    assert_eq!(fs[0].object().kind(), ObjectKind::Dir);
    assert_eq!(fs[0].scope(), Scope::Prefix);
    assert_eq!(fs[0].ops(), &[Op::Read]);
}

#[test]
fn conf_port_key_binds() {
    let r = run("PORT=8080\n");
    let binds = find_net(&r, Op::Bind);
    assert_eq!(binds.len(), 1, "warnings={:?}", r.warnings);
    assert_eq!(binds[0].object().host(), "0.0.0.0");
    assert_eq!(binds[0].object().port(), Some(8080));
}

#[test]
fn conf_unknown_path_key_warns_without_card() {
    let r = run("SOMETHING_WEIRD=/etc/passwd\n");
    assert!(r.items.is_empty(), "方向未知不产卡: {:?}", r.items);
    assert!(r.warnings.iter().any(|w| w.detail.contains("方向未知")));
}

#[test]
fn conf_ingest_path_adds_self_read() {
    let out = ConfFrontend::new(Normalizer::new("/app"))
        .ingest_path(
            "/app/conf/fetch.conf",
            "API_URL=http://127.0.0.1:8000/data\n",
        )
        .expect("ingest 应成功");
    let read = out
        .items
        .iter()
        .find(|c| c.domain() == Domain::Fs && c.ops() == [Op::Read])
        .expect("配置文件自身的读卡");
    assert_eq!(read.object().path(), "/app/conf/fetch.conf");
    assert_eq!(read.object().kind(), ObjectKind::File);
    assert_eq!(read.scope(), Scope::Exact);
}

#[test]
fn conf_comments_and_noise_ignored() {
    let r = run("# 注释\n; 分号注释\n[section]\n\nLOG_LEVEL=INFO\n-- 破折号行\n");
    assert!(r.items.is_empty(), "items={:?}", r.items);
}

#[test]
fn conf_deterministic() {
    let raw = "API_URL=http://127.0.0.1:8000/data\nOUTPUT_CSV=/var/data/out.csv\nPORT=8080\n";
    let a = run(raw);
    let b = run(raw);
    assert_eq!(a, b);
}

#[test]
fn conf_sensitive_path_not_granted() {
    // 配置文件里写 /etc/shadow 也不授权：敏感路径基线优先于配置扫描
    let r = run("OUTPUT_FILE=/etc/shadow\nWHATEVER=/root/.ssh/id_rsa\n");
    assert!(
        !r.items
            .iter()
            .any(|c| c.object().path().starts_with("/etc/shadow")),
        "敏感路径不应产卡: {:?}",
        r.items
    );
    assert!(
        !r.items
            .iter()
            .any(|c| c.object().path().starts_with("/root")),
        "敏感路径不应产卡: {:?}",
        r.items
    );
    assert!(r.warnings.iter().any(|w| w.detail.contains("敏感路径基线")));
}
