//! python 前端测试：语法树、常量折叠与目录查表。
//!
//! 跑法：`cargo test --test python_frontend`

use hedwig::catalog::SemanticCatalog;
use hedwig::diagnostics::WarningKind;
use hedwig::frontends::python::PythonFrontend;
use hedwig::frontends::FrontendError;
use hedwig::ir::{Domain, EvidenceKind, Mode, ObjectKind, Op, Protocol, Scope};
use hedwig::normalize::Normalizer;

fn run(raw: &str) -> hedwig::frontends::FrontendOutcome {
    PythonFrontend::new(Normalizer::new("/ws"), SemanticCatalog::embedded_python())
        .ingest(raw)
        .expect("ingest 应成功")
}

#[test]
fn py_static_dir_prefix_read_via_local_alias() {
    // `os.path.join(模块常量, 动态)` 经真实路径包装 + 局部变量 → 前缀读卡
    let r = run(r#"
import os
STATIC_DIR = "/srv/www/static"
def do_get(self):
    path = self.path.split("?", 1)[0]
    target = os.path.realpath(os.path.join(STATIC_DIR, path.lstrip("/")))
    with open(target, "rb") as f:
        return f.read()
"#);
    let cap = r
        .items
        .iter()
        .find(|c| c.domain() == Domain::Fs)
        .expect("应产出前缀读卡");
    assert_eq!(cap.object().path(), "/srv/www/static");
    assert_eq!(cap.object().kind(), ObjectKind::Dir);
    assert_eq!(cap.scope(), Scope::Prefix);
    assert_eq!(cap.ops(), &[Op::Read]);
    assert!(r.warnings.iter().any(|w| w.detail.contains("前缀切片授权")));
}

#[test]
fn py_open_read_write() {
    // 默认读
    let r = run(r#"f = open("a.txt")"#);
    assert_eq!(r.items.len(), 1);
    assert_eq!(r.items[0].domain(), Domain::Fs);
    assert_eq!(r.items[0].ops(), &[Op::Read]);
    assert_eq!(r.items[0].object().path(), "/ws/a.txt");
    assert_eq!(r.items[0].object().kind(), ObjectKind::File);
    assert_eq!(r.items[0].scope(), Scope::Exact);
    assert_eq!(r.items[0].mode(), Mode::Allow);
    assert_eq!(r.items[0].lineage()[0].kind(), EvidenceKind::Static);
    assert!(r.items[0].lineage()[0].loc().starts_with("python:"));

    // w → 写
    let r2 = run(r#"open("b.log", "w")"#);
    assert_eq!(r2.items[0].ops(), &[Op::Write]);

    // a → 写（map）
    let r3 = run(r#"open("c.log", "a")"#);
    assert_eq!(r3.items[0].ops(), &[Op::Write]);

    // r+ → 读+写一张卡
    let r4 = run(r#"open("d.dat", "r+")"#);
    assert_eq!(r4.items[0].ops(), &[Op::Read, Op::Write]);
}

#[test]
fn py_glob_scope() {
    let r = run(r#"open("data/*.log", "w")"#);
    assert_eq!(r.items[0].scope(), Scope::Glob);
}

#[test]
fn py_requests_url() {
    let r = run(r#"requests.get("https://example.com/index.html")"#);
    assert_eq!(r.items.len(), 1);
    let cap = &r.items[0];
    assert_eq!(cap.domain(), Domain::Net);
    assert_eq!(cap.ops(), &[Op::Connect]);
    assert_eq!(cap.object().kind(), ObjectKind::Endpoint);
    assert_eq!(cap.object().host(), "example.com");
    assert_eq!(cap.object().port(), Some(443));
    assert_eq!(cap.object().protocol(), Protocol::Tcp);
    // http → 80
    let r2 = run(r#"requests.post("http://api.local/x")"#);
    assert_eq!(r2.items[0].object().port(), Some(80));
}

#[test]
fn py_subprocess_exe() {
    let r = run(r#"subprocess.run(["/bin/echo", "hi"])"#);
    assert_eq!(r.items.len(), 1);
    assert_eq!(r.items[0].domain(), Domain::Proc);
    assert_eq!(r.items[0].ops(), &[Op::Execute]);
    assert_eq!(r.items[0].object().kind(), ObjectKind::Exe);
    assert_eq!(r.items[0].object().path(), "/bin/echo");
}

#[test]
fn py_subprocess_shell_audit() {
    let r = run(r#"subprocess.run("ls -la", shell=True)"#);
    // 自由命令 → bash audit 卡 + 盲区警告
    assert_eq!(r.items.len(), 1);
    assert_eq!(r.items[0].mode(), Mode::Audit);
    assert_eq!(r.items[0].object().path(), "/bin/bash");
    assert!(r.warnings.iter().any(|w| w.kind == WarningKind::BlindSpot));
}

#[test]
fn py_exec_family() {
    let r = run(r#"os.execv("/usr/bin/env", ["env"])"#);
    assert_eq!(r.items.len(), 1);
    assert_eq!(r.items[0].object().path(), "/usr/bin/env");
}

#[test]
fn py_dynamic_path_warns_no_card() {
    // 函数参数（非模块级常量）→ 无法折叠 → 不产卡
    let r = run(r#"
def write(p):
    open(p)
write("/etc/x")
"#);
    assert!(r.items.is_empty(), "参数动态路径不产卡: {:?}", r.items);
    assert!(r.warnings.iter().any(|w| w.kind == WarningKind::BlindSpot));
    assert!(r.warnings.iter().any(|w| w.detail.contains("动态")));

    // 模块级常量（无环境变量搅动）→ 常量折叠产 exact 卡
    let r2 = run(r#"
path = "/etc/passwd"
open(path)
"#);
    assert_eq!(r2.items.len(), 1);
    assert_eq!(r2.items[0].scope(), Scope::Exact);
    assert_eq!(r2.items[0].object().path(), "/etc/passwd");
}

#[test]
fn py_baseline_no_grant() {
    // 熔断基线程序不自授
    let r = run(r#"subprocess.run(["/bin/bash", "-c", "id"])"#);
    assert!(r.items.is_empty());
    assert!(r.warnings.iter().any(|w| w.detail.contains("熔断基线")));
    // 裸命令名 → 警告不产卡
    let r2 = run(r#"subprocess.run(["ls", "-l"])"#);
    assert!(r2.items.is_empty());
    assert!(r2.warnings.iter().any(|w| w.detail.contains("裸名")));
}

#[test]
fn py_import_profile_injects_bootstrap_cards() {
    // v2：命中 ModuleProfile → fs 资源注入 bootstrap 读卡（http.client → /etc/ssl/certs/）+ net 提示
    let r = run(r#"import http.client"#);
    assert!(!r.items.is_empty(), "http.client 应注入 fs 读卡");
    assert!(r
        .items
        .iter()
        .any(|c| c.domain() == Domain::Fs && c.ops() == [Op::Read]));
    assert!(r
        .items
        .iter()
        .any(|c| c.object().path().starts_with("/etc/ssl/certs")));
    assert_eq!(r.items[0].mode(), Mode::Allow);
    assert!(r.items[0].lineage()[0].loc().starts_with("python:1"));
    // net 面 → 提示不授权
    assert!(r.warnings.iter().any(|w| w.detail.contains("模块 net 面")));
    // 未知 import → 盲区警告
    let r2 = run(r#"import pandas"#);
    assert!(r2
        .warnings
        .iter()
        .any(|w| w.detail.contains("未知 import: pandas")));
    // ctypes → 盲区登记（fs/net 全空）
    let r3 = run(r#"import ctypes"#);
    assert!(r3.warnings.iter().any(|w| w.detail.contains("盲区登记")));
}

#[test]
fn py_syntax_error_unparsable() {
    let err = PythonFrontend::new(Normalizer::new("/ws"), SemanticCatalog::embedded_python())
        .ingest("def f(:\n  pass\n")
        .unwrap_err();
    assert!(matches!(err, FrontendError::Unparsable { .. }));
}

#[test]
fn py_lineage_loc_present() {
    let r = run(r#"open("/etc/hosts")"#);
    assert_eq!(r.items[0].lineage()[0].loc(), "python:1");
}

#[test]
fn py_deterministic() {
    let src = r#"
import http.client
open("a.txt")
requests.get("http://example.com/")
"#;
    let a = run(src);
    let b = run(src);
    assert_eq!(a, b);
    // http.client（1 张 fs 读卡）+ open + requests = 3
    assert_eq!(a.items.len(), 3);
}

// ---------------------------------------------------------------------------
// 别名解析 / 常量折叠 / 动态值三档
// ---------------------------------------------------------------------------

#[test]
fn py_alias_import_as_resolves_callee() {
    // import requests as r; r.get(...) → requests.get
    let r = run(r#"
import requests as r
r.get("https://example.com/")
"#);
    // 别名解析到 requests.* → 1 张 net 卡；import 面另有模块资源卡（fs）
    let net = r
        .items
        .iter()
        .find(|c| c.domain() == Domain::Net)
        .expect("requests.get → net 卡");
    assert_eq!(net.object().host(), "example.com");
    assert_eq!(net.object().port(), Some(443));

    // from urllib.request import urlopen as uo —— 别名解析；import 面注入 mod_urllib fs 卡
    let r2 = run(r#"
from urllib.request import urlopen as uo
uo("http://api.local/x")
"#);
    assert!(r2.items.iter().any(|c| {
        c.domain() == Domain::Net
            && c.object().host() == "api.local"
            && c.object().port() == Some(80)
    }));
    // 别名 → urllib.request.urlopen 符号命中（脚本首行为空行，uo 调用在第 3 行）
    assert!(r2
        .items
        .iter()
        .any(|c| c.domain() == Domain::Net && c.lineage()[0].loc() == "python:3"));
}

#[test]
fn py_alias_shadowed_is_not_resolved() {
    // r 被赋值遮蔽后不作为别名
    let r = run(r#"
import requests as r
r = None
r.get("https://example.com/")
"#);
    // callee "r.get" 无目录条目 → 不产卡（不误认作 requests.get）
    assert!(
        !r.items.iter().any(|c| c.domain() == Domain::Net),
        "遮蔽后不该解析出 net 卡: {:?}",
        r.items
    );
}

#[test]
fn py_fold_const_join_and_fstring() {
    // 模块级常量 + os.path.join 折叠 → exact
    let r = run(r#"
LOG_DIR = "/var/log/app"
open(os.path.join(LOG_DIR, "run.log"), "a")
"#);
    assert_eq!(r.items.len(), 1);
    assert_eq!(r.items[0].ops(), &[Op::Write]);
    assert_eq!(r.items[0].scope(), Scope::Exact);
    assert_eq!(r.items[0].object().path(), "/var/log/app/run.log");

    // f-string 全字面量折叠
    let r2 = run(r#"open(f"/etc/app/{'conf'}.ini")"#);
    assert_eq!(r2.items[0].object().path(), "/etc/app/conf.ini");
    assert_eq!(r2.items[0].scope(), Scope::Exact);

    // BinOp 拼接折叠
    let r3 = run(r#"open("/data/" + "x.csv")"#);
    assert_eq!(r3.items[0].object().path(), "/data/x.csv");
}

#[test]
fn py_with_context_expr_is_called() {
    // with 语句的 context 表达式本身就是资源调用 → 必须下钻（回归：with open 曾漏卡）
    let r = run(r#"
with open("/var/lib/app/report.json", "w") as f:
    f.write("x")
"#);
    assert_eq!(r.items.len(), 1, "items={:?}", r.items);
    assert_eq!(r.items[0].object().path(), "/var/lib/app/report.json");
    assert_eq!(r.items[0].ops(), &[Op::Write]);
    assert_eq!(r.items[0].mode(), Mode::Allow);
    // 多 item 的 with（with a, b:）每个 context 都下钻
    let r2 = run(r#"
with open("/a.csv") as x, open("/b.csv") as y:
    pass
"#);
    let paths: Vec<&str> = r2.items.iter().map(|c| c.object().path()).collect();
    assert!(paths.contains(&"/a.csv"));
    assert!(paths.contains(&"/b.csv"));
}

#[test]
fn py_dynamic_prefix_slices_bounded() {
    // 动态路径（函数参数）+ 字面前缀 → prefix 卡（有界超授）+ 警告
    let r = run(r#"
def report(id):
    open(f"/data/{id}/report.csv", "w")
report(1)
"#);
    assert_eq!(
        r.items.len(),
        1,
        "items={:?} warnings={:?}",
        r.items,
        r.warnings
    );
    assert_eq!(r.items[0].scope(), Scope::Prefix);
    assert_eq!(r.items[0].object().kind(), ObjectKind::Dir);
    assert_eq!(r.items[0].object().path(), "/data");
    assert_eq!(r.items[0].ops(), &[Op::Read]); // 前缀卡只授读面（write × dir 不相容）
    assert!(r.warnings.iter().any(|w| w.detail.contains("前缀切片授权")));
    // 动态写面 → 明确警告，不随前缀授权
    assert!(r
        .warnings
        .iter()
        .any(|w| w.detail.contains("动态写面无前缀授权")));

    // 前缀过短（无完整段）→ 不产卡
    let r2 = run(r#"open(f"/{x}/y.csv")"#);
    assert!(r2.items.is_empty());
    assert!(r2.warnings.iter().any(|w| w.detail.contains("前缀过短")));
}

#[test]
fn py_dynamic_url_any_host_with_port() {
    // 动态主机（函数参数）+ scheme 字面前缀 → 任意主机:443
    let r = run(r#"
def fetch(host):
    requests.get(f"https://{host}/api")
fetch("example.com")
"#);
    assert_eq!(r.items.len(), 1);
    assert_eq!(r.items[0].object().host(), "");
    assert_eq!(r.items[0].object().port(), Some(443));
    assert_eq!(r.items[0].scope(), Scope::Exact);
    assert!(r.warnings.iter().any(|w| w.detail.contains("任意主机:443")));

    // 无 scheme 线索 → 不产卡
    let r2 = run(r#"requests.get(f"/api/{x}")"#);
    assert!(r2.items.is_empty());
    assert!(r2
        .warnings
        .iter()
        .any(|w| w.detail.contains("动态 URL 无 scheme")));
}

#[test]
fn py_empty_warns_but_ok() {
    let r = run("");
    assert!(r.items.is_empty());
    assert_eq!(r.warnings.len(), 1);
}
