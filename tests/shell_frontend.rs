//! shell 前端测试：词法级解析与重定向前缀。
//!
//! 边界说明（实测口径）：本前端**只**从重定向与"含 `/` 的命令"取证据；
//! 命令参数不当路径猜（裸名走 bootstrap/联调）——避免把 `ls -l` 的 `-l` 当路径。
//!
//! 跑法：`cargo test --test shell_frontend`

use hedwig::frontends::shell::ShellFrontend;
use hedwig::frontends::FrontendOutcome;
use hedwig::ir::{Domain, ObjectKind, Op, Scope};
use hedwig::normalize::Normalizer;

fn run(raw: &str) -> FrontendOutcome {
    ShellFrontend::new(Normalizer::new("/ws"))
        .ingest(raw)
        .expect("ingest 应成功")
}

#[test]
fn sh_output_redirect_is_write() {
    let r = run("printf ok > /var/app/status.txt\n");
    let w = r
        .items
        .iter()
        .find(|c| c.ops().contains(&Op::Write))
        .expect("重定向写卡");
    assert_eq!(w.domain(), Domain::Fs);
    assert_eq!(w.object().path(), "/var/app/status.txt");
    assert_eq!(w.object().kind(), ObjectKind::File);
    assert_eq!(w.scope(), Scope::Exact);
}

#[test]
fn sh_input_redirect_is_read() {
    let r = run("wc -l < /var/log/app.log\n");
    let rd = r
        .items
        .iter()
        .find(|c| c.ops().contains(&Op::Read))
        .expect("重定向读卡");
    assert_eq!(rd.object().path(), "/var/log/app.log");
}

#[test]
fn sh_absolute_command_is_exec_card() {
    let r = run("/usr/bin/tar -czf /var/backup/app.tgz /var/app/data\n");
    let ex = r
        .items
        .iter()
        .find(|c| c.domain() == Domain::Proc)
        .expect("执行卡");
    assert_eq!(ex.object().path(), "/usr/bin/tar");
    assert_eq!(ex.ops(), &[Op::Execute]);
}

#[test]
fn sh_bare_command_warns_no_guessing() {
    let r = run("tar -czf /var/backup/app.tgz /var/app/data\n");
    assert!(r.items.is_empty(), "不猜参数与裸名: {:?}", r.items);
    assert!(r.warnings.iter().any(|w| w.detail.contains("裸命令名")));
}

#[test]
fn sh_relative_redirect_uses_workspace_root() {
    let r = run("echo hi > out.txt\n");
    let w = r
        .items
        .iter()
        .find(|c| c.ops().contains(&Op::Write))
        .unwrap();
    assert_eq!(w.object().path(), "/ws/out.txt");
}

#[test]
fn sh_dynamic_segment_warns() {
    let r = run("cat $HOME/.bashrc > /tmp/x\n");
    assert!(
        r.warnings.iter().any(|w| w.detail.contains("动态")),
        "warnings={:?}",
        r.warnings
    );
}

#[test]
fn sh_sudo_in_baseline_warns_and_not_granted() {
    let r = run("sudo cat /etc/shadow > /tmp/leak\n");
    assert!(r.warnings.iter().any(|w| w.detail.contains("熔断基线")));
    assert!(!r.items.iter().any(|c| c.object().path().contains("sudo")));
}

#[test]
fn sh_comment_and_blank_lines_ignored() {
    let r = run("# 注释\n\n   \n");
    assert!(r.items.is_empty(), "items={:?}", r.items);
}

#[test]
fn sh_quoted_utf8_paths_keep_their_redirects_across_statements() {
    let result = run("printf ok > '结果.txt'; wc -c < '结果.txt'\n");
    assert!(result
        .items
        .iter()
        .any(|card| { card.object().path() == "/ws/结果.txt" && card.ops() == [Op::Write] }));
    assert!(result
        .items
        .iter()
        .any(|card| { card.object().path() == "/ws/结果.txt" && card.ops() == [Op::Read] }));
}

#[test]
fn sh_compact_redirects_do_not_expand_the_authorized_set() {
    let result = run("/usr/bin/cat </srv/input >/srv/output\n");
    assert!(result.items.iter().all(|card| card.domain() != Domain::Fs));
}

#[test]
fn sh_deterministic() {
    let raw = "tar -czf /var/backup/a.tgz /var/app/data\ncat /etc/os-release > /tmp/o\n";
    assert_eq!(run(raw), run(raw));
}
