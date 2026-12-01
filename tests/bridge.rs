//! bridge 模块测试：CLI 参数面与 MCP 工具面。
//!
//! 跑法：`cargo test --test bridge`

use hedwig::bridge::cli::{
    parse_args, run_compile, Action, BridgeError, CompileArgs, OutputFormat,
};
use hedwig::compile::bootstrap::HostProbe;
use hedwig::diagnostics::WarningKind;
use hedwig::evolve::suggestions::{SuggestionStatus, SuggestionStore};
use hedwig::ir::{Capability, Domain, Evidence, EvidenceKind, Mode, Object, Op, Protocol, Scope};
use hedwig::observe::integrity::diff;
use hedwig::trust::TrustDomain;
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn temp_dir() -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("hedwig_bridge_test_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    dir
}

fn temp_path(suffix: &str) -> String {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    temp_dir()
        .join(format!("{n}_{suffix}"))
        .to_string_lossy()
        .into_owned()
}

fn write_input(text: &str) -> String {
    let p = temp_path("in.jsonl");
    std::fs::write(&p, text).unwrap();
    p
}

fn args_for(input: &str, ws: &str) -> CompileArgs {
    let mut a = CompileArgs::new(input, ws);
    a.rule_out = temp_path("rules.json");
    a.report_out = temp_path("report.json");
    a
}

// ---------------------------------------------------------------------------
// 参数解析
// ---------------------------------------------------------------------------

#[test]
fn bridge_subcommands_parse() {
    let a = |args: &[&str]| {
        let v: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        parse_args(&v)
    };
    assert!(matches!(
        a(&["hedwig", "compile", "in.jsonl"]),
        Ok(Action::Compile(_))
    ));
    assert!(matches!(
        a(&["hedwig", "run", "in.jsonl", "/bin/echo", "-n", "hi"]),
        Ok(Action::Run(_))
    ));
    assert!(matches!(a(&["hedwig", "report"]), Ok(Action::Report(_))));
    assert!(matches!(a(&["hedwig", "serve"]), Ok(Action::Serve)));
    assert!(a(&["hedwig", "frobnicate"]).is_err());
    assert!(a(&["hedwig", "compile"]).is_err()); // 缺输入
    assert!(a(&["hedwig", "run", "in.jsonl"]).is_err()); // 缺程序
}

#[test]
fn bridge_extra_conf_flag_parses() {
    let a = |args: &[&str]| {
        let v: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        parse_args(&v)
    };
    // conf 路径收进 CompileArgs.extra_confs
    match a(&["hedwig", "compile", "--extra=conf:/app/conf", "in.jsonl"]) {
        Ok(Action::Compile(args)) => assert_eq!(args.extra_confs, vec!["/app/conf"]),
        _ => panic!("应解析为 compile"),
    }
    // 未知前端 / 缺路径 → 用法错误
    assert!(a(&["hedwig", "compile", "--extra=nginx:/etc/nginx", "in.jsonl"]).is_err());
    assert!(a(&["hedwig", "compile", "--extra=conf:", "in.jsonl"]).is_err());
}

#[test]
fn bridge_program_type_follows_frontend() {
    // program_type 缺省跟随前端；显式 --program-type= 优先（不再一律写死 "toolcall"）
    let py = temp_path("app.py");
    std::fs::write(&py, "open('/tmp/a.txt')\n").unwrap();
    let mut args = args_for(&py, "/ws");
    args.frontend = hedwig::bridge::cli::FrontendKind::Python;
    let _ = run_compile(&args).expect("python 编译应成功");
    let json = std::fs::read_to_string(&args.rule_out).unwrap();
    assert!(
        json.contains("\"program_type\": \"python\""),
        "缺省应跟随前端: {json}"
    );
    assert!(!json.contains("\"program_type\": \"toolcall\""));

    let mut args2 = args_for(&py, "/ws");
    args2.frontend = hedwig::bridge::cli::FrontendKind::Python;
    args2.program_type = "service".to_string();
    let _ = run_compile(&args2).expect("显式 program-type 编译应成功");
    let json2 = std::fs::read_to_string(&args2.rule_out).unwrap();
    assert!(
        json2.contains("\"program_type\": \"service\""),
        "显式值应优先: {json2}"
    );
}

#[test]
fn cli_exit_codes_mapping() {
    // 0=成功 / 1=编译终止 / 2=用法错误 / 3=I/O 错误（§3.5）
    assert_eq!(BridgeError::Usage("x".into()).exit_code(), 2);
    assert_eq!(BridgeError::CompileAborted(Box::default()).exit_code(), 1);
    assert_eq!(BridgeError::Storage("x".into()).exit_code(), 3);
    // 用法错误（未知开关 / 未知格式）由 parse_args 抛出
    let bad = |args: &[&str]| {
        let v: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        parse_args(&v).is_err()
    };
    assert!(bad(&["hedwig", "compile", "in.jsonl", "--bogus"]));
    assert!(bad(&["hedwig", "compile", "in.jsonl", "--resolve=allow"]));
}

// ---------------------------------------------------------------------------
// run_compile 管线（T1 先于 C0 + 开关）
// ---------------------------------------------------------------------------

#[test]
fn bridge_success_writes_rule_and_report() {
    let text = r#"{"tool":"write_file","input":{"path":"a.txt","content":"x"}}"#;
    let input = write_input(text);
    let mut args = args_for(&input, "/ws");
    args.program = "demo".to_string();
    let report = run_compile(&args).expect("agent 信任域写文件应成功");
    assert!(
        report.warnings.is_empty(),
        "不应有警告: {:?}",
        report.warnings
    );
    // 声明面（意图卡）直接进入授权面 → 规则落地
    assert_eq!(report.authorized.len(), 1);
    assert!(report.observed_only.is_empty());
    let json = std::fs::read_to_string(&args.rule_out).unwrap();
    assert!(
        json.contains("\"path\": \"/ws/a.txt\""),
        "fs 规则应落地: {json}"
    );
    assert!(json.contains("\"access\": \"write\""));
}

#[test]
fn bridge_exit_code_risk_vs_abort() {
    // 污点拒绝（doc 信任域 + 持久写）→ CompileAborted（exit 1），不产出规则文件
    let input = write_input(r#"{"tool":"write_file","input":{"path":"/etc/x","content":"x"}}"#);
    let mut args = args_for(&input, "/ws");
    args.trust = TrustDomain::Doc;
    let err = run_compile(&args).unwrap_err();
    assert!(matches!(err, BridgeError::CompileAborted(_)));
    assert_eq!(err.exit_code(), 1);
    assert!(
        !std::path::Path::new(&args.rule_out).exists(),
        "终止时不得产出规则文件"
    );

    // 声明面编译成功 exit 0
    let input2 = write_input(r#"{"tool":"write_file","input":{"path":"a.txt","content":"x"}}"#);
    let mut args2 = args_for(&input2, "/ws");
    args2.trust = TrustDomain::Agent;
    assert!(run_compile(&args2).is_ok());
}

#[test]
fn bridge_switch_allow_tainted_capability_level() {
    // doc 信任域拒绝持久写；豁免精确 id 后编译成功
    let input = write_input(r#"{"tool":"write_file","input":{"path":"/etc/x","content":"x"}}"#);
    let mut args = args_for(&input, "/ws");
    args.trust = TrustDomain::Doc;

    // 先拿被拒卡的 id（同一输入、agent 信任域，声明面编译）
    let mut probe = args_for(&input, "/ws");
    probe.trust = TrustDomain::Agent;
    let report = run_compile(&probe).unwrap();
    let id = report.authorized[0].id().as_str().to_string();
    assert!(!id.is_empty());

    // 豁免该 id → 成功
    let mut exempt = args_for(&input, "/ws");
    exempt.trust = TrustDomain::Doc;
    exempt.allow_tainted = vec![id.clone()];
    assert!(run_compile(&exempt).is_ok(), "豁免后应编译成功");

    // 豁免清单非法 → 用法错误（exit 2），不降级为空清单
    let mut bad = args_for(&input, "/ws");
    bad.trust = TrustDomain::Doc;
    bad.allow_tainted = vec!["!!".to_string()];
    let err = run_compile(&bad).unwrap_err();
    assert!(matches!(err, BridgeError::Usage(_)));
    assert_eq!(err.exit_code(), 2);
}

#[test]
fn bridge_deterministic_same_input_same_bytes() {
    // 同输入双跑：规则文件字节一致（确定性契约；原 strict 对比测试的替代——strict 开关已删）
    let input = write_input(r#"{"tool":"write_file","input":{"path":"a.txt","content":"x"}}"#);
    let mk = |_| {
        let mut a = args_for(&input, "/ws");
        a.program = "demo".to_string();
        a
    };
    let args1 = mk(());
    let a1 = run_compile(&args1).unwrap();
    let bytes1 = std::fs::read(&args1.rule_out).unwrap();
    let args2 = mk(());
    let a2 = run_compile(&args2).unwrap();
    let bytes2 = std::fs::read(&args2.rule_out).unwrap();
    assert_eq!(bytes1, bytes2);
    assert_eq!(a1, a2);
}

#[test]
fn bridge_allow_tainted_and_conflict_switch_parse() {
    // allow_tainted 开关解析（capability 级豁免）在 run_compile 前生效（见
    // bridge_switch_allow_tainted_capability_level）；conflict 集成由
    // tests/conflict.rs 覆盖（quadrant 级），此处只验证开关可解析
    let v: Vec<String> = [
        "hedwig",
        "compile",
        "in.jsonl",
        "--resolve=deny",
        "--allow-tainted=a1b2c3d4e5f60718",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    assert!(parse_args(&v).is_ok());
}

#[test]
fn bridge_switch_refresh_bootstrap_deterministic() {
    // 固定替身探测：同一输入两次刷新 → 产物字节一致
    struct StubProbe;
    impl HostProbe for StubProbe {
        fn interpreter_path(&self, runtime: &str) -> Option<String> {
            if runtime == "python3.12" {
                Some("/usr/bin/python3.12".to_string())
            } else {
                None
            }
        }
        fn stdlib_dirs(&self, runtime: &str) -> Vec<String> {
            if runtime == "python3.12" {
                vec!["/usr/lib/python3.12".to_string()]
            } else {
                Vec::new()
            }
        }
        fn ld_cache_targets(&self) -> Vec<String> {
            vec!["/etc/ld.so.cache".to_string()]
        }
    }
    let input = write_input(r#"{"tool":"write_file","input":{"path":"a.txt","content":"x"}}"#);
    let mk = |_| {
        let mut a = args_for(&input, "/ws");
        a.program = "demo".to_string();
        a.refresh_bootstrap = true;
        a.runtime = Some("python3.12".to_string());
        a.probe = Some(Box::new(StubProbe));
        a
    };
    // 同一替身两次刷新 → 报告一致、规则文件字节一致
    let args1 = mk(());
    let a1 = run_compile(&args1).unwrap();
    let bytes1 = std::fs::read(&args1.rule_out).unwrap();
    let args2 = mk(());
    let a2 = run_compile(&args2).unwrap();
    let bytes2 = std::fs::read(&args2.rule_out).unwrap();
    assert_eq!(bytes1, bytes2);
    assert_eq!(a1, a2);
    // bootstrap 产物可见：盲区警告来自 bootstrap
    assert!(a1.warnings.iter().any(|w| w.kind == WarningKind::BlindSpot));
}

#[test]
fn format_nono_produces_rules_sydbox_rejected() {
    let input = write_input(r#"{"tool":"write_file","input":{"path":"a.txt","content":"x"}}"#);
    // nono 有真实产出：真 nono profile（`nono profile validate` 可接受）+ 无列面汇总警告
    let mut n = args_for(&input, "/ws");
    n.program = "demo".to_string();
    n.format = OutputFormat::Nono;
    let report = run_compile(&n).unwrap();
    let text = std::fs::read_to_string(&n.rule_out).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&text).expect("nono 输出可 parse");
    assert!(parsed.get("meta").is_some() && parsed.get("filesystem").is_some());
    assert_eq!(parsed["network"]["block"], true, "默认拒绝网络");
    assert_eq!(parsed["workdir"]["access"], "none");
    // syscall 面不产出 → 汇总警告
    assert!(report
        .warnings
        .iter()
        .any(|w| w.detail.contains("syscall_deny")));

    let unsupported = vec![
        "hedwig".to_string(),
        "compile".to_string(),
        "trace.jsonl".to_string(),
        "--format=sydbox".to_string(),
    ];
    assert!(parse_args(&unsupported).is_err());
}

// ---------------------------------------------------------------------------
// run 命令装配 + 对账段
// ---------------------------------------------------------------------------

#[test]
fn run_builds_sbx_command() {
    let argv = [
        "hedwig",
        "run",
        "--sbx=/opt/sbx",
        "--interpose=/opt/interpose.so",
        "--program=unused",
        "in.jsonl",
        "/bin/ls",
        "-l",
        "/tmp",
    ]
    .map(str::to_owned);
    let Action::Run(run) = parse_args(&argv).unwrap() else {
        panic!("expected run");
    };
    assert_eq!(run.compile.program, "/bin/ls");
    let command = run.sbx_command();
    assert_eq!(command.get_program(), "/opt/sbx");
    assert_eq!(
        command.get_args().collect::<Vec<_>>(),
        [
            "-r",
            "rules.json",
            "-I",
            "/opt/interpose.so",
            "-o",
            "audit.log",
            "--",
            "/bin/ls",
            "-l",
            "/tmp"
        ]
    );
}

#[cfg(unix)]
#[test]
fn run_preserves_child_status_and_attempts_audit() {
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    let input = write_input(r#"{"tool":"read_file","input":{"path":"/etc/hosts"}}"#);
    // 真实 CLI 负责等待执行器和对账。替身控制退出状态及日志是否存在。
    for (command, audit, expected) in [
        ("exit 0", true, 0),
        ("exit 42", true, 42),
        ("kill -TERM $$", true, 143),
        ("exit 43", false, 43),
        ("exit 0", false, 3),
    ] {
        let dir = std::path::PathBuf::from(temp_path("run"));
        std::fs::create_dir(&dir).unwrap();
        let sbx = dir.join("sbx");
        let log = if audit { "touch audit.log\n" } else { "" };
        std::fs::write(&sbx, format!("#!/bin/sh\n{log}{command}\n")).unwrap();
        std::fs::set_permissions(&sbx, std::fs::Permissions::from_mode(0o700)).unwrap();

        let result = Command::new(env!("CARGO_BIN_EXE_hedwig"))
            .current_dir(&dir)
            .args([
                "run",
                &format!("--sbx={}", sbx.display()),
                "--interpose=",
                &input,
                "/bin/true",
            ])
            .output()
            .unwrap();
        assert_eq!(
            result.status.code(),
            Some(expected),
            "{command}: {result:?}"
        );
        assert_eq!(dir.join("suggestions.sqlite3").is_file(), audit);
    }
}

#[test]
fn run_audit_roundtrip() {
    // 授权面含命中目标（声明面 fetch 卡直接授权）→ 审计好行计入 ok，越界行建议落盘
    let text = r#"{"tool":"fetch","input":{"url":"https://example.com/index.html"}}"#;
    let input = write_input(text);
    let mut args = args_for(&input, "/ws");
    args.program = "demo".to_string();
    let report = run_compile(&args).unwrap();
    assert_eq!(report.authorized.len(), 1, "授权面应为 1");

    // 审计行 1：命中授权（连接 example.com:443）；行 2：越界连接其他主机
    let audit = temp_path("audit.log");
    std::fs::write(
        &audit,
        "[SBX-NET] ALLOW connect example.com:443\n[SBX-NET] ALLOW connect evil.example.net:8443\n",
    )
    .unwrap();
    let store = temp_path("suggestions.ndjson");
    let report_out = args.report_out.clone();
    let run = hedwig::bridge::cli::RunArgs {
        compile: args,
        sbx: "/opt/sbx".to_string(),
        interpose: "/opt/interpose.so".to_string(),
        argv: Vec::new(),
        store_path: store.clone(),
        audit_log: audit,
    };
    let out = hedwig::bridge::cli::run_audit(&run, &report).unwrap();
    assert_eq!(out.diff.ok, 1);
    assert_eq!(out.diff.violations.len(), 1);
    assert_eq!(out.suggestions.len(), 1);
    assert_eq!(out.suggestions[0].status, SuggestionStatus::Pending);
    // 对账后回填报告：紧度表与覆盖矩阵（重写 report.json）
    let written: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&report_out).unwrap()).unwrap();
    assert_eq!(written["tightness"]["authorized"], 1);
    assert_eq!(written["tightness"]["used"], 1, "授权的 net 卡被观测命中");
    assert_eq!(written["tightness"]["never_used"], 0);
    assert!(
        written["coverage"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["domain"] == "net" && r["state"] == "Full"),
        "coverage={}",
        written["coverage"]
    );
    // 越界卡的目标是 evil.example.net:8443
    assert!(out.suggestions[0]
        .capability
        .object()
        .host()
        .contains("evil"));

    // 持久化：重新打开同一存储可见
    let reopened = SuggestionStore::open(&store).unwrap();
    assert_eq!(reopened.pending().unwrap().len(), 1);
    assert_eq!(
        reopened.pending().unwrap()[0].status,
        SuggestionStatus::Pending
    );
}

// ---------------------------------------------------------------------------
// MCP（双通道同一状态机）
// ---------------------------------------------------------------------------

fn net_card(host: &str, port: u16) -> Capability {
    let obj = Object::endpoint(host, Some(port), Protocol::Tcp).unwrap();
    Capability::single(
        Domain::Net,
        obj,
        Op::Connect,
        Scope::Exact,
        Mode::Allow,
        vec![Evidence::new(EvidenceKind::Observed, "log:1").unwrap()],
    )
    .unwrap()
}

fn seed_pending(path: &str, host: &str) -> String {
    // 造出一个 pending 建议（越界观测）
    let cap = net_card(host, 443);
    let d = diff(std::slice::from_ref(&cap), &[]);
    let mut store = SuggestionStore::open(path).unwrap();
    store.propose(&d, &BTreeSet::new()).unwrap();
    cap.id().as_str().to_string()
}

struct StdioMcp {
    child: std::process::Child,
    stdout: std::io::BufReader<std::process::ChildStdout>,
    dir: std::path::PathBuf,
    id: u64,
}

impl StdioMcp {
    fn start(version: &str) -> Self {
        use std::process::{Command, Stdio};

        let dir = std::path::PathBuf::from(temp_path("mcp"));
        std::fs::create_dir_all(&dir).unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_hedwig"))
            .arg("serve")
            .current_dir(&dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let stdout = std::io::BufReader::new(child.stdout.take().unwrap());
        let mut client = Self {
            child,
            stdout,
            dir,
            id: 0,
        };
        let init = client.request(
            "initialize",
            serde_json::json!({
                "protocolVersion": version,
                "capabilities": {},
                "clientInfo": { "name": "hedwig-test", "version": "1" },
            }),
        );
        assert_eq!(init["result"]["protocolVersion"], version, "{init}");
        assert_eq!(init["result"]["serverInfo"]["name"], "hedwig");
        client.send(serde_json::json!({"jsonrpc":"2.0","method":"notifications/initialized"}));
        client
    }

    fn send(&mut self, value: serde_json::Value) {
        use std::io::Write;
        let stdin = self.child.stdin.as_mut().unwrap();
        writeln!(stdin, "{value}").unwrap();
        stdin.flush().unwrap();
    }

    fn request(&mut self, method: &str, params: serde_json::Value) -> serde_json::Value {
        use std::io::BufRead;
        self.id += 1;
        self.send(
            serde_json::json!({"jsonrpc":"2.0","id":self.id,"method":method,"params":params}),
        );
        let mut line = String::new();
        self.stdout.read_line(&mut line).unwrap();
        let reply: serde_json::Value = serde_json::from_str(&line).expect("stdio MCP 响应");
        assert_eq!(reply["id"], self.id, "{reply}");
        reply
    }

    fn call(&mut self, name: &str, arguments: serde_json::Value) -> serde_json::Value {
        self.request(
            "tools/call",
            serde_json::json!({"name":name,"arguments":arguments}),
        )
    }

    fn finish(mut self) {
        drop(self.child.stdin.take());
        assert!(self.child.wait().unwrap().success());
    }
}

#[test]
fn bridge_mcp_sees_cli_ticket_updates_and_records_both_terminal_states() {
    use serde_json::json;
    let mut client = StdioMcp::start("2025-03-26");
    let tools = client.request("tools/list", json!({}));
    let tools = tools["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 4);
    for name in [
        "compile",
        "list_suggestions",
        "confirm_suggestion",
        "reject_suggestion",
    ] {
        assert!(tools
            .iter()
            .any(|tool| tool["name"] == name && tool["inputSchema"]["type"] == "object"));
    }

    let store = client.dir.join("suggestions.sqlite3");
    assert_eq!(
        client.call("list_suggestions", json!({}))["result"]["structuredContent"]["suggestions"],
        json!([])
    );
    let confirm = seed_pending(store.to_str().unwrap(), "confirm.example.com");
    let reject = seed_pending(store.to_str().unwrap(), "reject.example.com");
    let listed = client.call("list_suggestions", json!({}));
    assert_eq!(
        listed["result"]["structuredContent"]["suggestions"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    let ok = client.call("confirm_suggestion", json!({"id":confirm}));
    assert_eq!(
        ok["result"]["structuredContent"]["status"], "confirmed",
        "{ok}"
    );
    let text = ok["result"]["content"][0]["text"].as_str().unwrap();
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(text).unwrap(),
        ok["result"]["structuredContent"]
    );
    let rejected = client.call("reject_suggestion", json!({"id":reject}));
    assert_eq!(
        rejected["result"]["structuredContent"]["status"], "rejected",
        "{rejected}"
    );
    assert!(SuggestionStore::open(&store)
        .unwrap()
        .pending()
        .unwrap()
        .is_empty());
    client.finish();
}

#[test]
fn bridge_mcp_compiles_with_legacy_options_and_handles_invalid_calls() {
    use serde_json::json;
    let mut client = StdioMcp::start("2025-11-25");
    let source = client.dir.join("demo.py");
    std::fs::write(&source, "open('/tmp/hedwig-demo.txt')\n").unwrap();
    let bad = client.call("compile", json!({"input":source,"frontend":"unknown"}));
    assert_eq!(bad["result"]["isError"], true, "{bad}");
    assert!(
        bad["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("unknown"),
        "{bad}"
    );
    let unknown = client.call("unknown_tool", json!({}));
    assert!(unknown.get("error").is_some(), "{unknown}");

    let args = json!({
        "input":source, "frontend":"python", "program":"demo",
        "rule_out":"custom.json", "report_out":"audit.json",
        "format":"nono", "workspace_root":"/ws", "program_type":"test"
    });
    let compiled = client.call("compile", args);
    assert_eq!(
        compiled["result"]["structuredContent"],
        json!({
            "ok":true,"frontend":"python","rules":"custom.json","report":"audit.json"
        }),
        "{compiled}"
    );
    assert!(client.dir.join("custom.json").is_file());
    assert!(client.dir.join("audit.json").is_file());
    client.finish();
}
