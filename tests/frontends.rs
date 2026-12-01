//! toolcall 前端测试：工具调用 → 能力卡的映射。
//!
//! 跑法：`cargo test --test frontends`

use hedwig::diagnostics::WarningKind;
use hedwig::frontends::toolcall::ToolCallFrontend;
use hedwig::frontends::FrontendError;
use hedwig::ir::{Domain, EvidenceKind, Mode, Op, Scope};
use hedwig::normalize::Normalizer;

fn frontend() -> ToolCallFrontend {
    ToolCallFrontend::new(Normalizer::new("/ws"))
}

fn run(raw: &str) -> hedwig::frontends::FrontendOutcome {
    frontend().ingest(raw).expect("ingest 应成功")
}

// ---------------------------------------------------------------------------
// 工具 → 能力映射
// ---------------------------------------------------------------------------

#[test]
fn write_file_maps_to_fs_write_intent() {
    let out = run(r#"{"tool":"write_file","input":{"path":"out/report.md","content":"x"}}"#);
    assert_eq!(out.items.len(), 1);
    let cap = &out.items[0];
    assert_eq!(cap.domain(), Domain::Fs);
    assert_eq!(cap.ops(), &[Op::Write]);
    assert_eq!(cap.object().kind().as_str(), "file");
    assert_eq!(cap.object().path(), "/ws/out/report.md");
    assert_eq!(cap.scope(), Scope::Exact);
    assert_eq!(cap.mode(), Mode::Allow);
    assert_eq!(cap.lineage()[0].kind(), EvidenceKind::Intent);
    assert_eq!(cap.lineage()[0].loc(), "tool_use:write_file");
    assert!(out.warnings.is_empty());
}

#[test]
fn read_file_and_edit_file() {
    let r = run(r#"{"tool":"read_file","input":{"path":"/a.txt"}}"#);
    assert_eq!(r.items[0].ops(), &[Op::Read]);

    let e = run(r#"{"tool":"edit_file","input":{"path":"/a.txt"}}"#);
    assert_eq!(e.items.len(), 1);
    assert_eq!(e.items[0].ops(), &[Op::Read, Op::Write]); // 一张卡、规范序
    assert_eq!(e.items[0].lineage()[0].loc(), "tool_use:edit_file");
}

#[test]
fn list_dir_uses_dir_kind() {
    let out = run(r#"{"tool":"list_dir","input":{"path":"src"}}"#);
    assert_eq!(out.items[0].object().kind().as_str(), "dir");
    assert_eq!(out.items[0].ops(), &[Op::Read]);
    assert_eq!(out.items[0].object().path(), "/ws/src");
}

#[test]
fn mkdir_and_remove_use_default_prefix_scope() {
    let m = run(r#"{"tool":"mkdir","input":{"path":"/tmp/new"}}"#);
    assert_eq!(m.items[0].ops(), &[Op::Mkdir]);
    assert_eq!(m.items[0].scope(), Scope::Prefix);

    let r = run(r#"{"tool":"remove_file","input":{"path":"/tmp/x"}}"#);
    assert_eq!(r.items[0].ops(), &[Op::Remove]);
    assert_eq!(r.items[0].scope(), Scope::Prefix);
}

#[test]
fn glob_path_kept_as_glob_scope() {
    let out = run(r#"{"tool":"write_file","input":{"path":"/tmp/*.log"}}"#);
    assert_eq!(out.items[0].scope(), Scope::Glob);
}

#[test]
fn relative_path_resolved_against_workspace() {
    let out = run(r#"{"tool":"write_file","input":{"path":"a/b/../c.md"}}"#);
    assert_eq!(out.items[0].object().path(), "/ws/a/c.md");
}

// ---------------------------------------------------------------------------
// 自由命令 / 盲区
// ---------------------------------------------------------------------------

#[test]
fn bash_emits_audit_exe_and_blindspot_warning() {
    let out = run(r#"{"tool":"bash","input":{"command":"python3 x.py"}}"#);
    assert_eq!(out.items.len(), 1);
    let cap = &out.items[0];
    assert_eq!(cap.domain(), Domain::Proc);
    assert_eq!(cap.ops(), &[Op::Execute]);
    assert_eq!(cap.object().path(), "/bin/bash");
    assert_eq!(cap.mode(), Mode::Audit); // 熔断基线，绝不 allow
    assert_eq!(
        out.warnings
            .iter()
            .filter(|w| w.kind == WarningKind::BlindSpot)
            .count(),
        1
    );
}

#[test]
fn unknown_tool_warns_and_produces_nothing() {
    let out = run(r#"{"tool":"send_email","input":{"to":"a@b.c"}}"#);
    assert!(out.items.is_empty());
    assert_eq!(out.warnings[0].kind, WarningKind::BlindSpot);
    assert!(out.warnings[0].detail.contains("send_email"));
}

// ---------------------------------------------------------------------------
// fetch → net.connect
// ---------------------------------------------------------------------------

#[test]
fn fetch_https_defaults_to_443() {
    let out = run(r#"{"tool":"fetch","input":{"url":"https://example.com/api"}}"#);
    let cap = &out.items[0];
    assert_eq!(cap.domain(), Domain::Net);
    assert_eq!(cap.ops(), &[Op::Connect]);
    assert_eq!(cap.object().host(), "example.com");
    assert_eq!(cap.object().port(), Some(443));
    assert_eq!(cap.object().protocol().as_str(), "tcp");
}

#[test]
fn fetch_http_explicit_port_wins_default() {
    let out = run(r#"{"tool":"fetch","input":{"url":"http://api.local:8080/x"}}"#);
    assert_eq!(out.items[0].object().host(), "api.local");
    assert_eq!(out.items[0].object().port(), Some(8080));
}

// ---------------------------------------------------------------------------
// 失败与边界
// ---------------------------------------------------------------------------

#[test]
fn unparsable_line_reports_line_number() {
    // 第 1 行合法；第 2 行是垃圾 JSON → 报第 2 行
    let err = frontend()
        .ingest("{\"tool\":\"write_file\",\"input\":{\"path\":\"/a.md\"}}\nnot json")
        .unwrap_err();
    assert!(matches!(err, FrontendError::Unparsable { line: 2, .. }));
}

#[test]
fn missing_tool_field_is_err() {
    assert!(matches!(
        frontend().ingest(r#"{"input":{"path":"/x"}}"#),
        Err(FrontendError::Unparsable { line: 1, .. })
    ));
}

#[test]
fn missing_arg_reports_own_line() {
    // write_file 缺 path → 报错行号是这一行（不是 0）
    let err = frontend()
        .ingest("{\"tool\":\"write_file\",\"input\":{}}")
        .unwrap_err();
    assert!(matches!(err, FrontendError::Unparsable { line: 1, .. }));
}

#[test]
fn empty_input_warns_but_ok() {
    let out = run("");
    assert!(out.items.is_empty());
    assert_eq!(out.warnings.len(), 1);
}

#[test]
fn normalize_error_propagates() {
    // ~root 用户形式不支持 → 归一化错误，不静默跳过
    assert!(matches!(
        frontend().ingest(r#"{"tool":"write_file","input":{"path":"~root/x"}}"#),
        Err(FrontendError::Normalize(_))
    ));
}

#[test]
fn frontend_is_deterministic() {
    let raw = "{\"tool\":\"write_file\",\"input\":{\"path\":\"/a.md\"}}\n{\"tool\":\"fetch\",\"input\":{\"url\":\"http://h\"}}";
    let a = run(raw);
    let b = run(raw);
    assert_eq!(a, b);
    // 顺序稳定：固定输入产出同容量卡
    assert_eq!(a.items.len(), 2);
}

// ---------------------------------------------------------------------------
// 语义目录（SemanticCatalog）：工具清单可配置，不硬编码
// ---------------------------------------------------------------------------

#[test]
fn catalog_loads_from_manifest_and_lookup() {
    use hedwig::catalog::{CatalogError, SemanticCatalog};
    let manifest = r#"{"schema":2,"runtime":"toolcall","symbols":[
        {"kind":"call","id":"append_note","callee":"append_note","conf":"high",
         "ir":{"domain":"fs","ops":["append"],"object":"file","scope":"exact","mode":"allow"},
         "args":[{"role":"path","kws":["path"],"required":true}]},
        {"kind":"call","id":"my_fetch","callee":"my_fetch","conf":"high",
         "ir":{"domain":"net","ops":["connect"],"object":"endpoint","protocol":"tcp","scope":"exact","mode":"allow"},
         "args":[{"role":"url","kws":["url"],"required":true}]}
    ],"modules":[]}"#;
    let cat = SemanticCatalog::from_json(manifest).unwrap();
    assert_eq!(cat.symbols.len(), 2);
    let r = cat.match_call("append_note").unwrap();
    assert_eq!(r.ir.ops, &[hedwig::ir::Op::Append]);
    assert!(matches!(
        SemanticCatalog::from_json("not json"),
        Err(CatalogError::Json(_))
    ));
}

#[test]
fn custom_catalog_drives_frontend() {
    use hedwig::catalog::SemanticCatalog;
    use hedwig::frontends::toolcall::ToolCallFrontend;
    let manifest = r#"{"schema":2,"runtime":"toolcall","symbols":[
        {"kind":"call","id":"append_note","callee":"append_note","conf":"high",
         "ir":{"domain":"fs","ops":["append"],"object":"file","scope":"exact","mode":"allow"},
         "args":[{"role":"path","kws":["path"],"required":true}]}
    ],"modules":[]}"#;
    let f = ToolCallFrontend::with_catalog(
        Normalizer::new("/ws"),
        SemanticCatalog::from_json(manifest).unwrap(),
    );
    let out = f
        .ingest(r#"{"tool":"append_note","input":{"path":"/notes.md"}}"#)
        .unwrap();
    assert_eq!(out.items.len(), 1);
    assert_eq!(out.items[0].ops(), &[hedwig::ir::Op::Append]);
    assert_eq!(out.items[0].scope(), Scope::Exact);
    assert_eq!(out.items[0].lineage()[0].loc(), "tool_use:append_note");
}

#[test]
fn default_catalog_keeps_embedded_tools() {
    use hedwig::catalog::SemanticCatalog;
    let cat = SemanticCatalog::embedded_toolcall();
    assert_eq!(cat.symbols.len(), 8);
    for name in [
        "write_file",
        "read_file",
        "edit_file",
        "list_dir",
        "mkdir",
        "remove_file",
        "bash",
        "fetch",
    ] {
        assert!(
            cat.match_call(name).is_some() || cat.match_freeform(name).is_some(),
            "默认目录缺 {name}"
        );
    }
    // bash 是 freeform（盲区工具）
    assert!(cat.match_freeform("bash").is_some());
}

#[test]
fn catalog_rejects_bad_manifest() {
    use hedwig::catalog::{CatalogError, SemanticCatalog};
    assert!(matches!(
        SemanticCatalog::from_json(
            r#"{"schema":2,"runtime":"toolcall","symbols":[{"kind":"bogus","id":"x","callee":"f"}],"modules":[]}"#
        ),
        Err(CatalogError::Json(_))
    ));
    assert!(matches!(
        SemanticCatalog::from_json(
            r#"{"schema":2,"runtime":"toolcall","symbols":[{"kind":"call","id":"x","callee":"f","conf":"high","ir":{"domain":"fs","ops":["bogus"],"object":"file","scope":"exact","mode":"allow"},"args":[]}],"modules":[]}"#
        ),
        Err(CatalogError::UnknownOp(_))
    ));
    assert!(SemanticCatalog::from_json("not json").is_err());
}
