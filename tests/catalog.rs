//! 语义目录 v2 测试：加载校验、匹配、合并与两空间一致性。
//!
//! 跑法：`cargo test --test catalog`

use hedwig::catalog::{
    ArgRole, CatalogError, CatalogScope, Confidence, ResourceScope, SemanticCatalog, SymbolEntry,
};
use hedwig::ir::{Domain, ObjectKind, Op};

const SAMPLE: &str = r#"{
  "schema": 2,
  "runtime": "python",
  "symbols": [
    { "kind": "call", "id": "py_open", "callee": "open", "conf": "high",
      "ir": { "domain": "fs", "ops": ["read"], "object": "file", "scope": "auto", "mode": "allow" },
      "args": [
        { "role": "path", "at": 0, "required": true },
        { "role": "mode", "at": 1, "kws": ["mode"],
          "map": { "w": "write" }, "default": "read" } ] },
    { "kind": "call", "id": "py_requests", "callee": "requests.*", "conf": "high",
      "ir": { "domain": "net", "ops": ["connect"], "object": "endpoint", "protocol": "tcp",
              "scope": "exact", "mode": "allow" },
      "args": [ { "role": "url", "at": 0, "kws": ["url"], "required": true } ] },
    { "kind": "config_path", "id": "ngx_listen", "pattern": "http.server.listen", "conf": "high",
      "ir": { "domain": "net", "ops": ["bind"], "object": "endpoint", "protocol": "tcp",
              "scope": "exact", "mode": "allow" },
      "value_role": "port" },
    { "kind": "call", "id": "py_low", "callee": "dubious.call", "conf": "low",
      "ir": { "domain": "fs", "ops": ["read"], "object": "file", "scope": "exact", "mode": "audit" },
      "args": [ { "role": "path", "at": 0, "required": true } ] },
    { "kind": "freeform", "id": "bash", "callee": "bash" }
  ],
  "modules": [
    { "id": "mod_urllib", "module": "urllib.request", "conf": "high",
      "fs": [ { "path": "/etc/ssl/certs/", "scope": "prefix" },
              { "path": "/etc/resolv.conf", "scope": "exact" } ],
      "net": [ { "ops": ["connect"], "protocol": "tcp", "ports": [80, 443] } ],
      "note": "TLS + DNS" },
    { "id": "mod_ctypes", "module": "ctypes", "conf": "low", "fs": [], "net": [],
      "note": "盲区登记" }
  ]
}"#;

fn sample() -> SemanticCatalog {
    SemanticCatalog::from_json(SAMPLE).expect("样例可解析")
}

#[test]
fn catalog_v2_parse_ok() {
    let c = sample();
    assert_eq!(c.runtime, "python");
    assert_eq!(c.symbols.len(), 5);
    assert_eq!(c.modules.len(), 2);
    // call 条目字段齐全（双定位 at+kws）
    let SymbolEntry::Call(open_rule) = &c.symbols[0] else {
        panic!("应为 call")
    };
    assert_eq!(open_rule.callee, "open");
    assert_eq!(open_rule.conf, Confidence::High);
    assert_eq!(open_rule.ir.domain, Domain::Fs);
    assert_eq!(open_rule.ir.ops, vec![Op::Read]);
    assert_eq!(open_rule.ir.object, ObjectKind::File);
    assert_eq!(open_rule.ir.scope, CatalogScope::Auto);
    assert_eq!(open_rule.bindings.len(), 2);
    assert_eq!(open_rule.bindings[0].role, ArgRole::Path);
    assert_eq!(open_rule.bindings[0].at, Some(0));
    assert!(open_rule.bindings[0].kws.is_empty());
    assert_eq!(open_rule.bindings[1].at, Some(1));
    assert_eq!(open_rule.bindings[1].kws, vec!["mode".to_string()]);
    assert_eq!(
        open_rule.bindings[1].map.get("w").map(|s| s.as_str()),
        Some("write")
    );
    assert_eq!(open_rule.bindings[1].default.as_deref(), Some("read"));
    // config_path 条目
    let SymbolEntry::ConfigPath(cp) = &c.symbols[2] else {
        panic!("应为 config_path")
    };
    assert_eq!(cp.pattern, "http.server.listen");
    assert_eq!(cp.value_role, ArgRole::Port);
    // module 条目
    let urllib = &c.modules[0];
    assert_eq!(urllib.module, "urllib.request");
    assert_eq!(urllib.fs[0].scope, ResourceScope::Prefix);
    assert_eq!(urllib.net[0].ports, vec![80, 443]);
    assert!(urllib.note.is_some());
}

#[test]
fn catalog_rejects_schema_v1() {
    let v1 = r#"{"schema":1,"runtime":"python","symbols":[],"modules":[]}"#;
    assert!(matches!(
        SemanticCatalog::from_json(v1),
        Err(CatalogError::Version(1))
    ));
}

#[test]
fn catalog_bad_json_is_err() {
    assert!(matches!(
        SemanticCatalog::from_json("这不是 JSON"),
        Err(CatalogError::Json(_))
    ));
    // 未知字段拒绝（deny_unknown_fields）
    assert!(matches!(
        SemanticCatalog::from_json(
            r#"{"schema":2,"runtime":"python","symbols":[],"modules":[],"bogus":1}"#
        ),
        Err(CatalogError::Json(_))
    ));
    // 缺 ir 字段
    assert!(SemanticCatalog::from_json(
        r#"{"schema":2,"runtime":"python","symbols":[{"kind":"call","id":"x","callee":"f","conf":"high","ir":{"ops":["read"],"object":"file","scope":"auto","mode":"allow"},"args":[]}]}"#
    )
    .is_err());
}

#[test]
fn catalog_incompatible_template_rejected() {
    // fs.read × endpoint：相容矩阵拒绝
    assert!(matches!(
        SemanticCatalog::from_json(
            r#"{"schema":2,"runtime":"python","symbols":[{"kind":"call","id":"x","callee":"f","conf":"high","ir":{"domain":"fs","ops":["read"],"object":"endpoint","scope":"auto","mode":"allow"},"args":[]}]}"#
        ),
        Err(CatalogError::Incompatible { .. })
    ));
}

#[test]
fn catalog_binding_at_or_kws() {
    // at/kws 全缺 → BadOverride
    assert!(matches!(
        SemanticCatalog::from_json(
            r#"{"schema":2,"runtime":"python","symbols":[{"kind":"call","id":"x","callee":"f","conf":"high","ir":{"domain":"fs","ops":["read"],"object":"file","scope":"auto","mode":"allow"},"args":[{"role":"path","required":true}]}]}"#
        ),
        Err(CatalogError::BadOverride(_))
    ));
    // map/default 给非 mode 角色 → BadOverride
    assert!(matches!(
        SemanticCatalog::from_json(
            r#"{"schema":2,"runtime":"python","symbols":[{"kind":"call","id":"x","callee":"f","conf":"high","ir":{"domain":"fs","ops":["read"],"object":"file","scope":"auto","mode":"allow"},"args":[{"role":"path","at":0,"map":{"w":"write"}}]}]}"#
        ),
        Err(CatalogError::BadOverride(_))
    ));
}

#[test]
fn catalog_dup_id_rejected() {
    assert!(matches!(
        SemanticCatalog::from_json(
            r#"{"schema":2,"runtime":"python","symbols":[
              {"kind":"call","id":"x","callee":"f","conf":"high","ir":{"domain":"fs","ops":["read"],"object":"file","scope":"auto","mode":"allow"},"args":[]},
              {"kind":"call","id":"x","callee":"g","conf":"high","ir":{"domain":"fs","ops":["read"],"object":"file","scope":"auto","mode":"allow"},"args":[]}]}"#
        ),
        Err(CatalogError::DupId(_))
    ));
}

#[test]
fn catalog_wildcard_callee() {
    let c = sample();
    assert_eq!(c.match_call("open").unwrap().id, "py_open");
    assert_eq!(c.match_call("requests.get").unwrap().id, "py_requests");
    assert!(c.match_call("subprocess.run").is_none());
    assert!(c.match_call("openable").is_none());
}

#[test]
fn catalog_config_path_match() {
    let c = sample();
    let hit = c.match_config_path("http.server.listen").unwrap();
    assert_eq!(hit.id, "ngx_listen");
    // 长度不同不命中 / 段不同不命中
    assert!(c.match_config_path("http.server").is_none());
    assert!(c.match_config_path("http.server.listent").is_none());
    // 段通配：`*` 段需要独立测试清单
    let wild = SemanticCatalog::from_json(
        r#"{"schema":2,"runtime":"config","symbols":[
          {"kind":"config_path","id":"env_any","pattern":"env.*","conf":"high",
           "ir":{"domain":"net","ops":["connect"],"object":"endpoint","protocol":"tcp","scope":"exact","mode":"allow"},
           "value_role":"url"}]}"#,
    )
    .unwrap();
    assert!(wild.match_config_path("env.API_URL").is_some());
    assert!(wild.match_config_path("other.API_URL").is_none());
}

#[test]
fn catalog_module_prefix() {
    let c = sample();
    // 精确 + 子模块
    assert_eq!(c.match_module("urllib.request").len(), 1);
    assert_eq!(c.match_module("urllib.request.urlopen").len(), 1);
    // 兄弟模块不盖
    assert!(c.match_module("urllib.error").is_empty());
    // 盲区登记（ctypes）：命中但 fs/net 全空
    let ctypes = c.match_module("ctypes");
    assert_eq!(ctypes.len(), 1);
    assert!(ctypes[0].fs.is_empty() && ctypes[0].net.is_empty());
    assert_eq!(ctypes[0].conf, Confidence::Low);
}

#[test]
fn catalog_non_resource_space() {
    let c = SemanticCatalog::from_json(
        r#"{"schema":2,"runtime":"python","symbols":[],
           "modules":[],
           "non_resource":["os","os.path.*","json","json.*","os.path.join","os.path.join"]}"#,
    )
    .unwrap();
    // 精确匹配 + 尾部 * 通配（os.path.join 被 os.path.* 与精确项同时命中）
    assert!(c.is_non_resource("os.path.join"));
    assert!(c.is_non_resource("os.path.dirname"));
    assert!(c.is_non_resource("os"));
    assert!(c.is_non_resource("json.dumps"));
    assert!(c.is_non_resource("json"));
    // 不命中
    assert!(!c.is_non_resource("open"));
    assert!(!c.is_non_resource("os.open"));
    assert!(!c.is_non_resource("osx.path.foo"));
    // 去重保序（重复项只剩一份）
    assert_eq!(
        c.non_resource
            .iter()
            .filter(|s| *s == "os.path.join")
            .count(),
        1
    );
    // 空串拒绝
    let err = SemanticCatalog::from_json(
        r#"{"schema":2,"runtime":"python","symbols":[],"modules":[],
           "non_resource":[""]}"#,
    )
    .unwrap_err();
    assert!(matches!(err, CatalogError::MissingField(_)));
    // 未知字段拒绝（deny_unknown_fields 对顶层同样生效）
    assert!(SemanticCatalog::from_json(
        r#"{"schema":2,"runtime":"python","symbols":[],"modules":[],"foo":1}"#
    )
    .is_err());
}

#[test]
fn catalog_merge_by_space() {
    let mut c = sample();
    let n_sym = c.symbols.len();
    let user = SemanticCatalog::from_json(
        r#"{"schema":2,"runtime":"python","symbols":[
          {"kind":"call","id":"py_open","callee":"open","conf":"high",
           "ir":{"domain":"fs","ops":["write"],"object":"file","scope":"auto","mode":"allow"},
           "args":[{"role":"path","at":0,"required":true}]}],
         "modules":[{"id":"mod_urllib","module":"urllib.request","conf":"high","fs":[],"net":[]}]}"#,
    )
    .unwrap();
    c.merge(user);
    assert_eq!(c.symbols.len(), n_sym); // 同 id 覆盖不新增
    let SymbolEntry::Call(r) = &c.symbols[0] else {
        panic!()
    };
    assert_eq!(r.ir.ops, vec![Op::Write]); // 用户覆盖生效
    assert_eq!(c.modules.len(), 2); // modules 同 id 覆盖（mod_urllib 仍是 1 条）
    assert!(c.match_module("urllib.request")[0].fs.is_empty());
}

#[test]
fn catalog_deterministic() {
    let a = SemanticCatalog::from_json(SAMPLE).unwrap();
    let b = SemanticCatalog::from_json(SAMPLE).unwrap();
    assert_eq!(a, b);
    // 内置种子可解析且内容稳定
    let pa = SemanticCatalog::embedded_python();
    let pb = SemanticCatalog::embedded_python();
    assert_eq!(pa, pb);
    assert!(pa.match_call("open").is_some());
    assert!(pa.match_call("requests.get").is_some());
    assert_eq!(pa.match_module("urllib.request").len(), 1);
    let ta = SemanticCatalog::embedded_toolcall();
    assert!(ta.match_call("write_file").is_some());
    assert!(ta.match_freeform("bash").is_some());
    assert!(ta.modules.is_empty());
}
