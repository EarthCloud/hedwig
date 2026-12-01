//! report 模块测试：编译报告的双格式输出。
//! 跑法：`cargo test --test report`

use hedwig::compile::report::{CompileReport, Coverage, CoverageRow, Tightness};
use hedwig::diagnostics::{CompileError, CompileErrorKind, Violation, ViolationReason, Warning};
use hedwig::ir::{
    Capability, CapabilityId, Domain, Evidence, EvidenceKind, Mode, Object, ObjectKind, Op, Scope,
};

/// 从一张真实能力卡取 id（CapabilityId 是黑盒，不做 hex 解析）。
fn vid(path: &str) -> CapabilityId {
    Capability::single(
        Domain::Fs,
        Object::at_path(ObjectKind::File, path).unwrap(),
        Op::Read,
        Scope::Exact,
        Mode::Allow,
        vec![Evidence::new(EvidenceKind::Intent, "i").unwrap()],
    )
    .unwrap()
    .id()
    .clone()
}

fn sample_report() -> CompileReport {
    CompileReport {
        errors: vec![CompileError {
            kind: CompileErrorKind::MeltdownGrant,
            capability: vid("/mount-card"),
            detail: "熔断档 syscall 不可谈判: mount".into(),
        }],
        violations: vec![Violation {
            reason: ViolationReason::Unauthorized,
            capability: vid("/o-card"),
            detail: "观测 ⊄ 授权".into(),
        }],
        warnings: vec![Warning::new(
            hedwig::diagnostics::WarningKind::GlobDegraded,
            None,
            "测试",
        )],
        authorized: vec![],
        observed_only: vec![],
        tightness: Tightness {
            authorized: 3,
            used: 1,
            never_used: 2,
        },
        coverage: vec![
            CoverageRow {
                domain: Domain::Fs,
                state: Coverage::Full,
            },
            CoverageRow {
                domain: Domain::Net,
                state: Coverage::None,
            },
        ],
        manifest_misses: vec![hedwig::frontends::SymbolMiss {
            symbol: "pandas.read_csv".into(),
            loc: "python:3".into(),
            kind: hedwig::frontends::MissKind::Call,
        }],
    }
}

#[test]
fn report_json_contains_all_keys() {
    let json = sample_report().to_json().unwrap();
    for key in [
        "\"errors\"",
        "\"violations\"",
        "\"warnings\"",
        "\"authorized\"",
        "\"observed_only\"",
        "\"tightness\"",
        "\"coverage\"",
        "\"manifest_audit\"",
        "\"manifest_misses\"",
    ] {
        assert!(json.contains(key), "缺 {key}");
    }
    assert!(json.contains("\"used\": 1"));
    assert!(json.contains("MeltdownGrant"));
}

#[test]
fn report_human_contains_facts() {
    let text = sample_report().to_human();
    assert!(text.contains("== 编译报告 =="));
    assert!(text.contains("MeltdownGrant"));
    assert!(text.contains("授权 3 项 / 使用 1 项 / 从未执行 2 项"));
    assert!(text.contains('●'));
    assert!(text.contains('○'));
}

#[test]
fn report_empty() {
    let r = CompileReport::default();
    assert!(r.to_json().unwrap().contains("\"errors\": []"));
    assert!(r.to_human().contains("授权 0 项"));
}

#[test]
fn report_json_escapes() {
    let r = CompileReport {
        warnings: vec![Warning::new(
            hedwig::diagnostics::WarningKind::BlindSpot,
            None,
            "含 \"引号\" 和\n换行".to_string(),
        )],
        ..CompileReport::default()
    };
    let json = r.to_json().unwrap();
    assert!(json.contains("\\\"引号\\\""));
    assert!(json.contains("\\n"));
}

#[test]
fn report_deterministic() {
    assert_eq!(
        sample_report().to_json().unwrap(),
        sample_report().to_json().unwrap()
    );
    assert_eq!(sample_report().to_human(), sample_report().to_human());
}
