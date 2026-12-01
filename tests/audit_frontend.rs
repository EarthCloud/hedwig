//! audit 前端测试：审计行 → 观测能力。
//!
//! 跑法：`cargo test --test audit_frontend`

use hedwig::frontends::audit::AuditFrontend;
use hedwig::frontends::{FrontendError, FrontendOutcome};
use hedwig::ir::{Domain, EvidenceKind, Mode, Op, Protocol};
use hedwig::normalize::Normalizer;

fn run(raw: &str) -> FrontendOutcome {
    AuditFrontend::new(Normalizer::new("/ws"))
        .ingest(raw)
        .expect("ingest 应成功")
}

#[test]
fn audit_allow_connect_to_observed_card() {
    let r = run("[SBX-NET] ALLOW connect api.example.com:443\n");
    assert_eq!(r.items.len(), 1);
    let c = &r.items[0];
    assert_eq!(c.domain(), Domain::Net);
    assert_eq!(c.ops(), &[Op::Connect]);
    assert_eq!(c.object().host(), "api.example.com");
    assert_eq!(c.object().port(), Some(443));
    assert_eq!(c.object().protocol(), Protocol::Tcp);
    assert_eq!(c.mode(), Mode::Allow);
    assert_eq!(c.lineage()[0].kind(), EvidenceKind::Observed);
}

#[test]
fn audit_deny_still_observed_allow_key() {
    // "被拒"信息留在证据 loc，不进键（同构键 = 观测 ⊆ 授权可比）
    let r = run("[SBX-NET] DENY connect 10.0.0.1:4444 (不在网络白名单)\n");
    assert_eq!(r.items.len(), 1);
    assert_eq!(r.items[0].mode(), Mode::Allow);
    assert_eq!(r.items[0].object().host(), "10.0.0.1");
    assert!(r.items[0].lineage()[0].loc().contains("DENY"));
}

#[test]
fn audit_execve_to_proc_execute() {
    let r = run("[SBX-NET] ALLOW execve /usr/bin/python3\n");
    assert_eq!(r.items.len(), 1);
    assert_eq!(r.items[0].domain(), Domain::Proc);
    assert_eq!(r.items[0].ops(), &[Op::Execute]);
    assert_eq!(r.items[0].object().path(), "/usr/bin/python3");
}

#[test]
fn audit_mixed_lines_skips_non_audit() {
    let raw = "[SBX] Landlock ABI = 3\n\
               [SBX-NET] ALLOW connect a.example.com:80\n\
               普通日志行\n\
               [SBX-NET] ALLOW bind 0.0.0.0:8080\n";
    let r = run(raw);
    assert_eq!(r.items.len(), 2, "{:?}", r.items);
    assert!(r.items.iter().any(|c| c.ops() == [Op::Bind]));
}

#[test]
fn audit_empty_input_warns_blind_spot() {
    let r = run("");
    assert!(r.items.is_empty());
    assert!(r
        .warnings
        .iter()
        .any(|w| w.detail.contains("审计日志无观测行")));
}

#[test]
fn audit_bad_port_is_unparsable_err() {
    let err = AuditFrontend::new(Normalizer::new("/ws"))
        .ingest("[SBX-NET] ALLOW connect host:notaport\n")
        .unwrap_err();
    assert!(matches!(err, FrontendError::Unparsable { .. }), "{err:?}");
}

#[test]
fn audit_deterministic() {
    let raw = "[SBX-NET] ALLOW connect a.example.com:80\n[SBX-NET] ALLOW execve /usr/bin/python3\n";
    assert_eq!(run(raw), run(raw));
}
