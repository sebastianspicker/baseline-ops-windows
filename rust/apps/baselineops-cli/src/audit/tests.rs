use super::*;
use crate::BatchArg;
use baselineops_domain::{
    ActionStatus, FindingStatus, HostIdentityV3, OsFamily, ResultStatus, Severity, Sha256Digest,
};
use clap::ValueEnum as _;
use serde_json::{Value, json};
use std::path::PathBuf;

fn batch(batch: BatchArg) -> Selection {
    Selection {
        capability: None,
        profile: None,
        batch: Some(batch),
        support_dir: None,
        resources: Vec::new(),
    }
}

fn capability(id: &str) -> Selection {
    Selection {
        capability: Some(id.into()),
        batch: None,
        ..batch(BatchArg::All)
    }
}

fn completed(findings: &Value) -> CapabilityOutcome {
    CapabilityOutcome::Completed {
        result: json!({ "findings": findings }),
    }
}

fn run_capability(outcome: CapabilityOutcome) -> AuditAccumulator {
    let audit = prepare(&capability("v3.doh.audit")).expect("selection");
    let mut outcome = Some(outcome);
    execute(&audit, |_, _| outcome.take().expect("one target")).expect("record")
}

fn profile_file(steps: &Value) -> (tempfile::TempDir, Selection) {
    let root = tempfile::tempdir_in(std::env::current_dir().expect("working directory"))
        .expect("temporary folder");
    let path = root.path().join("profile.json");
    let body = json!({
        "schema_version": "3.0",
        "profile_id": "11111111-1111-4111-8111-111111111111",
        "name": "audit test",
        "version": "1",
        "created_at": "2026-01-01T00:00:00Z",
        "steps": steps,
    });
    std::fs::write(&path, serde_json::to_vec(&body).expect("serialize")).expect("write");
    let selection = Selection {
        profile: Some(path),
        batch: None,
        ..batch(BatchArg::All)
    };
    (root, selection)
}

const FIRST: &str = "22222222-2222-4222-8222-222222222222";
const SECOND: &str = "33333333-3333-4333-8333-333333333333";

fn two_steps() -> Value {
    json!([
        {"step_id": FIRST, "capability_id": "v3.software.inventory"},
        {"step_id": SECOND, "capability_id": "v3.software.inventory", "depends_on": [FIRST]},
    ])
}

#[test]
fn profile_targets_preserve_topological_order_and_typed_parameters() {
    let selection = Selection {
        capability: None,
        profile: Some(
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../examples/profiles/inventory-patch-events.v3.json"),
        ),
        batch: None,
        support_dir: None,
        resources: Vec::new(),
    };
    let audit = prepare(&selection).expect("resolve audit profile");
    assert!(audit.profile.is_some());
    assert_eq!(
        audit
            .targets
            .iter()
            .map(|target| target.descriptor.id)
            .collect::<Vec<_>>(),
        vec![
            "v3.software.inventory",
            "v3.patch.missing",
            "v3.eventlog.fast-triage"
        ]
    );
    assert_eq!(audit.targets[1].parameters["entries"][0]["kb"], "KB5030219");
    assert_eq!(audit.targets[2].parameters["channel"], "System");
}

#[test]
fn only_findings_that_need_attention_change_the_status() {
    let good = run_capability(completed(&json!([
        {"code": "A-Compliant", "status": "pass", "severity": "low", "message": "ok"},
        {"code": "A-Evidence", "status": "info", "severity": "info", "message": "seen"},
    ])));
    assert_eq!(good.status, ResultStatus::Completed);
    assert_eq!(good.actions[0].status, ActionStatus::Succeeded);

    let bad = run_capability(completed(&json!([
        {"code": "A", "status": "pass", "severity": "low", "message": "ok"},
        {"code": "B", "status": "fail", "severity": "high", "message": "drift"},
    ])));
    assert_eq!(bad.status, ResultStatus::Warnings);
    assert_eq!(bad.actions[0].status, ActionStatus::Findings);
    assert_eq!(bad.findings[0].status, FindingStatus::Fail);
    assert_eq!(bad.findings[0].severity, Severity::High);
}

#[test]
fn a_requested_check_that_did_not_run_is_a_warning() {
    // Capability 45 reports an ignored `include_wecutil_check` this way.
    let skipped = run_capability(completed(&json!([
        {"code": "WEF-WecutilQcNotRun", "status": "warning", "severity": "low", "message": "not run"},
    ])));
    assert_eq!(skipped.status, ResultStatus::Warnings);
}

#[test]
fn a_result_without_findings_is_a_failure() {
    let failed = run_capability(CapabilityOutcome::Completed {
        result: json!({"healthy": true}),
    });
    assert_eq!(failed.status, ResultStatus::ExecutionFailed);
    assert_eq!(failed.actions[0].status, ActionStatus::Failed);
}

#[test]
fn a_dependent_of_a_failed_step_is_skipped_and_steps_keep_their_ids() {
    let (_root, selection) = profile_file(&two_steps());
    let audit = prepare(&selection).expect("profile");
    let accumulated = execute(&audit, |_, _| CapabilityOutcome::Failed {
        capability_id: "v3.software.inventory".into(),
        message: "denied".into(),
    })
    .expect("record");
    assert_eq!(
        accumulated
            .actions
            .iter()
            .map(|action| (action.action_id.to_string(), action.status))
            .collect::<Vec<_>>(),
        vec![
            (FIRST.to_owned(), ActionStatus::Failed),
            (SECOND.to_owned(), ActionStatus::Skipped),
        ]
    );
    assert_eq!(accumulated.status, ResultStatus::ExecutionFailed);
}

#[test]
fn an_expired_profile_is_not_audited() {
    let (_root, selection) = profile_file(&two_steps());
    let path = selection.profile.clone().expect("profile path");
    let mut body: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    body["expires_at"] = json!("2026-01-02T00:00:00Z");
    std::fs::write(&path, serde_json::to_vec(&body).unwrap()).unwrap();
    let error = prepare(&selection).err().expect("expired");
    assert!(error.to_string().contains("expired"), "{error}");
}

#[test]
fn every_batch_resolves_without_resources_and_skips_only_the_parser() {
    for choice in BatchArg::value_variants() {
        let audit = prepare(&batch(*choice)).expect("batch without resources");
        let accumulated = execute(&audit, |_, _| completed(&json!([]))).expect("record");
        assert_eq!(accumulated.actions.len(), audit.targets.len());
        for (target, action) in audit.targets.iter().zip(&accumulated.actions) {
            let parser = target.descriptor.id == SUPPORT_BUNDLE_PARSER;
            assert_eq!(action.status == ActionStatus::Skipped, parser);
        }
        if audit
            .targets
            .iter()
            .any(|target| target.descriptor.id == SUPPORT_BUNDLE_PARSER)
        {
            assert_eq!(accumulated.status, ResultStatus::Warnings);
        }
    }
}

#[test]
fn resources_are_checked_and_an_unused_one_is_refused() {
    let root = tempfile::tempdir_in(std::env::current_dir().expect("working directory"))
        .expect("temporary folder");
    let bound = |id: &str, path: &std::path::Path| {
        format!("{id}={}", path.display())
            .parse::<crate::resources::ResourceArgument>()
            .expect("resource")
    };
    let with = |mut selection: Selection, resource| {
        selection.resources.push(resource);
        prepare(&selection).map(|audit| audit.targets.len())
    };
    let parser = || capability(SUPPORT_BUNDLE_PARSER);
    with(parser(), bound("support_bundle", root.path())).expect("used binding");
    let missing = root.path().join("absent");
    assert!(with(parser(), bound("support_bundle", &missing)).is_err());
    let unused = with(
        capability("v3.doh.audit"),
        bound("support_bundle", root.path()),
    )
    .expect_err("unused");
    assert!(
        unused.to_string().contains("no selected capability"),
        "{unused}"
    );
    assert!(with(parser(), bound("feed", root.path())).is_err());
}

/// Three steps whose observations are each close to the per-result limit.
pub(crate) fn large_result() -> ResultV3 {
    let findings = (0..200)
        .map(|index| {
            json!({"code": format!("A-{index}"), "status": "info", "severity": "info",
                   "message": "seen", "evidence": {"a": 1, "b": 2, "c": 3, "d": 4}})
        })
        .collect::<Vec<_>>();
    let audit = prepare(&batch(BatchArg::Audit)).expect("batch");
    let accumulated = execute(&audit, |_, _| completed(&json!(findings))).expect("record");
    let mut host = HostIdentityV3 {
        host_id: "host".into(),
        boot_id: "boot".into(),
        session_id: "session".into(),
        hostname: "test".into(),
        os_family: OsFamily::Windows,
        os_version: "10.0".into(),
        architecture: "x86_64".into(),
        fingerprint: Sha256Digest::of_bytes(b""),
    };
    host.fingerprint = host.calculated_fingerprint().expect("fingerprint");
    let result = audit_result(None, host, Utc::now(), accumulated);
    result.validate().expect("result within the typed limits");
    result
}
