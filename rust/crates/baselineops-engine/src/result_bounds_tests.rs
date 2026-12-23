use super::*;
use crate::{
    PlanBuildContext, RegistryActionDeriver, TrustedObservationSource, build_plan,
    native_intents::RetainedIntents, reobserve_profile,
};
use baselineops_capabilities::{
    Observation, ProcessInventoryRecord, ServiceInventoryRecord,
    ServiceProcessInventoryObservation, evaluate_service_process_inventory,
};
use baselineops_domain::{
    ActionId, ActionResultV3, ActionStatus, ExecutionIntent, InputIdentityV3, Operation, PlanId,
    ProfileDefaultsV3, ProfileId, ProfileStepV3, ProfileV3, ResultId, ResultStatus, ResultV3,
    RunId, SchemaVersion, Sha256Digest, SourceIdentityV3, SourceKind, ToolIdentityV3,
};
use chrono::{Duration, Utc};

const INVENTORY: &str = "v3.service-process.inventory";

fn inventory(last_state: u32) -> Value {
    let processes = (0..250)
        .map(|process_id| ProcessInventoryRecord {
            process_id,
            name: format!("process-{process_id}.exe"),
            cpu_time_100ns: Observation::Present(1),
            working_set_bytes: Observation::Present(1),
            image_path: Observation::Present("C:\\Windows\\tool.exe".into()),
        })
        .collect();
    let services = (0..300)
        .map(|process_id| {
            Observation::Present(ServiceInventoryRecord {
                name: format!("service-{process_id}"),
                display_name: "Service".into(),
                state: if process_id == 299 { last_state } else { 4 },
                process_id,
                start_mode: Observation::Present(2),
                image_path: Observation::Present("C:\\Windows\\svc.exe".into()),
                start_name: Observation::Present("LocalSystem".into()),
            })
        })
        .collect();
    serde_json::to_value(evaluate_service_process_inventory(
        ServiceProcessInventoryObservation {
            processes,
            services,
            process_enumeration_complete: true,
            service_enumeration_complete: true,
        },
    ))
    .expect("inventory")
}

struct Inventory(u32);
impl TrustedObservationSource for Inventory {
    fn observe(&self, _: &ProfileStepV3) -> Result<Value, String> {
        Ok(inventory(self.0))
    }
}

fn profile() -> ProfileV3 {
    ProfileV3 {
        schema_version: SchemaVersion::V3,
        id: ProfileId::new(),
        name: "inventory".into(),
        version: "1".into(),
        description: None,
        created_at: Utc::now() - Duration::minutes(1),
        expires_at: None,
        defaults: ProfileDefaultsV3::default(),
        steps: vec![ProfileStepV3 {
            step_id: ActionId::new(),
            capability_id: CapabilityId::new(INVENTORY).expect("capability"),
            parameters: JsonMap::new(),
            depends_on: Vec::new(),
            continue_on_error: false,
        }],
        metadata: JsonMap::new(),
    }
}

#[test]
fn a_large_inventory_is_planned_from_a_digest_and_summary() {
    let profile = profile();
    let observed = reobserve_profile(&profile, &Inventory(4), Utc::now()).expect("observed");
    observed.validate().expect("within domain limits");
    let facts = &observed.values[&profile.steps[0].step_id].facts["native_result"];
    assert_eq!(facts["counts"]["observation.services"], 300);
    assert_eq!(facts["counts"]["observation.processes"], 250);

    let changed = reobserve_profile(&profile, &Inventory(1), Utc::now()).expect("observed");
    assert_ne!(observed.digest, changed.digest);
    let again = reobserve_profile(&profile, &Inventory(4), Utc::now()).expect("observed");
    assert_eq!(observed.digest, again.digest);

    let digest = Sha256Digest::of_bytes(b"package");
    let context = PlanBuildContext {
        intent: ExecutionIntent::Plan,
        host: crate::test_support::host("10.0"),
        tool: ToolIdentityV3 {
            name: "baselineops".into(),
            version: "3".into(),
            build_digest: None,
        },
        package_digest: digest,
        source: SourceIdentityV3 {
            kind: SourceKind::LocalFile,
            locator: "profile.json".into(),
            digest,
        },
        input: InputIdentityV3 {
            digest,
            size_bytes: 1,
        },
        resources: Vec::new(),
        observed_state: observed,
        lifetime: Duration::minutes(5),
    };
    let plan = build_plan(&profile, context, &RegistryActionDeriver, Utc::now()).expect("plan");
    RetainedIntents::from_worker_plan(&plan).expect("the worker derives the same proposal");
}

#[test]
fn a_large_audit_result_validates_and_says_what_it_left_out() {
    let full = inventory(4);
    let summary = bounded(full.clone()).expect("summary");
    assert_eq!(
        summary["full_result_digest"],
        json!(canonical_json_digest(&full).expect("digest"))
    );
    assert_eq!(summary["findings"][0]["code"], "ENG-ResultSummarized");
    assert_eq!(summary["findings"][0]["status"], "info");

    let now = Utc::now();
    let capability = CapabilityId::new(INVENTORY).expect("capability");
    let action_id = ActionId::new();
    let result = ResultV3 {
        schema_version: SchemaVersion::V3,
        id: ResultId::new(),
        run_id: RunId::new(),
        plan_id: PlanId::new(),
        profile_id: ProfileId::new(),
        capability_id: Some(capability.clone()),
        operation: Operation::Audit,
        host: crate::test_support::host("10.0"),
        status: ResultStatus::Warnings,
        started_at: now,
        completed_at: now,
        actions: vec![ActionResultV3 {
            action_id,
            capability: capability.clone(),
            status: ActionStatus::Findings,
            started_at: now,
            completed_at: now,
            metadata: JsonMap::from([("native_result".into(), summary.clone())]),
        }],
        findings: vec![FindingV3 {
            id: FindingId::new(),
            capability,
            action_id: Some(action_id),
            code: "observation".into(),
            status: FindingStatus::Warning,
            severity: Severity::Medium,
            message: "large".into(),
            observed_at: now,
            evidence: JsonMap::from([("result".into(), summary)]),
        }],
        summary: "audit".into(),
        artifacts: Vec::new(),
        metadata: JsonMap::new(),
    };
    result.validate().expect("audit result");
}

#[test]
fn many_findings_are_cut_with_the_failures_kept() {
    let mut findings = vec![json!({"status": "warning", "evidence": {}}); 600];
    findings.push(json!({"status": "fail", "evidence": {}}));
    let summary = bounded(json!({"findings": findings})).expect("summary");
    assert!(fits(&summary));
    assert_eq!(summary["findings_total"], 601);
    assert_eq!(summary["findings"][0]["status"], "warning");
    assert_eq!(summary["findings"][1]["status"], "fail");
    let unjudged = bounded(json!({"records": vec![json!({"name": "x"}); 5_000]})).expect("summary");
    assert_eq!(unjudged["findings"][0]["status"], "warning");
}
