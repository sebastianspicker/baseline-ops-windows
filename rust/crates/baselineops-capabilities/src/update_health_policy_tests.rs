use super::*;
use crate::{ServiceStartMode, ServiceState};

fn complete_observation() -> UpdateHealthObservation {
    UpdateHealthObservation {
        services: FIXED_UPDATE_HEALTH_SERVICES
            .into_iter()
            .map(|service| {
                (
                    service,
                    Observation::Present(ServiceObservation {
                        name: service.name().into(),
                        state: ServiceState::Stopped,
                        start_mode: ServiceStartMode::Manual,
                    }),
                )
            })
            .collect(),
        tasks: FIXED_UPDATE_HEALTH_TASKS
            .into_iter()
            .map(|task| {
                (
                    task,
                    Observation::Present(UpdateHealthTaskSnapshot {
                        enabled: Observation::Present(true),
                        state: Observation::Present(UpdateHealthTaskState::Ready),
                    }),
                )
            })
            .collect(),
        update_agent: Observation::Present(UpdateAgentMetadata {
            total_history_count: 1,
            recent_history: vec![UpdateHistoryRecord {
                title: "Servicing Stack Update".into(),
                result_code: 2,
                hresult: 0,
            }],
        }),
    }
}

fn codes(audit: &UpdateHealthAudit) -> Vec<&'static str> {
    audit.findings.iter().map(|finding| finding.code).collect()
}

/// The findings after the fixed "versions are not evaluated" one.
fn evidence_findings(observation: UpdateHealthObservation) -> Vec<PolicyFinding> {
    let mut findings = evaluate_update_health(observation).findings;
    assert_eq!(findings.remove(0).code, "UPDATE-VersionNotEvaluated");
    findings
}

#[test]
fn stopped_services_are_evidence_and_versions_are_not_evaluated() {
    let observation = complete_observation();
    let audit = evaluate_update_health(observation.clone());
    assert_eq!(audit.observation, observation);
    assert_eq!(codes(&audit), ["UPDATE-VersionNotEvaluated"]);
    let plan = build_update_health_read_only_plan(audit.observation);
    assert_eq!(plan.mutation_count, 0);
}

#[test]
fn a_disabled_health_service_or_update_task_is_a_finding() {
    let mut observation = complete_observation();
    observation.services.insert(
        UpdateHealthService::UpdateHealth,
        Observation::Present(ServiceObservation {
            name: "uhssvc".into(),
            state: ServiceState::Stopped,
            start_mode: ServiceStartMode::Disabled,
        }),
    );
    assert_eq!(
        codes(&evaluate_update_health(observation)),
        ["UPDATE-VersionNotEvaluated", "UPDATE-ServiceDisabled"]
    );
    let mut observation = complete_observation();
    for task in observation.tasks.values_mut() {
        *task = Observation::Present(UpdateHealthTaskSnapshot {
            enabled: Observation::Present(false),
            state: Observation::Present(UpdateHealthTaskState::Disabled),
        });
    }
    assert_eq!(
        codes(&evaluate_update_health(observation)),
        [
            "UPDATE-VersionNotEvaluated",
            "UPDATE-TaskDisabled",
            "UPDATE-TaskDisabled"
        ]
    );
}

#[test]
fn incomplete_evidence_fails_closed_and_is_preserved() {
    let mut observation = complete_observation();
    observation.services.insert(
        UpdateHealthService::WindowsUpdate,
        Observation::AccessDenied,
    );
    observation.tasks.insert(
        UpdateHealthTask::WindowsUpdateScheduledStart,
        Observation::Truncated,
    );
    observation.update_agent = Observation::Unparsed;
    assert_eq!(
        evidence_findings(observation),
        vec![
            expected_incomplete_finding(
                "UPDATE-ServiceEvidenceIncomplete",
                "service",
                "wuauserv",
                "access_denied",
            ),
            expected_incomplete_finding(
                "UPDATE-TaskEvidenceIncomplete",
                "task",
                r"\Microsoft\Windows\WindowsUpdate\Scheduled Start",
                "truncated",
            ),
            expected_incomplete_finding(
                "UPDATE-AgentEvidenceIncomplete",
                "update_agent",
                "Windows Update Agent COM",
                "unparsed",
            ),
        ]
    );
}

#[test]
fn incomplete_task_snapshot_fields_are_ordered_and_exact() {
    let mut observation = complete_observation();
    observation.tasks.insert(
        UpdateHealthTask::WindowsUpdateScheduledStart,
        Observation::Present(UpdateHealthTaskSnapshot {
            enabled: Observation::AccessDenied,
            state: Observation::NotRun,
        }),
    );

    assert_eq!(
        evidence_findings(observation),
        vec![
            expected_incomplete_finding(
                "UPDATE-TaskEnabledEvidenceIncomplete",
                "task",
                r"\Microsoft\Windows\WindowsUpdate\Scheduled Start",
                "access_denied",
            ),
            expected_incomplete_finding(
                "UPDATE-TaskStateEvidenceIncomplete",
                "task",
                r"\Microsoft\Windows\WindowsUpdate\Scheduled Start",
                "not_run",
            ),
        ]
    );
}

#[test]
fn every_fixed_identity_is_traversed_in_order() {
    assert_eq!(
        evidence_findings(all_fixed_identities_incomplete_observation()),
        expected_fixed_identity_findings()
    );
}

#[test]
fn missing_observations_and_absent_fixed_keys_are_distinct() {
    assert_missing_observations_are_incomplete();
    assert_absent_fixed_keys_are_missing();
}

fn assert_missing_observations_are_incomplete() {
    let mut missing_observation = complete_observation();
    missing_observation
        .services
        .insert(UpdateHealthService::WindowsUpdate, Observation::Missing);
    missing_observation.tasks.insert(
        UpdateHealthTask::WindowsUpdateScheduledStart,
        Observation::Missing,
    );
    assert_eq!(
        evidence_findings(missing_observation),
        vec![
            expected_incomplete_finding(
                "UPDATE-ServiceEvidenceIncomplete",
                "service",
                "wuauserv",
                "missing",
            ),
            expected_incomplete_finding(
                "UPDATE-TaskEvidenceIncomplete",
                "task",
                r"\Microsoft\Windows\WindowsUpdate\Scheduled Start",
                "missing",
            ),
        ]
    );
}

fn assert_absent_fixed_keys_are_missing() {
    let mut absent_fixed_key = complete_observation();
    absent_fixed_key
        .services
        .remove(&UpdateHealthService::WindowsUpdate);
    absent_fixed_key
        .tasks
        .remove(&UpdateHealthTask::WindowsUpdateScheduledStart);
    assert_eq!(
        evidence_findings(absent_fixed_key),
        vec![
            expected_incomplete_finding(
                "UPDATE-FixedEvidenceMissing",
                "service",
                "wuauserv",
                "missing",
            ),
            expected_incomplete_finding(
                "UPDATE-FixedEvidenceMissing",
                "task",
                r"\Microsoft\Windows\WindowsUpdate\Scheduled Start",
                "missing",
            ),
        ]
    );
}

#[test]
fn parameters_reject_arbitrary_mutation_and_input() {
    for value in [
        serde_json::json!({ "service": "wuauserv" }),
        serde_json::json!({ "task_path": "\\\\untrusted" }),
        serde_json::json!({ "kb": "KB123456" }),
        serde_json::json!({ "command": "dism.exe" }),
        serde_json::json!({ "restart": true }),
    ] {
        assert!(serde_json::from_value::<UpdateHealthParameters>(value).is_err());
    }
}

fn expected_incomplete_finding(
    code: &'static str,
    kind: &'static str,
    identity: &'static str,
    state: &'static str,
) -> PolicyFinding {
    PolicyFinding {
        code,
        status: FindingStatus::Warning,
        severity: Severity::Medium,
        message: format!("Required fixed {kind} evidence is {state}: {identity}."),
        evidence: JsonMap::from([
            ("read_only".into(), json!(true)),
            ("identity_kind".into(), json!(kind)),
            ("identity".into(), json!(identity)),
            ("observation_state".into(), json!(state)),
        ]),
    }
}

fn all_fixed_identities_incomplete_observation() -> UpdateHealthObservation {
    UpdateHealthObservation {
        services: BTreeMap::from([
            (UpdateHealthService::UpdateHealth, Observation::Missing),
            (
                UpdateHealthService::UpdateOrchestrator,
                Observation::Missing,
            ),
            (
                UpdateHealthService::WindowsUpdateMedic,
                Observation::Missing,
            ),
            (UpdateHealthService::WindowsUpdate, Observation::Missing),
            (
                UpdateHealthService::DeliveryOptimization,
                Observation::Missing,
            ),
            (UpdateHealthService::Bits, Observation::Missing),
            (
                UpdateHealthService::CryptographicServices,
                Observation::Missing,
            ),
        ]),
        tasks: BTreeMap::from([
            (
                UpdateHealthTask::WindowsUpdateScheduledStart,
                Observation::Present(UpdateHealthTaskSnapshot {
                    enabled: Observation::Missing,
                    state: Observation::Missing,
                }),
            ),
            (
                UpdateHealthTask::UpdateOrchestratorScheduleScan,
                Observation::Present(UpdateHealthTaskSnapshot {
                    enabled: Observation::Missing,
                    state: Observation::Missing,
                }),
            ),
        ]),
        update_agent: Observation::Present(UpdateAgentMetadata {
            total_history_count: 0,
            recent_history: Vec::new(),
        }),
    }
}

fn expected_fixed_identity_findings() -> Vec<PolicyFinding> {
    let services = FIXED_UPDATE_HEALTH_SERVICES.into_iter().map(|service| {
        expected_incomplete_finding(
            "UPDATE-ServiceEvidenceIncomplete",
            "service",
            service.name(),
            "missing",
        )
    });
    let tasks = FIXED_UPDATE_HEALTH_TASKS.into_iter().flat_map(|task| {
        [
            expected_incomplete_finding(
                "UPDATE-TaskEnabledEvidenceIncomplete",
                "task",
                task.path(),
                "missing",
            ),
            expected_incomplete_finding(
                "UPDATE-TaskStateEvidenceIncomplete",
                "task",
                task.path(),
                "missing",
            ),
        ]
    });
    services.chain(tasks).collect()
}
