//! Every native audit reports through `findings`, and drift is never clean.

use crate as policy;
use crate::{FirewallEvidence, PolicyValueSnapshot, ValueSnapshot};
use serde_json::{Value, json};
use std::collections::BTreeMap;

/// Compiles only while the audit result has a `findings` list.
const fn has_findings<T: serde::Serialize, F>(_: fn(&T) -> &Vec<F>) {}

macro_rules! contract {
    ($($audit:ty),* $(,)?) => {
        $(has_findings(|audit: &$audit| &audit.findings);)*
    };
}

#[test]
fn every_native_audit_result_has_findings() {
    contract!(
        policy::AdvancedAuditResult,
        policy::AmsiAudit,
        policy::AppControlAudit,
        policy::AppLockerAudit,
        policy::BackupReadinessAudit,
        policy::BitLockerAudit,
        policy::BootSecurityResult,
        policy::CertHealthAudit,
        policy::ClientBaselineAudit,
        policy::DefenderAsrAllowlistAudit,
        policy::DefenderIocSweepAudit,
        policy::DefenderRansomwareAudit,
        policy::DohAudit,
        policy::DriverIntegrityAudit,
        policy::EmergencyIsolationAudit,
        policy::EventLogTriageAudit,
        policy::ExploitProtectionAudit,
        policy::FirewallBaselineAudit,
        policy::HardwareTpmAudit,
        policy::IncidentArtifactGrabberAudit,
        policy::LapsHygieneAudit,
        policy::LocalAdminsAudit,
    );
}

#[test]
fn every_later_native_audit_result_has_findings() {
    contract!(
        policy::MissingPatchAudit,
        policy::NetworkInventoryAudit,
        policy::NtlmAudit,
        policy::PolicyAudit<policy::FirewallObservation>,
        policy::PolicyAudit<policy::OfficeBrowserObservation>,
        policy::PolicyAudit<policy::PowerShellLoggingObservation>,
        policy::PolicyAudit<policy::WindowsUpdateObservation>,
        policy::RemoteGuardrailsAudit,
        policy::RemoteSurfaceAudit,
        policy::ScheduledTasksAudit,
        policy::SecureBootAudit,
        policy::SecurityOptionsAudit,
        policy::ServiceProcessInventoryAudit,
        policy::SmbEncryptionAudit,
        policy::SoftwareInventoryAudit,
        policy::StorageReliabilityAudit,
        policy::SupportBundleCollectionAudit,
        policy::SupportBundleParserAudit,
        policy::SysmonAudit,
        policy::TimeSyncAudit,
        policy::UpdateHealthAudit,
        policy::WdagReadinessAudit,
        policy::WefReadinessAudit,
        policy::WingetAudit,
    );
}

fn parsed<T: serde::de::DeserializeOwned>(value: Value) -> T {
    serde_json::from_value(value).expect("valid fixture")
}

fn codes(audit: impl serde::Serialize) -> Vec<String> {
    let audit = serde_json::to_value(audit).expect("serializable");
    audit["findings"]
        .as_array()
        .expect("findings array")
        .iter()
        .map(|finding| finding["code"].as_str().expect("code").to_owned())
        .collect()
}

#[test]
fn windows_update_drift_and_absent_evidence_are_findings() {
    let desired = policy::resolve_windows_update_desired_state(&parsed(json!({}))).expect("ok");
    let mut values = policy::build_windows_update_plan(
        policy::WindowsUpdateObservation {
            values: BTreeMap::new(),
        },
        desired.clone(),
    )
    .mutations
    .into_iter()
    .map(|change| (change.field, change.desired))
    .collect::<BTreeMap<_, _>>();
    let audit = |values: &BTreeMap<_, _>| {
        codes(policy::evaluate_windows_update(
            policy::WindowsUpdateObservation {
                values: values.clone(),
            },
            &desired,
        ))
    };
    assert!(audit(&values).is_empty());
    values.insert(
        policy::WindowsUpdateField::DeferQualityDays,
        PolicyValueSnapshot::Dword(0),
    );
    values.remove(&policy::WindowsUpdateField::UseWsus);
    assert_eq!(audit(&values), ["WU-EvidenceIncomplete", "WU-Drift"]);
}

#[test]
fn office_drift_and_absent_evidence_are_findings() {
    let desired = policy::resolve_office_browser_desired_state(&parsed(json!({}))).expect("ok");
    let empty = policy::OfficeBrowserObservation {
        values: BTreeMap::new(),
    };
    let mut values = policy::build_office_browser_plan(empty, desired.clone())
        .mutations
        .into_iter()
        .map(|change| (change.field, change.desired))
        .collect::<BTreeMap<_, _>>();
    values.insert(
        policy::OfficeBrowserField::EdgeSmartScreen,
        PolicyValueSnapshot::Missing,
    );
    values.remove(&policy::OfficeBrowserField::WordVbaWarnings);
    let audit =
        policy::evaluate_office_browser(policy::OfficeBrowserObservation { values }, &desired);
    assert_eq!(codes(audit), ["OFFICE-EvidenceIncomplete", "OFFICE-Drift"]);
}

#[test]
fn powershell_logging_off_is_reported_and_an_incomplete_list_is_not_clean() {
    let parameters = parsed(json!({
        "config": {"transcript_output_directory": r"D:\Elsewhere"}
    }));
    let desired = policy::resolve_powershell_logging_desired_state(&parameters).expect("ok");
    let hklm = policy::PowerShellLoggingHiveSnapshot {
        enable_transcription: ValueSnapshot::Value(1),
        transcript_output_directory: ValueSnapshot::Value(
            desired.transcript_output_directory.clone(),
        ),
        enable_invocation_header: ValueSnapshot::Value(1),
        enable_script_block_logging: ValueSnapshot::Missing,
        enable_script_block_invocation_logging: ValueSnapshot::Missing,
        enable_module_logging: ValueSnapshot::Value(1),
        module_names: policy::ModuleNamesSnapshot {
            names: Vec::new(),
            complete: false,
        },
    };
    let audit = policy::evaluate_powershell_logging(
        policy::PowerShellLoggingObservation { hklm, hkcu: None },
        &desired,
    );
    assert_eq!(
        codes(audit),
        [
            "PSLOG-Drift",
            "PSLOG-EvidenceIncomplete",
            "PSLOG-ConfigTranscriptDirectoryIgnored"
        ]
    );
}

#[test]
fn firewall_logging_off_unreadable_and_overridden_are_findings() {
    let desired =
        policy::resolve_firewall_logging_desired_state(&parsed(json!({}))).expect("defaults");
    let compliant = policy::FirewallProfileObservation {
        log_dropped_packets: FirewallEvidence::Present(true),
        log_successful_connections: FirewallEvidence::Present(false),
        log_file_path: FirewallEvidence::Present(desired.log_file_path.clone()),
        log_max_size_kilobytes: FirewallEvidence::Present(20_480),
    };
    let mut observation = policy::FirewallObservation {
        profiles: policy::fixed_profiles()
            .map(|name| (name, compliant.clone()))
            .into(),
        local_policy_modify_state: policy::FirewallPolicyModifyState::LocalPolicyWritable,
    };
    assert!(
        codes(policy::evaluate_firewall_logging(
            observation.clone(),
            &desired
        ))
        .is_empty()
    );
    let public = observation
        .profiles
        .get_mut(&policy::FirewallProfile::Public)
        .expect("public");
    public.log_dropped_packets = FirewallEvidence::Present(false);
    public.log_max_size_kilobytes = FirewallEvidence::AccessDenied;
    observation.local_policy_modify_state = policy::FirewallPolicyModifyState::GroupPolicyOverride;
    assert_eq!(
        codes(policy::evaluate_firewall_logging(observation, &desired)),
        [
            "FW-PolicyOverride",
            "FWLOG-Drift",
            "FWLOG-EvidenceIncomplete"
        ]
    );
}

#[test]
fn a_disabled_or_unreadable_firewall_profile_is_a_finding() {
    let profile = policy::FirewallBaselineProfileObservation {
        enabled: FirewallEvidence::Present(true),
        default_inbound_action: FirewallEvidence::Present(policy::FirewallDefaultAction::Block),
        default_outbound_action: FirewallEvidence::Present(policy::FirewallDefaultAction::Allow),
        notify_on_listen: FirewallEvidence::Present(false),
    };
    let mut public = profile.clone();
    public.enabled = FirewallEvidence::Present(false);
    public.notify_on_listen = FirewallEvidence::Unavailable;
    let audit = policy::evaluate_firewall_baseline(
        policy::FirewallBaselineObservation {
            profiles: policy::FirewallBaselineProfileObservations {
                domain: profile.clone(),
                private: profile,
                public,
            },
            local_policy_modify_state: policy::FirewallPolicyModifyState::LocalPolicyWritable,
        },
        &parsed(json!({})),
    );
    assert_eq!(
        audit.drift[0].fields,
        [policy::FirewallBaselineField::Enabled]
    );
    assert_eq!(codes(audit), ["FW-ProfileDrift", "FW-EvidenceIncomplete"]);
}
