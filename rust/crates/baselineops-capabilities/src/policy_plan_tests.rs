//! Planning never weakens a stronger setting and leaves unmanaged settings alone.

use crate as policy;
use crate::{Observation, PolicyValueSnapshot, SecurityOptionsField, ValueSnapshot};
use serde_json::{Value, json};
use std::collections::BTreeMap;

fn parsed<T: serde::de::DeserializeOwned>(value: Value) -> T {
    serde_json::from_value(value).expect("valid fixture")
}

fn security_changes(desired: Value, values: [u32; 6]) -> Vec<SecurityOptionsField> {
    use SecurityOptionsField as F;
    let fields = [
        F::EnableLua,
        F::LmCompatibilityLevel,
        F::NoLmHash,
        F::RestrictAnonymous,
        F::RestrictAnonymousSam,
        F::LimitBlankPasswordUse,
    ];
    let values = fields
        .into_iter()
        .zip(values.map(policy::SecurityOptionEvidence::Present))
        .collect();
    policy::build_security_options_plan(
        policy::SecurityOptionsObservation { values },
        &parsed(desired),
    )
    .proposed_changes
    .into_iter()
    .map(|change| change.field)
    .collect()
}

#[test]
fn stronger_security_options_are_never_planned_down() {
    for level in [3, 4, 5] {
        assert!(security_changes(json!({}), [1, level, 1, 1, 1, 1]).is_empty());
    }
    assert!(security_changes(json!({}), [1, 3, 1, 2, 1, 1]).is_empty());
    assert!(security_changes(json!({"enable_lua":"disabled"}), [1, 3, 1, 1, 1, 1]).is_empty());
    assert_eq!(
        security_changes(json!({}), [1, 2, 1, 0, 1, 1]),
        [
            SecurityOptionsField::LmCompatibilityLevel,
            SecurityOptionsField::RestrictAnonymous
        ]
    );
    // A value outside the documented range is not "stronger".
    assert_eq!(security_changes(json!({}), [1, 9, 1, 1, 1, 1]).len(), 1);
}

#[test]
fn anonymous_sam_and_shares_restriction_is_one() {
    for name in ["no_anonymous_sam_or_shares", "no_anonymous_sam"] {
        let desired = json!({"restrict_anonymous": name});
        assert!(
            security_changes(desired, [1, 3, 1, 1, 1, 1]).is_empty(),
            "{name}"
        );
    }
}

fn hive(value: u32) -> policy::PowerShellLoggingHiveSnapshot {
    let value = ValueSnapshot::Value(value);
    policy::PowerShellLoggingHiveSnapshot {
        enable_transcription: value.clone(),
        transcript_output_directory: ValueSnapshot::Value(
            r"c:\programdata\powershelltranscripts".into(),
        ),
        enable_invocation_header: value.clone(),
        enable_script_block_logging: value.clone(),
        enable_script_block_invocation_logging: value.clone(),
        enable_module_logging: value,
        module_names: policy::ModuleNamesSnapshot {
            names: vec!["*".into()],
            complete: true,
        },
    }
}

fn powershell_plan(
    hklm: policy::PowerShellLoggingHiveSnapshot,
    parameters: Value,
) -> Result<policy::PowerShellLoggingPlan, String> {
    policy::build_powershell_logging_plan(
        policy::PowerShellLoggingObservation { hklm, hkcu: None },
        policy::resolve_powershell_logging_desired_state(&parsed(parameters))?,
    )
}

#[test]
fn a_switch_that_is_off_never_turns_a_protection_off() {
    let off = json!({
        "enable_transcription": false,
        "enable_invocation_header": false,
        "enable_script_block_logging": false,
        "enable_script_block_invocation_logging": false,
        "enable_module_logging": false,
        "module_names": ["other"],
    });
    for parameters in [json!({}), off] {
        let plan = powershell_plan(hive(1), parameters).expect("plan");
        assert!(plan.mutations.is_empty(), "{:?}", plan.mutations);
    }
}

#[test]
fn module_names_are_added_without_the_replacement_flag() {
    let replaced = |names: &[&str]| {
        [policy::PowerShellLoggingMutation::ReplaceModuleNames {
            names: names.iter().map(|name| (*name).to_owned()).collect(),
        }]
    };
    let mut fresh = hive(1);
    fresh.module_names.names.clear();
    let plan = powershell_plan(fresh, json!({})).expect("additions need no flag");
    assert_eq!(plan.mutations, replaced(&["*"]));

    let mut own = hive(1);
    own.module_names.names = vec!["Contoso.Tools".into()];
    let wanted = json!({"module_names": ["contoso.tools", "Extra"]});
    let plan = powershell_plan(own.clone(), wanted).expect("plan");
    assert_eq!(plan.mutations, replaced(&["Contoso.Tools", "Extra"]));
    // Removing an existing name needs the flag.
    let replace = json!({"module_names": ["Extra"], "replace_module_names": true});
    let plan = powershell_plan(own, replace).expect("authorized replacement");
    assert_eq!(plan.mutations, replaced(&["Extra"]));
}

#[test]
fn a_numbered_value_names_a_module_and_a_star_covers_all() {
    let mut numbered = hive(1);
    numbered.module_names.names = vec!["1".into()];
    let plan = powershell_plan(numbered, json!({})).expect("the data `*` has no meaning");
    assert_eq!(plan.mutations.len(), 1);
    let plan = powershell_plan(hive(1), json!({"module_names": ["Extra"]})).expect("covered");
    assert!(plan.mutations.is_empty(), "{:?}", plan.mutations);
}

#[test]
fn an_incomplete_name_list_is_never_rewritten() {
    let mut partial = hive(1);
    partial.module_names.names = vec!["Microsoft.PowerShell.*".into()];
    partial.module_names.complete = false;
    let present = json!({"module_names": ["microsoft.powershell.*"]});
    let plan = powershell_plan(partial.clone(), present).expect("nothing is missing");
    assert!(plan.mutations.is_empty(), "{:?}", plan.mutations);
    assert!(powershell_plan(partial, json!({"module_names": ["Extra"]})).is_err());
}

#[test]
fn log_and_transcript_paths_stay_on_a_local_drive() {
    for path in [
        r"\\host\share\fw.log",
        r"\\?\C:\fw.log",
        r"\\.\pipe\fw",
        r"..\fw.log",
        r"C:\logs\..\fw.log",
        r"C:fw.log",
        r"C:\logs\NUL",
        r"C:\logs\fw.log:stream",
        r"%TEMP%\fw.log",
        "//host/share/fw.log",
    ] {
        let firewall = parsed(json!({"config": {"log_file_path": path}}));
        assert!(
            policy::resolve_firewall_logging_desired_state(&firewall).is_err(),
            "{path}"
        );
        let transcript = parsed(json!({"transcript_output_directory": path}));
        assert!(
            policy::resolve_powershell_logging_desired_state(&transcript).is_err(),
            "{path}"
        );
    }
    let firewall = parsed(json!({"log_file_path": r"D:\Logs\fw.log"}));
    assert!(policy::resolve_firewall_logging_desired_state(&firewall).is_ok());
}

#[test]
fn a_transcript_folder_from_config_is_ignored() {
    let parameters = parsed(json!({
        "config": {"transcript_output_directory": r"\\host\share"}
    }));
    let desired = policy::resolve_powershell_logging_desired_state(&parameters).expect("ignored");
    assert_eq!(
        desired.transcript_output_directory,
        r"C:\ProgramData\PowerShellTranscripts"
    );
}

#[test]
fn firewall_log_path_is_compared_without_case() {
    let profile = policy::FirewallProfileObservation {
        log_dropped_packets: policy::FirewallEvidence::Present(true),
        log_successful_connections: policy::FirewallEvidence::Present(false),
        log_file_path: policy::FirewallEvidence::Present(
            r"%SystemRoot%\System32\LogFiles\Firewall\pfirewall.log".into(),
        ),
        log_max_size_kilobytes: policy::FirewallEvidence::Present(20_480),
    };
    let observation = policy::FirewallObservation {
        profiles: policy::fixed_profiles()
            .map(|name| (name, profile.clone()))
            .into(),
        local_policy_modify_state: policy::FirewallPolicyModifyState::LocalPolicyWritable,
    };
    let desired =
        policy::resolve_firewall_logging_desired_state(&parsed(json!({}))).expect("defaults");
    let plan = policy::build_firewall_logging_plan(observation, desired).expect("plan");
    assert!(plan.drift.is_empty(), "{:?}", plan.drift);
}

fn boot(values: &[(policy::BootSecurityField, u32)]) -> policy::BootSecurityObservation {
    policy::BootSecurityObservation {
        values: values
            .iter()
            .map(|(field, value)| {
                (
                    *field,
                    Observation::Present(PolicyValueSnapshot::Dword(*value)),
                )
            })
            .collect(),
        device_guard_runtime: Observation::Present(true),
    }
}

#[test]
fn stronger_boot_security_values_are_accepted() {
    use policy::BootSecurityField as F;
    let stronger = boot(&[
        (F::RunAsPpl, 2),
        (F::RunAsPplBoot, 2),
        (F::LsaCfgFlags, 1),
        (F::EnableVbs, 1),
        (F::PlatformSecurity, 3),
        (F::HvciEnabled, 1),
        (F::VulnerableDriverBlocklist, 2),
    ]);
    let lsass = policy::evaluate_lsass_hardening(stronger.clone(), &parsed(json!({})));
    assert!(lsass.findings.is_empty(), "{:?}", lsass.findings);
    for flags in [1, 2] {
        let desired = parsed(json!({"platform_security": 1, "lsa_cfg_flags": flags}));
        let guard = policy::evaluate_credential_guard(stronger.clone(), &desired);
        assert!(guard.findings.is_empty(), "{:?}", guard.findings);
    }
    let weak = boot(&[
        (F::EnableVbs, 1),
        (F::PlatformSecurity, 1),
        (F::LsaCfgFlags, 0),
    ]);
    let desired = parsed(json!({"platform_security": 3, "lsa_cfg_flags": 2}));
    assert_eq!(
        policy::evaluate_credential_guard(weak, &desired)
            .findings
            .len(),
        2
    );
}

fn guardrails(value: Observation<u32>) -> policy::RemoteGuardrailsObservation {
    policy::RemoteGuardrailsObservation {
        remote_surface: policy::RemoteSurfaceObservation {
            winrm_service: Observation::Missing,
            winrm_listener_configured: Observation::Missing,
            sshd_service: Observation::Missing,
            rdp_enabled: Observation::Missing,
            rdp_service: Observation::Missing,
            smb_server_service: Observation::Missing,
            tcp_listeners: Observation::Missing,
        },
        network_level_authentication: value.clone(),
        security_layer: value.clone(),
        minimum_encryption: value.clone(),
        disable_restricted_admin: value.clone(),
        disable_password_saving: value.clone(),
        allow_solicited_remote_assistance: value.clone(),
        allow_unsolicited_remote_assistance: value.clone(),
        remote_assistance_ticket_lifetime: value,
    }
}

#[test]
fn missing_remote_values_are_drift_and_only_failed_reads_block() {
    let desired = policy::RemoteGuardrailsPolicy::default();
    let plan = policy::build_remote_guardrails_plan(guardrails(Observation::Missing), &desired)
        .expect("missing is a known state");
    assert_eq!(plan.proposed_changes.len(), 9);
    for failed in [Observation::AccessDenied, Observation::Unparsed] {
        assert!(policy::build_remote_guardrails_plan(guardrails(failed), &desired).is_err());
    }
}

#[test]
fn smb_opt_in_controls_are_not_managed_by_default() {
    let observation = policy::SmbEncryptionObservation {
        server_encrypt_data: Observation::Present(false),
        server_reject_unencrypted_access: Observation::Present(false),
        client_require_encryption: Observation::Present(false),
    };
    let plan = policy::build_smb_encryption_plan(observation, &parsed(json!({}))).expect("plan");
    assert_eq!(plan.proposed_changes.len(), 1);
    let on = policy::SmbEncryptionObservation {
        server_encrypt_data: Observation::Present(true),
        server_reject_unencrypted_access: Observation::Present(true),
        client_require_encryption: Observation::Present(true),
    };
    let off = parsed(json!({"server_encrypt_data": false}));
    let plan = policy::build_smb_encryption_plan(on, &off).expect("plan");
    assert!(plan.proposed_changes.is_empty());
}

#[test]
fn office_switches_that_are_off_are_not_planned() {
    let parameters = parsed(json!({
        "office": {
            "block_macros_from_internet": false,
            "disable_trusted_locations": false,
            "protected_view": {"internet": false, "unsafe_locations": false, "outlook": false},
        },
        "edge": {"smart_screen": false, "pua": false, "sync_disabled": false},
    }));
    let desired = policy::resolve_office_browser_desired_state(&parameters).expect("desired");
    let plan = policy::build_office_browser_plan(
        policy::OfficeBrowserObservation {
            values: BTreeMap::new(),
        },
        desired,
    );
    // VBA warnings and VBOM for three applications, five other Edge settings.
    assert_eq!(plan.mutations.len(), 11);
}

#[test]
fn explicit_fields_are_merged_over_config_fields() {
    let update = parsed(json!({
        "config": {"deferrals": {"quality_days": 3}, "delivery_optimization": {"download_mode": "lan"}},
        "desired": {"deferrals": {"feature_days": 90}},
    }));
    let desired = policy::resolve_windows_update_desired_state(&update).expect("desired");
    assert_eq!(desired.deferrals.feature_days, 90);
    assert_eq!(desired.deferrals.quality_days, 3);
    assert_eq!(
        desired.delivery_optimization.download_mode,
        policy::DownloadMode::Lan
    );
    let office = parsed(json!({
        "config": {"office": {"macros_mode": "disable_all"}, "edge": {"pua": false}},
        "office": {"access_vbom": true},
        "edge": {"password_manager": true},
    }));
    let desired = policy::resolve_office_browser_desired_state(&office).expect("desired");
    assert_eq!(desired.office.macros_mode, policy::MacrosMode::DisableAll);
    assert!(desired.office.access_vbom && desired.edge.password_manager);
    assert!(!desired.edge.pua);
}
