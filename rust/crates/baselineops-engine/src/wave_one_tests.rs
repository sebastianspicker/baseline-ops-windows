use super::*;
use baselineops_capabilities::lookup;
use baselineops_windows::DomainRole;

fn defender_fixture() -> DefenderHealthObservation {
    DefenderHealthObservation {
        provider: "fixture".into(),
        provider_error: None,
        service_running: true,
        service_state: 4,
        process_id: 1,
        win32_exit_code: 0,
        antivirus_enabled: Some(true),
        antispyware_enabled: Some(true),
        behavior_monitor_enabled: Some(true),
        real_time_protection_enabled: Some(true),
        signatures_out_of_date: Some(false),
        antivirus_signature_age_days: Some(1),
        quick_scan_age_days: Some(1),
        full_scan_age_days: Some(1),
        tamper_protected: Some(true),
        reboot_required: Some(false),
    }
}

#[test]
fn defender_fixture_is_healthy_only_with_complete_evidence() {
    let audit = evaluate_defender(
        &defender_fixture(),
        DefenderParameters::default().effective().expect("defaults"),
    );
    assert!(audit.healthy);
    let mut incomplete = defender_fixture();
    incomplete.real_time_protection_enabled = None;
    let audit = evaluate_defender(
        &incomplete,
        DefenderParameters::default().effective().expect("defaults"),
    );
    assert!(!audit.healthy);
    assert!(
        audit
            .findings
            .iter()
            .any(|finding| finding.code == "DEF-EvidenceMissing")
    );
}

#[test]
fn every_missing_defender_value_is_unhealthy() {
    let clear: [fn(&mut DefenderHealthObservation); 10] = [
        |value| value.antivirus_enabled = None,
        |value| value.antispyware_enabled = None,
        |value| value.behavior_monitor_enabled = None,
        |value| value.real_time_protection_enabled = None,
        |value| value.signatures_out_of_date = None,
        |value| value.antivirus_signature_age_days = None,
        |value| value.quick_scan_age_days = None,
        |value| value.full_scan_age_days = None,
        |value| value.tamper_protected = None,
        |value| value.reboot_required = None,
    ];
    for (index, clear) in clear.into_iter().enumerate() {
        let mut incomplete = defender_fixture();
        clear(&mut incomplete);
        let audit = evaluate_defender(
            &incomplete,
            DefenderParameters::default().effective().expect("defaults"),
        );
        assert!(!audit.healthy, "field {index}");
    }
}

#[test]
fn request_parameters_override_nested_config() {
    let parameters: DefenderParameters = parse_parameters(
        &serde_json::json!({
            "warn_signature_age_days": 4,
            "config": { "warn_signature_age_days": 8, "warn_quick_scan_age_days": 9 }
        }),
        "Defender",
    )
    .expect("typed parameters");
    let effective = parameters.effective().expect("effective parameters");
    assert_eq!(effective.signature, 4);
    assert_eq!(effective.quick_scan, 9);
    let serialized = serde_json::to_value(&effective).expect("serialized parameters");
    assert_eq!(serialized["warn_signature_age_days"], 4);
    assert_eq!(serialized["warn_quick_scan_age_days"], 9);
}

#[test]
fn executor_rejects_unknown_parameters_before_platform_access() {
    let descriptor = lookup("v3.identity.join").expect("descriptor");
    let outcome = WaveOneWindowsExecutor.execute(
        descriptor,
        CapabilityRequest {
            operation: Operation::Audit,
            parameters: &serde_json::json!({ "raw_command": "forbidden" }),
        },
    );
    assert!(matches!(outcome, CapabilityOutcome::Failed { .. }));
}

#[test]
fn expected_domain_is_evaluated_case_insensitively() {
    let observation = IdentityObservation {
        hostname: "HOST".into(),
        join_name: "Example.Test".into(),
        domain_joined: true,
        workgroup_joined: false,
        domain_role: DomainRole::MemberWorkstation,
        os_name: "Windows".into(),
        os_version: "10.0".into(),
        os_build: "26100".into(),
        windows_product: "Windows 10.0".into(),
        windows_edition: "sku-00000000".into(),
        architecture: "x86_64".into(),
        time_zone: "UTC".into(),
    };
    let audit = evaluate_identity(
        &observation,
        EffectiveIdentityConfig {
            expected_domain: Some("example.test".into()),
        },
    );
    assert!(audit.healthy);
}
