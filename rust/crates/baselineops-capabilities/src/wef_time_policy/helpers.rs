use super::*;

fn running(name: &str) -> Observation<ServiceObservation> {
    Observation::Present(ServiceObservation {
        name: name.into(),
        state: ServiceState::Running,
        start_mode: ServiceStartMode::Automatic,
    })
}

#[test]
fn time_evaluator_does_not_treat_incomplete_evidence_as_healthy() {
    let audit = evaluate_time_sync(
        TimeSyncObservation {
            source: Observation::Unparsed,
            leap_indicator: Observation::Unparsed,
            last_sync_error: Observation::Unparsed,
            root_dispersion_ms: Observation::Truncated,
            phase_offset_ms: Observation::TimedOut,
            ..synchronized()
        },
        &TimeSyncPolicy::default(),
    );
    assert!(
        audit
            .findings
            .iter()
            .all(|finding| finding.status != FindingStatus::Pass)
    );
    assert!(
        audit
            .findings
            .iter()
            .any(|finding| finding.code == "TIME-RootDispersionIncomplete")
    );
}

#[test]
fn wef_service_and_policy_failures_remain_distinct() {
    let observation = WefReadinessObservation {
        winrm: Observation::Present(ServiceObservation {
            name: "WinRM".into(),
            state: ServiceState::Stopped,
            start_mode: ServiceStartMode::Disabled,
        }),
        subscription_managers: Observation::AccessDenied,
        wecutil_qc: Observation::Present(parse_wecutil_qc("Fehler: access denied")),
    };
    let audit = evaluate_wef_readiness(observation, &WefReadinessPolicy::default());
    for code in [
        "WEF-WinRMNotRunning",
        "WEF-SubscriptionManagerIncomplete",
        "WEF-WecutilQcReportedFailure",
    ] {
        assert!(audit.findings.iter().any(|finding| finding.code == code));
    }
}

#[test]
fn localized_w32tm_fixtures_parse_but_unknown_output_is_incomplete() {
    assert_eq!(
        parse_w32tm_status("Stammdispersion: 5.5s\nPhasenoffset: -0.125s\n"),
        (Observation::Present(5_500), Observation::Present(-125))
    );
    let status = "Leap Indicator: 3(not synchronized)\r\nStratum: 0\r\n\
                  Last Sync Error: 2 (No time data was available.)\r\n";
    assert_eq!(parse_w32tm_leap_indicator(status), Observation::Present(3));
    assert_eq!(parse_w32tm_last_sync_error(status), Observation::Present(2));
    assert_eq!(
        parse_w32tm_leap_indicator("Sprungindikator: 0(keine Warnung)\r\n"),
        Observation::Present(0)
    );
    assert_eq!(
        parse_w32tm_leap_indicator("irrelevant output"),
        Observation::Unparsed
    );
    assert_eq!(
        parse_w32tm_last_sync_error("irrelevant output"),
        Observation::Unparsed
    );
}

fn synchronized() -> TimeSyncObservation {
    TimeSyncObservation {
        service: running("w32time"),
        time_type: Observation::Present("NTP".into()),
        ntp_server: Observation::Present("pool.ntp.org,0x9".into()),
        ntp_client_enabled: Observation::Present(1),
        source: Observation::Present("pool.ntp.org,0x9".into()),
        leap_indicator: Observation::Present(0),
        last_sync_error: Observation::Present(0),
        root_dispersion_ms: Observation::Present(4_999),
        phase_offset_ms: Observation::Present(999),
    }
}

fn time_codes(observation: TimeSyncObservation) -> Vec<&'static str> {
    evaluate_time_sync(observation, &TimeSyncPolicy::default())
        .findings
        .iter()
        .map(|finding| finding.code)
        .collect()
}

#[test]
fn a_clock_without_synchronization_is_a_finding() {
    assert!(time_codes(synchronized()).is_empty());
    let mut observation = synchronized();
    observation.source = Observation::Present("Free-running System Clock".into());
    observation.leap_indicator = Observation::Present(3);
    observation.last_sync_error = Observation::Present(2);
    assert_eq!(
        time_codes(observation),
        ["TIME-FreeRunning", "TIME-LeapUnsync", "TIME-LastSyncError"]
    );
}

#[test]
fn the_warning_boundaries_are_inclusive() {
    let mut observation = synchronized();
    observation.root_dispersion_ms = Observation::Present(5_000);
    observation.phase_offset_ms = Observation::Present(-1_000);
    assert_eq!(
        time_codes(observation),
        ["TIME-RootDispersionHigh", "TIME-PhaseOffsetHigh"]
    );
}

#[test]
fn requested_wecutil_check_is_reported_as_not_run() {
    let observation = WefReadinessObservation {
        winrm: Observation::Missing,
        subscription_managers: Observation::Present(vec!["configured".into()]),
        wecutil_qc: Observation::NotRun,
    };
    let not_run = |include_wecutil_check| {
        evaluate_wef_readiness(
            observation.clone(),
            &WefReadinessPolicy {
                include_wecutil_check,
            },
        )
        .findings
        .iter()
        .any(|finding| finding.code == "WEF-WecutilQcNotRun")
    };
    assert!(not_run(true));
    assert!(!not_run(false));
}

#[test]
fn strict_parameters_reject_mutation_and_unknown_switches() {
    assert!(
        serde_json::from_value::<TimeSyncPolicy>(serde_json::json!({ "auto_start_service": true }))
            .is_err()
    );
    assert!(
        serde_json::from_value::<WefReadinessPolicy>(serde_json::json!({ "raw_command": "qc /q" }))
            .is_err()
    );
}
