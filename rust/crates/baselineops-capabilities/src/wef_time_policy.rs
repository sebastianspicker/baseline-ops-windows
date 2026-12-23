//! Pure, read-only policy evaluation for Windows Time and WEF readiness.
//!
//! Acquisition belongs to the Windows crate. These evaluators intentionally
//! treat missing, denied, timed-out, truncated, and unparsed observations as
//! incomplete evidence rather than manufacturing a healthy result.

use crate::PolicyFinding;
use baselineops_domain::{FindingStatus, JsonMap, Severity};
use serde::{Deserialize, Serialize};
use serde_json::json;

#[cfg(test)]
mod helpers;
mod parsers;

pub use parsers::{
    parse_w32tm_last_sync_error, parse_w32tm_leap_indicator, parse_w32tm_status, parse_wecutil_qc,
};

/// Bounded, source-independent service observation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct ServiceObservation {
    /// Fixed service name requested by the capability.
    pub name: String,
    /// Current SCM state when it could be read.
    pub state: ServiceState,
    /// Configured SCM start mode when it could be read.
    pub start_mode: ServiceStartMode,
}

/// Current Service Control Manager state.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ServiceState {
    /// The service is running.
    Running,
    /// The service exists but is not running.
    Stopped,
    /// A valid SCM state that is neither running nor stopped.
    Other(u32),
}

/// Service Control Manager start mode.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ServiceStartMode {
    /// Automatic service start.
    Automatic,
    /// Automatic delayed service start.
    AutomaticDelayed,
    /// Demand/manual service start.
    Manual,
    /// Disabled service start.
    Disabled,
    /// An unexpected SCM start type.
    Other(u32),
}

/// Observation completeness shared by native registry and command reads.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(
    tag = "status",
    content = "value",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum Observation<T> {
    /// A complete, typed observation.
    Present(T),
    /// The service, key, executable, or value is absent.
    Missing,
    /// The OS denied the minimum read access.
    AccessDenied,
    /// The native observation timed out before completion.
    TimedOut,
    /// Output exceeded the configured retention limit.
    Truncated,
    /// The command ran but returned a non-zero status.
    Failed {
        /// Native process exit code.
        exit_code: i32,
    },
    /// The observation was deliberately skipped by a read-only policy.
    NotRun,
    /// The output was complete but did not match supported localized labels.
    Unparsed,
}

/// Strict policy for capability 34. No mutation flags are accepted.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, rename_all = "snake_case", deny_unknown_fields)]
pub struct TimeSyncPolicy {
    /// Warning boundary for absolute root dispersion in milliseconds.
    pub root_dispersion_warn_ms: u32,
    /// Warning boundary for absolute phase offset in milliseconds.
    pub phase_offset_warn_ms: u32,
    /// Permit bounded `w32tm` observations when the service is stopped.
    pub always_run_w32tm_even_if_service_stopped: bool,
}

impl Default for TimeSyncPolicy {
    fn default() -> Self {
        Self {
            root_dispersion_warn_ms: 5_000,
            phase_offset_warn_ms: 1_000,
            always_run_w32tm_even_if_service_stopped: false,
        }
    }
}

/// Parsed and normalized `W32Time` state before policy evaluation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct TimeSyncObservation {
    /// `w32time` service state.
    pub service: Observation<ServiceObservation>,
    /// `Type` from the `W32Time` Parameters key.
    pub time_type: Observation<String>,
    /// `NtpServer` from the `W32Time` Parameters key.
    pub ntp_server: Observation<String>,
    /// `Enabled` from the `NtpClient` provider key.
    pub ntp_client_enabled: Observation<u32>,
    /// Source parsed from `w32tm /query /source`.
    pub source: Observation<String>,
    /// Leap indicator from `w32tm /query /status`; 3 means not synchronized.
    pub leap_indicator: Observation<u32>,
    /// Code of the last synchronization error; 0 means none.
    pub last_sync_error: Observation<u32>,
    /// Root dispersion parsed from `w32tm /query /status /verbose`.
    pub root_dispersion_ms: Observation<u32>,
    /// Phase offset parsed from `w32tm /query /status /verbose`.
    pub phase_offset_ms: Observation<i32>,
}

/// Deterministic result of the `TimeSync` read-only policy.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct TimeSyncAudit {
    /// All native observations, including incomplete evidence.
    pub observation: TimeSyncObservation,
    /// Deterministic findings; no finding implies no inferred health claim.
    pub findings: Vec<PolicyFinding>,
}

/// Strict policy for capability 45. `wecutil` is optional and indicator-only.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, rename_all = "snake_case", deny_unknown_fields)]
pub struct WefReadinessPolicy {
    /// Ask for the `wecutil qc` indicator. It is never run, because quick-config
    /// reconfigures the collector service; a finding says so.
    pub include_wecutil_check: bool,
}

/// Parsed WEF client observations before evaluation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct WefReadinessObservation {
    /// `WinRM` service state and configured start mode.
    pub winrm: Observation<ServiceObservation>,
    /// String values under the fixed `SubscriptionManager` policy key.
    pub subscription_managers: Observation<Vec<String>>,
    /// Optional `wecutil qc` indicator; native acquisition leaves it `NotRun`.
    pub wecutil_qc: Observation<WecutilQc>,
}

/// Non-authoritative summary of complete `wecutil qc /q` output.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct WecutilQc {
    /// Whether non-whitespace output was observed.
    pub has_output: bool,
    /// Whether a supported localized error marker was observed.
    pub explicit_failure_marker: bool,
}

/// Deterministic result of the WEF client readiness policy.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct WefReadinessAudit {
    /// All native observations, including incomplete evidence.
    pub observation: WefReadinessObservation,
    /// Deterministic findings; collector-side `wecutil` never proves readiness.
    pub findings: Vec<PolicyFinding>,
}

/// Evaluate capability 34 without Windows I/O.
#[must_use]
pub fn evaluate_time_sync(
    observation: TimeSyncObservation,
    policy: &TimeSyncPolicy,
) -> TimeSyncAudit {
    let mut findings = Vec::new();
    evaluate_time_service(&observation.service, &mut findings);
    evaluate_time_type_and_server(
        &observation.time_type,
        &observation.ntp_server,
        &mut findings,
    );
    evaluate_ntp_client(&observation.ntp_client_enabled, &mut findings);
    evaluate_source(&mut findings, &observation.source);
    evaluate_sync_state(&observation, &mut findings);
    evaluate_root_dispersion(
        &mut findings,
        &observation.root_dispersion_ms,
        policy.root_dispersion_warn_ms,
    );
    evaluate_phase_offset(
        &observation.phase_offset_ms,
        policy.phase_offset_warn_ms,
        &mut findings,
    );
    TimeSyncAudit {
        observation,
        findings,
    }
}

fn evaluate_time_service(
    service: &Observation<ServiceObservation>,
    findings: &mut Vec<PolicyFinding>,
) {
    evaluate_observed(
        service,
        findings,
        "TIME-ServiceIncomplete",
        Severity::High,
        |service| {
            (service.state != ServiceState::Running).then(|| {
                (
                    "TIME-ServiceNotRunning",
                    FindingStatus::Fail,
                    Severity::High,
                    format!("{} service is not running.", service.name),
                )
            })
        },
    );
}

fn evaluate_time_type_and_server(
    time_type: &Observation<String>,
    ntp_server: &Observation<String>,
    findings: &mut Vec<PolicyFinding>,
) {
    evaluate_observed(
        time_type,
        findings,
        "TIME-TypeIncomplete",
        Severity::Medium,
        |value| {
            value.eq_ignore_ascii_case("NoSync").then(|| {
                (
                    "TIME-TypeNoSync",
                    FindingStatus::Fail,
                    Severity::High,
                    "Registry Type=NoSync: time service will not synchronize.".into(),
                )
            })
        },
    );
    evaluate_ntp_server(time_type, ntp_server, findings);
}

fn evaluate_ntp_server(
    time_type: &Observation<String>,
    ntp_server: &Observation<String>,
    findings: &mut Vec<PolicyFinding>,
) {
    if matches!(time_type, Observation::Present(value) if value.eq_ignore_ascii_case("NTP"))
        && matches!(ntp_server, Observation::Present(value) if value.trim().is_empty())
    {
        finding(
            findings,
            "TIME-NtpServerMissing",
            FindingStatus::Fail,
            Severity::High,
            "Registry Type=NTP has no NtpServer.",
        );
    } else if !matches!(ntp_server, Observation::Present(_)) {
        incomplete(
            findings,
            "TIME-NtpServerIncomplete",
            ntp_server,
            Severity::Medium,
        );
    }
}

fn evaluate_ntp_client(enabled: &Observation<u32>, findings: &mut Vec<PolicyFinding>) {
    evaluate_observed(
        enabled,
        findings,
        "TIME-NtpClientIncomplete",
        Severity::Medium,
        |value| {
            (*value != 1).then(|| {
                (
                    "TIME-NtpClientDisabled",
                    FindingStatus::Fail,
                    Severity::High,
                    format!("NtpClient Enabled={value}; the client is not enabled."),
                )
            })
        },
    );
}

fn evaluate_phase_offset(
    offset: &Observation<i32>,
    warning: u32,
    findings: &mut Vec<PolicyFinding>,
) {
    evaluate_observed(
        offset,
        findings,
        "TIME-PhaseOffsetIncomplete",
        Severity::Medium,
        |value| {
            (value.unsigned_abs() >= warning).then(|| {
                (
                    "TIME-PhaseOffsetHigh",
                    FindingStatus::Warning,
                    Severity::Medium,
                    format!("Phase offset {value} ms reaches the {warning} ms warning threshold."),
                )
            })
        },
    );
}

/// Evaluate capability 45 without Windows I/O.
#[must_use]
pub fn evaluate_wef_readiness(
    observation: WefReadinessObservation,
    policy: &WefReadinessPolicy,
) -> WefReadinessAudit {
    let mut findings = Vec::new();
    evaluate_winrm(&observation.winrm, &mut findings);
    evaluate_subscription_managers(&observation.subscription_managers, &mut findings);
    evaluate_wecutil(&observation.wecutil_qc, policy, &mut findings);
    WefReadinessAudit {
        observation,
        findings,
    }
}

fn evaluate_winrm(winrm: &Observation<ServiceObservation>, findings: &mut Vec<PolicyFinding>) {
    evaluate_observed(
        winrm,
        findings,
        "WEF-WinRMIncomplete",
        Severity::High,
        |service| {
            if service.state != ServiceState::Running {
                Some((
                    "WEF-WinRMNotRunning",
                    FindingStatus::Fail,
                    Severity::High,
                    "WinRM service is not running; WEF sources require WinRM/WSMan.".into(),
                ))
            } else if service.start_mode == ServiceStartMode::Disabled {
                Some((
                    "WEF-WinRMDisabled",
                    FindingStatus::Fail,
                    Severity::High,
                    "WinRM start mode is Disabled; client is not WEF-ready.".into(),
                ))
            } else {
                None
            }
        },
    );
}

fn evaluate_subscription_managers(
    managers: &Observation<Vec<String>>,
    findings: &mut Vec<PolicyFinding>,
) {
    evaluate_observed(
        managers,
        findings,
        "WEF-SubscriptionManagerIncomplete",
        Severity::Medium,
        |values| {
            values.is_empty().then(|| ("WEF-SubscriptionManagerMissing", FindingStatus::Warning, Severity::Medium, "No SubscriptionManager policy value was observed; client binding is not evidenced.".into()))
        },
    );
}

fn evaluate_wecutil(
    qc: &Observation<WecutilQc>,
    policy: &WefReadinessPolicy,
    findings: &mut Vec<PolicyFinding>,
) {
    if matches!(qc, Observation::NotRun) {
        if policy.include_wecutil_check {
            finding(
                findings,
                "WEF-WecutilQcNotRun",
                FindingStatus::Warning,
                Severity::Low,
                "wecutil qc was requested but is not run: it reconfigures the collector service, and an audit changes nothing.",
            );
        }
        return;
    }
    evaluate_observed(
        qc,
        findings,
        "WEF-WecutilQcIncomplete",
        Severity::Low,
        |result| {
            result.explicit_failure_marker.then(|| ("WEF-WecutilQcReportedFailure", FindingStatus::Warning, Severity::Low, "wecutil qc /q output contains a localized failure marker; it is not a client-health oracle.".into()))
        },
    );
}

fn evaluate_observed<T>(
    observation: &Observation<T>,
    findings: &mut Vec<PolicyFinding>,
    code: &'static str,
    severity: Severity,
    evaluate: impl FnOnce(&T) -> Option<(&'static str, FindingStatus, Severity, String)>,
) {
    match observation {
        Observation::Present(value) => {
            if let Some((code, status, severity, message)) = evaluate(value) {
                finding(findings, code, status, severity, message);
            }
        }
        other => incomplete(findings, code, other, severity),
    }
}

fn evaluate_source(findings: &mut Vec<PolicyFinding>, observation: &Observation<String>) {
    evaluate_observed(
        observation,
        findings,
        "TIME-SourceIncomplete",
        Severity::Medium,
        |source| {
            source.contains("Free-running System Clock").then(|| {
                (
                    "TIME-FreeRunning",
                    FindingStatus::Fail,
                    Severity::High,
                    format!("Time source is \"{source}\": the clock is not synchronized."),
                )
            })
        },
    );
}

fn evaluate_sync_state(observation: &TimeSyncObservation, findings: &mut Vec<PolicyFinding>) {
    evaluate_observed(
        &observation.leap_indicator,
        findings,
        "TIME-LeapIndicatorIncomplete",
        Severity::Medium,
        |indicator| {
            (*indicator == 3).then(|| {
                (
                    "TIME-LeapUnsync",
                    FindingStatus::Fail,
                    Severity::High,
                    "Leap Indicator = 3 (not synchronized).".into(),
                )
            })
        },
    );
    evaluate_observed(
        &observation.last_sync_error,
        findings,
        "TIME-LastSyncErrorIncomplete",
        Severity::Medium,
        |code| {
            (*code != 0).then(|| {
                (
                    "TIME-LastSyncError",
                    FindingStatus::Warning,
                    Severity::Medium,
                    format!("Last Sync Error is non-zero: {code}."),
                )
            })
        },
    );
}

fn evaluate_root_dispersion(
    findings: &mut Vec<PolicyFinding>,
    observation: &Observation<u32>,
    warning: u32,
) {
    match observation {
        Observation::Present(value) if *value >= warning => finding(
            findings,
            "TIME-RootDispersionHigh",
            FindingStatus::Warning,
            Severity::Medium,
            format!("Root dispersion {value} ms reaches the {warning} ms warning threshold."),
        ),
        Observation::Present(_) => {}
        other => incomplete(
            findings,
            "TIME-RootDispersionIncomplete",
            other,
            Severity::Medium,
        ),
    }
}

fn incomplete<T>(
    findings: &mut Vec<PolicyFinding>,
    code: &'static str,
    observation: &Observation<T>,
    severity: Severity,
) {
    let suffix = match observation {
        Observation::Missing => "Missing",
        Observation::AccessDenied => "AccessDenied",
        Observation::TimedOut => "TimedOut",
        Observation::Truncated => "Truncated",
        Observation::Failed { .. } => "Failed",
        Observation::NotRun => "NotRun",
        Observation::Unparsed => "Unparsed",
        Observation::Present(_) => return,
    };
    finding(
        findings,
        code,
        FindingStatus::Warning,
        severity,
        format!("{code} observation is {suffix}; health is not inferred."),
    );
}

fn finding(
    findings: &mut Vec<PolicyFinding>,
    code: &'static str,
    status: FindingStatus,
    severity: Severity,
    message: impl Into<String>,
) {
    findings.push(PolicyFinding {
        code,
        status,
        severity,
        message: message.into(),
        evidence: JsonMap::from([("code".into(), json!(code))]),
    });
}
