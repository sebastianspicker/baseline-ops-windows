//! Typed Windows Firewall logging observation and drift-only planning.

use crate::PolicyFinding;
use crate::local_path;
use crate::policy_audit::{PolicyAudit, drift, unreadable};
use baselineops_domain::{FindingStatus, JsonMap, Severity};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;

/// Maximum UTF-8 length accepted for the fixed firewall log path.
pub const MAX_LOG_FILE_PATH_BYTES: usize = 1024;
/// Minimum accepted firewall log size in kibibytes.
pub const MIN_LOG_SIZE_KILOBYTES: u16 = 1;
/// Maximum accepted firewall log size in kibibytes.
pub const MAX_LOG_SIZE_KILOBYTES: u16 = 32_767;

/// One of the three built-in Windows Firewall profiles.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum FirewallProfile {
    /// Domain-authenticated networks.
    Domain,
    /// User-designated private networks.
    Private,
    /// Public or unidentified networks.
    Public,
}

/// Typed evidence for one Windows Firewall value.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(
    tag = "status",
    content = "value",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum FirewallEvidence<T> {
    /// The value was read successfully.
    Present(T),
    /// The value does not exist.
    Missing,
    /// The caller lacks read access.
    AccessDenied,
    /// The provider or property is unavailable.
    Unavailable,
    /// The provider returned an unrecognized value.
    Unparsed,
}

impl<T> FirewallEvidence<T> {
    /// Returns whether the evidence contains a successfully read value.
    #[must_use]
    pub const fn is_present(&self) -> bool {
        matches!(self, Self::Present(_))
    }
}

/// Fixed logging evidence for one built-in firewall profile.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct FirewallProfileObservation {
    /// Whether dropped packets are logged.
    pub log_dropped_packets: FirewallEvidence<bool>,
    /// Whether successful connections are logged.
    pub log_successful_connections: FirewallEvidence<bool>,
    /// Effective firewall log path.
    pub log_file_path: FirewallEvidence<String>,
    /// Effective maximum log size in kibibytes.
    pub log_max_size_kilobytes: FirewallEvidence<u16>,
}

impl FirewallProfileObservation {
    /// Returns whether all four logging values were read successfully.
    #[must_use]
    pub const fn logging_is_complete(&self) -> bool {
        self.log_dropped_packets.is_present()
            && self.log_successful_connections.is_present()
            && self.log_file_path.is_present()
            && self.log_max_size_kilobytes.is_present()
    }
}

/// Whether local Windows Firewall policy may be modified.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum FirewallPolicyModifyState {
    /// Local policy is writable.
    LocalPolicyWritable,
    /// Group Policy overrides local settings.
    GroupPolicyOverride,
    /// Local inbound changes are blocked.
    InboundBlocked,
    /// The provider returned an unknown state.
    Unknown,
}

/// Fixed logging and policy-modification observations for all profiles.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct FirewallObservation {
    /// Evidence keyed by built-in profile.
    pub profiles: BTreeMap<FirewallProfile, FirewallProfileObservation>,
    /// Effective local-policy modification state.
    pub local_policy_modify_state: FirewallPolicyModifyState,
}

impl FirewallObservation {
    /// Returns whether all profile evidence is complete and local policy is writable.
    #[must_use]
    pub fn logging_is_complete(&self) -> bool {
        self.local_policy_modify_state == FirewallPolicyModifyState::LocalPolicyWritable
            && fixed_profiles().iter().all(|profile| {
                self.profiles
                    .get(profile)
                    .is_some_and(FirewallProfileObservation::logging_is_complete)
            })
    }
}

/// Optional defaults supplied by a bounded configuration catalog.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields, rename_all = "snake_case")]
pub struct FirewallLoggingConfig {
    /// Default dropped-packet logging selection.
    pub log_dropped_packets: Option<bool>,
    /// Default successful-connection logging selection.
    pub log_successful_connections: Option<bool>,
    /// Default bounded firewall log path.
    pub log_file_path: Option<String>,
    /// Default maximum log size in kibibytes.
    pub log_max_size_kilobytes: Option<u16>,
}

/// Strict request parameters with explicit values overriding catalog defaults.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields, rename_all = "snake_case")]
pub struct FirewallLoggingParameters {
    /// Optional bounded configuration-catalog defaults.
    pub config: Option<FirewallLoggingConfig>,
    /// Explicit dropped-packet logging selection.
    pub log_dropped_packets: Option<bool>,
    /// Explicit successful-connection logging selection.
    pub log_successful_connections: Option<bool>,
    /// Explicit bounded firewall log path.
    pub log_file_path: Option<String>,
    /// Explicit maximum log size in kibibytes.
    pub log_max_size_kilobytes: Option<u16>,
}

/// Fully resolved firewall logging desired state.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct FirewallLoggingDesiredState {
    /// Whether dropped packets should be logged.
    pub log_dropped_packets: bool,
    /// Whether successful connections should be logged.
    pub log_successful_connections: bool,
    /// Desired bounded firewall log path.
    pub log_file_path: String,
    /// Desired maximum log size in kibibytes.
    pub log_max_size_kilobytes: u16,
}

/// One fixed firewall logging field that can drift.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FirewallLoggingField {
    /// Dropped-packet logging.
    LogDroppedPackets,
    /// Successful-connection logging.
    LogSuccessfulConnections,
    /// Firewall log path.
    LogFilePath,
    /// Maximum firewall log size.
    LogMaxSizeKilobytes,
}

/// Fixed logging fields that differ for one profile.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct FirewallLoggingDrift {
    /// Built-in profile containing drift.
    pub profile: FirewallProfile,
    /// Fixed fields whose observed and desired values differ.
    pub fields: Vec<FirewallLoggingField>,
}

/// Non-mutating firewall logging proposal.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct FirewallLoggingPlan {
    /// Complete observation used to derive the proposal.
    pub observation: FirewallObservation,
    /// Validated desired state.
    pub desired: FirewallLoggingDesiredState,
    /// Differences grouped by built-in profile.
    pub drift: Vec<FirewallLoggingDrift>,
    /// Whether future mutation would require Administrator authority.
    pub requires_administrator: bool,
    /// Whether this foundation exposes an Apply operation.
    pub apply_supported: bool,
    /// Declared exclusions that prevent a parity claim.
    pub exclusions: Vec<&'static str>,
}

/// Resolves strict finite configuration and fixed defaults.
///
/// # Errors
///
/// Returns an error for an invalid path or log-size bound.
pub fn resolve_firewall_logging_desired_state(
    parameters: &FirewallLoggingParameters,
) -> Result<FirewallLoggingDesiredState, String> {
    let config = parameters.config.as_ref();
    let log_file_path = choose_string(
        parameters.log_file_path.as_ref(),
        config.and_then(|value| value.log_file_path.as_ref()),
        r"%systemroot%\system32\LogFiles\Firewall\pfirewall.log",
    );
    if log_file_path.len() > MAX_LOG_FILE_PATH_BYTES
        || !local_path::is_local_log_file(&log_file_path)
    {
        return Err("log_file_path must be a file path on a local drive".into());
    }
    let log_max_size_kilobytes = parameters
        .log_max_size_kilobytes
        .or(config.and_then(|value| value.log_max_size_kilobytes))
        .unwrap_or(20_480);
    if !(MIN_LOG_SIZE_KILOBYTES..=MAX_LOG_SIZE_KILOBYTES).contains(&log_max_size_kilobytes) {
        return Err(format!(
            "log_max_size_kilobytes must be between {MIN_LOG_SIZE_KILOBYTES} and {MAX_LOG_SIZE_KILOBYTES}"
        ));
    }
    Ok(FirewallLoggingDesiredState {
        log_dropped_packets: parameters
            .log_dropped_packets
            .or(config.and_then(|value| value.log_dropped_packets))
            .unwrap_or(true),
        log_successful_connections: parameters
            .log_successful_connections
            .or(config.and_then(|value| value.log_successful_connections))
            .unwrap_or(false),
        log_file_path,
        log_max_size_kilobytes,
    })
}

/// Judges every fixed profile against the desired state.
#[must_use]
pub fn evaluate_firewall_logging(
    observation: FirewallObservation,
    desired: &FirewallLoggingDesiredState,
) -> PolicyAudit<FirewallObservation> {
    let mut findings = policy_state_finding(observation.local_policy_modify_state)
        .into_iter()
        .collect::<Vec<_>>();
    for profile in fixed_profiles() {
        match observation.profiles.get(&profile) {
            Some(current) => findings.extend(profile_findings(profile, current, desired)),
            None => findings.push(unreadable(
                "FWLOG-EvidenceIncomplete",
                format!("{profile:?} profile"),
                "not captured",
            )),
        }
    }
    PolicyAudit {
        observation,
        findings,
    }
}

fn profile_findings(
    profile: FirewallProfile,
    current: &FirewallProfileObservation,
    desired: &FirewallLoggingDesiredState,
) -> Vec<PolicyFinding> {
    logging_drift_fields(current, desired)
        .into_iter()
        .map(|field| {
            let name = format!("{profile:?} {field:?}");
            match field_evidence(field, current, desired) {
                (true, observed, wanted) => drift("FWLOG-Drift", name, observed, wanted),
                (false, observed, _) => unreadable("FWLOG-EvidenceIncomplete", name, observed),
            }
        })
        .collect()
}

/// Whether the value is known, the evidence itself, and the desired value.
fn field_evidence(
    field: FirewallLoggingField,
    current: &FirewallProfileObservation,
    desired: &FirewallLoggingDesiredState,
) -> (bool, Value, Value) {
    use FirewallLoggingField as F;
    match field {
        F::LogDroppedPackets => evidence(
            &current.log_dropped_packets,
            json!(desired.log_dropped_packets),
        ),
        F::LogSuccessfulConnections => evidence(
            &current.log_successful_connections,
            json!(desired.log_successful_connections),
        ),
        F::LogFilePath => evidence(&current.log_file_path, json!(desired.log_file_path)),
        F::LogMaxSizeKilobytes => evidence(
            &current.log_max_size_kilobytes,
            json!(desired.log_max_size_kilobytes),
        ),
    }
}

fn evidence<T: Serialize>(observed: &FirewallEvidence<T>, wanted: Value) -> (bool, Value, Value) {
    let known = matches!(
        observed,
        FirewallEvidence::Present(_) | FirewallEvidence::Missing
    );
    (known, json!(observed), wanted)
}

/// A local setting that policy overrides or blocks cannot be relied on.
pub(crate) fn policy_state_finding(state: FirewallPolicyModifyState) -> Option<PolicyFinding> {
    match state {
        FirewallPolicyModifyState::LocalPolicyWritable => None,
        FirewallPolicyModifyState::Unknown => Some(unreadable(
            "FW-PolicyStateUnknown",
            "local firewall policy state",
            state,
        )),
        FirewallPolicyModifyState::GroupPolicyOverride
        | FirewallPolicyModifyState::InboundBlocked => Some(PolicyFinding {
            code: "FW-PolicyOverride",
            status: FindingStatus::Warning,
            severity: Severity::Medium,
            message: "Local firewall settings are overridden or blocked by policy.".into(),
            evidence: JsonMap::from([("state".into(), json!(state))]),
        }),
    }
}

/// Compares fixed profiles; incomplete or overridden evidence is rejected.
///
/// # Errors
///
/// Returns an error when any evidence is incomplete or locally overridden.
pub fn build_firewall_logging_plan(
    observation: FirewallObservation,
    desired: FirewallLoggingDesiredState,
) -> Result<FirewallLoggingPlan, String> {
    if !observation.logging_is_complete() {
        return Err("firewall logging evidence is incomplete or locally overridden".into());
    }
    let drift = fixed_profiles()
        .iter()
        .filter_map(|profile| {
            let current = observation.profiles.get(profile)?;
            let fields = logging_drift_fields(current, &desired);
            (!fields.is_empty()).then_some(FirewallLoggingDrift {
                profile: *profile,
                fields,
            })
        })
        .collect();
    Ok(FirewallLoggingPlan {
        observation,
        desired,
        drift,
        requires_administrator: true,
        apply_supported: false,
        exclusions: vec![
            "firewall rule enumeration and mutation",
            "all mutation and worker actions",
            "Windows VM validation",
            "legacy-script semantic oracle",
        ],
    })
}

pub(crate) fn logging_drift_fields(
    current: &FirewallProfileObservation,
    desired: &FirewallLoggingDesiredState,
) -> Vec<FirewallLoggingField> {
    use FirewallLoggingField as F;
    let same_path = matches!(&current.log_file_path, FirewallEvidence::Present(path)
        if local_path::same_path(path, &desired.log_file_path));
    [
        (
            F::LogDroppedPackets,
            current.log_dropped_packets == FirewallEvidence::Present(desired.log_dropped_packets),
        ),
        (
            F::LogSuccessfulConnections,
            current.log_successful_connections
                == FirewallEvidence::Present(desired.log_successful_connections),
        ),
        (F::LogFilePath, same_path),
        (
            F::LogMaxSizeKilobytes,
            current.log_max_size_kilobytes
                == FirewallEvidence::Present(desired.log_max_size_kilobytes),
        ),
    ]
    .into_iter()
    .filter(|(_, compliant)| !compliant)
    .map(|(field, _)| field)
    .collect()
}

/// Returns the only Windows Firewall profiles accepted by the policy.
#[must_use]
pub const fn fixed_profiles() -> [FirewallProfile; 3] {
    [
        FirewallProfile::Domain,
        FirewallProfile::Private,
        FirewallProfile::Public,
    ]
}

fn choose_string(primary: Option<&String>, fallback: Option<&String>, default: &str) -> String {
    primary
        .or(fallback)
        .cloned()
        .unwrap_or_else(|| default.to_owned())
}
