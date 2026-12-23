//! Typed, side-effect-free policy for the support-bundle parser.
//!
//! ZIP acquisition and extraction belong to the engine. This module keeps the
//! legacy summary contract bounded and makes missing or unparsed evidence a
//! finding rather than a healthy result.

use crate::PolicyFinding;
use baselineops_domain::{FindingStatus, JsonMap, Severity};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::json;
use std::path::PathBuf;

/// Maximum UTF-8 bytes accepted for `Summary.json` or `KBStatus.json`.
pub const MAX_JSON_BYTES: u64 = 1024 * 1024;
/// Maximum strings retained from any legacy summary list.
pub const MAX_SUMMARY_ITEMS: usize = 512;
/// Fixed legacy proof names; configuration sidecars are intentionally ignored.
pub const EXPECTED_PROOFS: [&str; 5] = [
    "SysmonState.json",
    "SysmonDriftState.json",
    "SoftwareInventory.json",
    "FirewallAudit.json",
    "HardwareAudit.json",
];

/// Strict operator input for capability 10.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SupportBundleParserParameters {
    /// Local directory containing `SupportBundle-*.zip` files.
    pub support_dir: PathBuf,
}

/// One producer record. Fields that a later producer adds are ignored, wrong types are refused.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct SummaryRecord {
    /// Producer name.
    #[serde(rename = "Name")]
    pub name: Option<String>,
    /// Producer success state.
    #[serde(rename = "Ok")]
    pub ok: Option<bool>,
    /// Retained file of the step.
    #[serde(rename = "ArtifactPath")]
    pub artifact_path: Option<String>,
    /// Producer note detail.
    #[serde(rename = "Note")]
    pub note: Option<String>,
    /// Producer error detail.
    #[serde(rename = "Error")]
    pub error: Option<String>,
    /// Producer timestamp text.
    #[serde(rename = "Time")]
    pub time: Option<String>,
    /// Note of the KB step when a zero-day update is missing.
    #[serde(rename = "MissingZeroDay", skip_serializing_if = "Option::is_none")]
    pub missing_zero_day: Option<String>,
}

/// `Summary.json` as the v2 collector writes it.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct SupportBundleSummary {
    /// Legacy producer hostname.
    #[serde(rename = "Hostname")]
    pub hostname: Option<String>,
    /// Legacy producer timestamp text.
    #[serde(rename = "Time")]
    pub time: Option<String>,
    /// Legacy collecting user text.
    #[serde(rename = "User")]
    pub user: Option<String>,
    /// Best-effort legacy administrative collection marker.
    #[serde(rename = "Admin")]
    pub admin: Option<bool>,
    /// Collected event-log window in days.
    #[serde(rename = "DaysBack")]
    pub days_back: Option<i64>,
    /// Whether the Security log was requested.
    #[serde(rename = "IncludeSec")]
    pub include_security: Option<bool>,
    /// Whether Defender evidence was requested.
    #[serde(rename = "IncludeDef")]
    pub include_defender: Option<bool>,
    /// Collector configuration path.
    #[serde(rename = "ConfigPath")]
    pub config_path: Option<String>,
    /// Collector proof directory.
    #[serde(rename = "ProofDir")]
    pub proof_dir: Option<String>,
    /// Optional legacy collection reason.
    #[serde(rename = "Reason")]
    pub reason: Option<String>,
    /// Archive path, unset when the summary is packed.
    #[serde(rename = "ZipPath")]
    pub zip_path: Option<String>,
    /// Collector work directory.
    #[serde(rename = "WorkDir")]
    pub work_dir: Option<String>,
    /// Proof files this bundle is meant to hold.
    #[serde(rename = "ExpectedProofs")]
    pub expected_proofs: Option<Vec<String>>,
    /// Error messages of older producers.
    #[serde(rename = "Errors", default)]
    pub errors: Vec<String>,
    /// Notes of older producers.
    #[serde(rename = "Notes", default)]
    pub notes: Vec<String>,
    /// Output markers of older producers.
    #[serde(rename = "Outputs", default)]
    pub outputs: Vec<String>,
    /// Per-producer completion records.
    #[serde(rename = "Records", default)]
    pub records: Vec<SummaryRecord>,
}

/// KB evidence retained from `KBStatus.json`.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct KbStatus {
    /// KB feed the collector compared against.
    #[serde(rename = "CriticalFeedPath")]
    pub critical_feed_path: Option<String>,
    /// Producer timestamp text.
    #[serde(rename = "Time")]
    pub time: Option<String>,
    /// Installed KB identifiers; older bundles call the list `Installed`.
    #[serde(rename = "Installed", alias = "InstalledHotFixIDs", default)]
    pub installed: Vec<String>,
    /// Zero-day KB identifiers reported missing.
    #[serde(rename = "MissingZeroDay", default, deserialize_with = "kb_ids")]
    pub missing_zero_day: Vec<String>,
    /// Critical KB identifiers reported missing.
    #[serde(rename = "MissingCritical", default, deserialize_with = "kb_ids")]
    pub missing_critical: Vec<String>,
    /// Optional producer summary text.
    #[serde(rename = "Summary")]
    pub summary: Option<String>,
    /// How the producer collected the list.
    #[serde(rename = "MethodNote")]
    pub method_note: Option<String>,
}

/// The collector copies whole feed entries; older bundles list bare identifiers.
fn kb_ids<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Missing {
        Id(String),
        Entry {
            #[serde(rename = "KB")]
            kb: Option<String>,
        },
    }
    Ok(Vec::<Missing>::deserialize(deserializer)?
        .into_iter()
        .map(|missing| match missing {
            Missing::Id(id) => id,
            Missing::Entry { kb } => kb.unwrap_or_default(),
        })
        .collect())
}

/// A non-executable archive member retained as parser evidence.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct BundleArtifact {
    /// Fixed artifact role.
    pub kind: String,
    /// Member path relative to the freshly extracted archive root.
    pub relative_path: String,
    /// Member length when known.
    pub size_bytes: u64,
}

/// Presence state for one fixed legacy proof file.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct ProofObservation {
    /// Fixed leaf name from [`EXPECTED_PROOFS`].
    pub file_name: String,
    /// A matching archive member exists.
    pub present_by_file: bool,
    /// A matching legacy output marker exists.
    pub present_by_output: bool,
    /// Relative member path when uniquely located.
    pub relative_path: Option<String>,
}

impl ProofObservation {
    /// Whether either retained legacy evidence source establishes presence.
    #[must_use]
    pub const fn present(&self) -> bool {
        self.present_by_file || self.present_by_output
    }
}

/// Complete bounded observation produced by the engine parser.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct SupportBundleParserObservation {
    /// Canonical selected archive path.
    pub bundle_path: PathBuf,
    /// Selected archive filename.
    pub bundle_name: String,
    /// Archive size before decompression.
    pub archive_bytes: u64,
    /// Parsed root summary, never a sidecar.
    pub summary: SupportBundleSummary,
    /// Fixed proof evidence.
    pub proofs: Vec<ProofObservation>,
    /// Non-executable `.evtx` member evidence below `eventlogs/`.
    pub event_logs: Vec<BundleArtifact>,
    /// Parsed KB evidence, or `None` when it is unavailable or rejected.
    pub kb_status: Option<KbStatus>,
    /// Why a `KBStatus.json` in the archive was refused.
    pub kb_status_rejection: Option<String>,
    /// Evidence members retained without opening or executing their content.
    pub artifacts: Vec<BundleArtifact>,
}

/// Deterministic native parser output.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct SupportBundleParserAudit {
    /// Bounded source observation.
    pub observation: SupportBundleParserObservation,
    /// Findings, including every incomplete evidence condition.
    pub findings: Vec<PolicyFinding>,
}

/// Evaluates bundle evidence without filesystem, process, or archive access.
#[must_use]
pub fn evaluate_support_bundle_parser(
    observation: SupportBundleParserObservation,
) -> SupportBundleParserAudit {
    let mut findings = Vec::new();
    evaluate_summary(&observation.summary, &mut findings);
    evaluate_proofs(&observation.proofs, &mut findings);
    if observation.event_logs.is_empty() {
        findings.push(information(
            "SB-EventEvidenceMissing",
            "No event-log evidence was found in the validated archive.",
        ));
    }
    evaluate_kb_status(&observation, &mut findings);
    SupportBundleParserAudit {
        observation,
        findings,
    }
}

fn evaluate_summary(summary: &SupportBundleSummary, findings: &mut Vec<PolicyFinding>) {
    for error in summary.errors.iter().take(MAX_SUMMARY_ITEMS) {
        findings.push(finding(
            "SB-ProducerError",
            FindingStatus::Warning,
            Severity::Medium,
            "SupportBundle producer reported an error.",
            JsonMap::from([("error".into(), json!(bounded(error)))]),
        ));
    }
    for record in summary
        .records
        .iter()
        .take(MAX_SUMMARY_ITEMS)
        .filter(|record| record.ok == Some(false))
    {
        findings.push(finding(
            "SB-ProducerRecordFailed",
            FindingStatus::Warning,
            Severity::Medium,
            "SupportBundle producer record failed.",
            JsonMap::from([
                ("name".into(), json!(record.name.as_deref().map(bounded))),
                (
                    "detail".into(),
                    json!(
                        [&record.error, &record.note]
                            .into_iter()
                            .flatten()
                            .find(|text| !text.is_empty())
                            .map(|text| bounded(text))
                    ),
                ),
            ]),
        ));
    }
}

fn evaluate_proofs(proofs: &[ProofObservation], findings: &mut Vec<PolicyFinding>) {
    for proof in proofs.iter().filter(|proof| !proof.present()) {
        findings.push(finding(
            "SB-MissingProof",
            FindingStatus::Warning,
            Severity::Medium,
            "Expected support-bundle proof is absent.",
            JsonMap::from([("file_name".into(), json!(proof.file_name))]),
        ));
    }
}

fn evaluate_kb_status(
    observation: &SupportBundleParserObservation,
    findings: &mut Vec<PolicyFinding>,
) {
    if let Some(reason) = &observation.kb_status_rejection {
        findings.push(finding(
            "SB-KbEvidenceRejected",
            FindingStatus::Warning,
            Severity::Medium,
            "KB status evidence could not be read, so missing updates were not checked.",
            JsonMap::from([("reason".into(), json!(bounded(reason)))]),
        ));
        return;
    }
    match &observation.kb_status {
        None => findings.push(information(
            "SB-KbEvidenceMissing",
            "The archive holds no KB status.",
        )),
        Some(kb) => evaluate_missing_kbs(kb, findings),
    }
}

fn evaluate_missing_kbs(kb: &KbStatus, findings: &mut Vec<PolicyFinding>) {
    if !kb.missing_zero_day.is_empty() {
        findings.push(finding(
            "SB-MissingZeroDayKB",
            FindingStatus::Fail,
            Severity::High,
            "KB status reports missing zero-day updates.",
            JsonMap::from([("count".into(), json!(kb.missing_zero_day.len()))]),
        ));
    }
    if !kb.missing_critical.is_empty() {
        findings.push(finding(
            "SB-MissingCriticalKB",
            FindingStatus::Fail,
            Severity::Medium,
            "KB status reports missing critical updates.",
            JsonMap::from([("count".into(), json!(kb.missing_critical.len()))]),
        ));
    }
}

fn information(code: &'static str, message: &str) -> PolicyFinding {
    finding(
        code,
        FindingStatus::Info,
        Severity::Info,
        message,
        JsonMap::new(),
    )
}

fn finding(
    code: &'static str,
    status: FindingStatus,
    severity: Severity,
    message: &str,
    evidence: JsonMap,
) -> PolicyFinding {
    PolicyFinding {
        code,
        status,
        severity,
        message: message.into(),
        evidence,
    }
}

fn bounded(value: &str) -> String {
    value.chars().take(512).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn observation() -> SupportBundleParserObservation {
        SupportBundleParserObservation {
            bundle_path: PathBuf::from("C:/bundle.zip"),
            bundle_name: "SupportBundle-test.zip".into(),
            archive_bytes: 4,
            summary: SupportBundleSummary::default(),
            proofs: EXPECTED_PROOFS
                .into_iter()
                .map(|file_name| ProofObservation {
                    file_name: file_name.into(),
                    present_by_file: true,
                    present_by_output: false,
                    relative_path: Some(file_name.into()),
                })
                .collect(),
            event_logs: vec![BundleArtifact {
                kind: "event_log".into(),
                relative_path: "eventlogs/System.evtx".into(),
                size_bytes: 1,
            }],
            kb_status: Some(KbStatus::default()),
            kb_status_rejection: None,
            artifacts: vec![],
        }
    }

    fn codes(observation: SupportBundleParserObservation) -> Vec<(&'static str, Severity)> {
        evaluate_support_bundle_parser(observation)
            .findings
            .iter()
            .map(|finding| (finding.code, finding.severity))
            .collect()
    }

    #[test]
    fn a_missing_proof_is_a_finding() {
        let mut input = observation();
        input.proofs[0].present_by_file = false;
        input.proofs[0].relative_path = None;
        assert_eq!(codes(input), [("SB-MissingProof", Severity::Medium)]);
    }

    #[test]
    fn absent_kb_status_and_event_logs_are_information() {
        let mut input = observation();
        input.kb_status = None;
        input.event_logs.clear();
        assert_eq!(
            codes(input),
            [
                ("SB-EventEvidenceMissing", Severity::Info),
                ("SB-KbEvidenceMissing", Severity::Info),
            ]
        );
    }

    #[test]
    fn refused_kb_status_is_a_warning() {
        let mut input = observation();
        input.kb_status = None;
        input.kb_status_rejection = Some("invalid KBStatus.json".into());
        assert_eq!(codes(input), [("SB-KbEvidenceRejected", Severity::Medium)]);
    }

    #[test]
    fn unknown_fields_are_ignored_and_wrong_types_refused() {
        assert!(serde_json::from_value::<SupportBundleSummary>(json!({"Extra":true})).is_ok());
        assert!(serde_json::from_value::<SupportBundleSummary>(json!({"Admin":"yes"})).is_err());
        assert!(serde_json::from_value::<KbStatus>(json!({"MissingZeroDay":[7]})).is_err());
    }

    #[test]
    fn missing_kbs_are_read_from_feed_entries_and_bare_identifiers() {
        let kb: KbStatus = serde_json::from_value(json!({
            "InstalledHotFixIDs": ["KB1"],
            "MissingZeroDay": [{"KB": "KB2", "IsZeroDay": true}, {"Title": "no id"}],
            "MissingCritical": ["KB3"],
        }))
        .expect("status");
        assert_eq!(kb.installed, ["KB1"]);
        assert_eq!(kb.missing_zero_day, ["KB2", ""]);
        assert_eq!(kb.missing_critical, ["KB3"]);
    }
}
