//! Pure policy for bounded, read-only installed-software inventory.

use crate::{Observation, PolicyFinding};
use baselineops_domain::{FindingStatus, JsonMap, Severity};
use serde::Serialize;
use serde_json::json;
use std::collections::BTreeSet;

/// Maximum retained uninstall entries across both registry views.
pub const MAX_SOFTWARE_RECORDS: usize = 4_096;

/// The registry view used to observe an uninstall entry.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SoftwareRegistryView {
    /// Native 64-bit HKLM uninstall view.
    Registry64,
    /// `WOW6432Node` / 32-bit HKLM uninstall view.
    Registry32,
}

/// A safe, read-only uninstall-registry record. Uninstall command strings are never retained.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct SoftwareInventoryRecord {
    /// Registry view from which the key was read.
    pub source_view: SoftwareRegistryView,
    /// Registry subkey name; this is not an executable command.
    pub key_name: String,
    /// Product display name, when the value was present and readable.
    pub display_name: Observation<String>,
    /// Product display version, when supplied.
    pub display_version: Observation<String>,
    /// Product publisher, when supplied.
    pub publisher: Observation<String>,
}

/// Bounded inventory before deterministic de-duplication.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct SoftwareInventoryObservation {
    /// Retained entries from both HKLM uninstall views.
    pub records: Vec<Observation<SoftwareInventoryRecord>>,
    /// Whether both registry-view enumerations completed within their bounds.
    pub enumeration_complete: bool,
}

/// Read-only installed-software audit result.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct SoftwareInventoryAudit {
    /// Original native observations, including missing fields and access denials.
    pub observation: SoftwareInventoryObservation,
    /// De-duplicated records retaining their source-view evidence.
    pub records: Vec<SoftwareInventoryRecord>,
    /// Typed incomplete-evidence findings. No finding is a health assertion.
    pub findings: Vec<PolicyFinding>,
}

/// Evaluate bounded uninstall observations without platform I/O.
#[must_use]
pub fn evaluate_software_inventory(
    observation: SoftwareInventoryObservation,
) -> SoftwareInventoryAudit {
    let mut findings = vec![finding(
        "INV-SoftwareCatalogNotEvaluated",
        "Installed software is not compared with an allow or deny catalog.",
    )];
    let mut seen = BTreeSet::new();
    let mut records = Vec::new();
    for record in observation.records.iter().take(MAX_SOFTWARE_RECORDS) {
        collect_record(record, &mut seen, &mut records, &mut findings);
    }
    if !observation.enumeration_complete || observation.records.len() > MAX_SOFTWARE_RECORDS {
        findings.push(finding(
            "INV-SoftwareEnumerationIncomplete",
            "Uninstall-registry enumeration did not complete within its bounded record limit.",
        ));
    }
    SoftwareInventoryAudit {
        observation,
        records,
        findings,
    }
}

fn collect_record(
    observed: &Observation<SoftwareInventoryRecord>,
    seen: &mut BTreeSet<(String, String, String)>,
    records: &mut Vec<SoftwareInventoryRecord>,
    findings: &mut Vec<PolicyFinding>,
) {
    let Observation::Present(record) = observed else {
        incomplete(
            findings,
            "INV-SoftwareRecordIncomplete",
            "software record",
            observed,
        );
        return;
    };
    // Uninstall keys without a name are normal Windows bookkeeping, not products.
    if nameless(&record.display_name) {
        return;
    }
    unreadable_value(
        findings,
        "INV-SoftwareNameIncomplete",
        "software display name",
        &record.display_name,
    );
    unreadable_value(
        findings,
        "INV-SoftwareVersionIncomplete",
        "software display version",
        &record.display_version,
    );
    unreadable_value(
        findings,
        "INV-SoftwarePublisherIncomplete",
        "software publisher",
        &record.publisher,
    );
    if seen.insert(identity(record)) {
        records.push(record.clone());
    }
}

fn nameless(name: &Observation<String>) -> bool {
    match name {
        Observation::Missing => true,
        Observation::Present(name) => name.trim().is_empty(),
        _ => false,
    }
}

/// An absent version or publisher is normal; a value that could not be read is not.
fn unreadable_value(
    findings: &mut Vec<PolicyFinding>,
    code: &'static str,
    label: &str,
    value: &Observation<String>,
) {
    if !matches!(value, Observation::Missing) {
        incomplete(findings, code, label, value);
    }
}

fn identity(record: &SoftwareInventoryRecord) -> (String, String, String) {
    fn value(field: &Observation<String>, fallback: &str) -> String {
        match field {
            Observation::Present(value) => value.trim().to_ascii_lowercase(),
            _ => fallback.to_ascii_lowercase(),
        }
    }
    (
        value(&record.display_name, &record.key_name),
        value(&record.display_version, ""),
        value(&record.publisher, ""),
    )
}

fn incomplete<T>(
    findings: &mut Vec<PolicyFinding>,
    code: &'static str,
    label: &str,
    value: &Observation<T>,
) {
    if matches!(value, Observation::Present(_)) {
        return;
    }
    findings.push(PolicyFinding {
        code,
        status: FindingStatus::Warning,
        severity: Severity::Medium,
        message: format!("{label} observation is incomplete: {}.", status(value)),
        evidence: JsonMap::from([("observation_status".into(), json!(status(value)))]),
    });
}

fn status<T>(value: &Observation<T>) -> &'static str {
    match value {
        Observation::Present(_) => "present",
        Observation::Missing => "missing",
        Observation::AccessDenied => "access_denied",
        Observation::TimedOut => "timed_out",
        Observation::Truncated => "truncated",
        Observation::Failed { .. } => "failed",
        Observation::NotRun => "not_run",
        Observation::Unparsed => "unparsed",
    }
}

fn finding(code: &'static str, message: &str) -> PolicyFinding {
    PolicyFinding {
        code,
        status: FindingStatus::Warning,
        severity: Severity::Medium,
        message: message.into(),
        evidence: JsonMap::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(view: SoftwareRegistryView) -> SoftwareInventoryRecord {
        SoftwareInventoryRecord {
            source_view: view,
            key_name: "Vendor.App".into(),
            display_name: Observation::Present("Vendor App".into()),
            display_version: Observation::Present("1.0".into()),
            publisher: Observation::Present("Vendor".into()),
        }
    }

    #[test]
    fn deduplicates_across_registry_views_without_retaining_commands() {
        let audit = evaluate_software_inventory(SoftwareInventoryObservation {
            records: vec![
                Observation::Present(record(SoftwareRegistryView::Registry64)),
                Observation::Present(record(SoftwareRegistryView::Registry32)),
            ],
            enumeration_complete: true,
        });
        assert_eq!(audit.records.len(), 1);
        assert_eq!(codes(&audit), ["INV-SoftwareCatalogNotEvaluated"]);
    }

    #[test]
    fn nameless_keys_and_absent_details_are_not_findings() {
        let mut nameless = record(SoftwareRegistryView::Registry64);
        nameless.display_name = Observation::Missing;
        let mut bare = record(SoftwareRegistryView::Registry64);
        bare.display_version = Observation::Missing;
        bare.publisher = Observation::Missing;
        let audit = evaluate_software_inventory(SoftwareInventoryObservation {
            records: vec![Observation::Present(nameless), Observation::Present(bare)],
            enumeration_complete: true,
        });
        assert_eq!(audit.records.len(), 1);
        assert_eq!(codes(&audit), ["INV-SoftwareCatalogNotEvaluated"]);
    }

    #[test]
    fn unreadable_display_name_remains_typed_incomplete_evidence() {
        let mut item = record(SoftwareRegistryView::Registry64);
        item.display_name = Observation::AccessDenied;
        let audit = evaluate_software_inventory(SoftwareInventoryObservation {
            records: vec![Observation::Present(item)],
            enumeration_complete: true,
        });
        assert_eq!(codes(&audit)[1], "INV-SoftwareNameIncomplete");
    }

    fn codes(audit: &SoftwareInventoryAudit) -> Vec<&'static str> {
        audit.findings.iter().map(|finding| finding.code).collect()
    }
}
