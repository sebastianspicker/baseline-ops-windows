//! Read-only judgement of PowerShell logging machine policy.

use crate::policy_audit::{PolicyAudit, drift, unreadable};
use crate::powershell_logging_policy::{disabled_switches, module_replacement, transcript_differs};
use crate::{
    ModuleNamesSnapshot, PolicyField, PolicyFinding, PowerShellLoggingDesiredState,
    PowerShellLoggingObservation,
};
use baselineops_domain::{FindingStatus, JsonMap, Severity};

/// Judges machine policy against the managed desired settings.
#[must_use]
pub fn evaluate(
    observation: PowerShellLoggingObservation,
    desired: &PowerShellLoggingDesiredState,
) -> PolicyAudit<PowerShellLoggingObservation> {
    let hklm = &observation.hklm;
    let mut findings = disabled_switches(hklm, desired)
        .into_iter()
        .map(|(field, before)| drift("PSLOG-Drift", field, before, 1))
        .collect::<Vec<_>>();
    if transcript_differs(hklm, desired) {
        findings.push(drift(
            "PSLOG-Drift",
            PolicyField::TranscriptOutputDirectory,
            &hklm.transcript_output_directory,
            &desired.transcript_output_directory,
        ));
    }
    findings.extend(module_finding(&hklm.module_names, desired));
    if desired.config_transcript_directory_ignored {
        findings.push(ignored_directory_finding());
    }
    PolicyAudit {
        observation,
        findings,
    }
}

fn module_finding(
    observed: &ModuleNamesSnapshot,
    desired: &PowerShellLoggingDesiredState,
) -> Option<PolicyFinding> {
    if !desired.enable_module_logging {
        return None;
    }
    // A name list that cannot be built is a finding, not a compliant result.
    match module_replacement(observed, desired) {
        Ok(None) => None,
        _ if !observed.complete => Some(unreadable(
            "PSLOG-EvidenceIncomplete",
            "module_names",
            &observed.names,
        )),
        Ok(Some(_)) | Err(_) => Some(drift(
            "PSLOG-Drift",
            "module_names",
            &observed.names,
            &desired.module_names,
        )),
    }
}

fn ignored_directory_finding() -> PolicyFinding {
    PolicyFinding {
        code: "PSLOG-ConfigTranscriptDirectoryIgnored",
        status: FindingStatus::Info,
        severity: Severity::Info,
        message: "The transcript folder from the configuration is ignored; only the explicit parameter can change it.".into(),
        evidence: JsonMap::new(),
    }
}
