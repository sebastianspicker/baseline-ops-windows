//! Typed desired-state, drift, and rollback records for PowerShell logging.
//!
//! This module deliberately has no Windows I/O. The Windows crate obtains the
//! allowlisted HKLM/HKCU snapshots and performs the narrow registry mutation;
//! the engine owns operation dispatch. HKCU is observation-only: HKLM remains
//! authoritative whenever it has a value.

use crate::local_path;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Maximum module names accepted by this capability.
pub const MAX_MODULE_NAMES: usize = 64;
/// Maximum UTF-8 bytes accepted for one policy string or transcript path.
pub const MAX_POLICY_STRING_BYTES: usize = 16 * 1024;

/// A missing registry value is distinct from a configured value.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(
    tag = "status",
    content = "value",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum ValueSnapshot<T> {
    /// The key or named value is absent.
    Missing,
    /// The named value was read with its required type.
    Value(T),
}

/// All bounded values observed from one policy hive.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct PowerShellLoggingHiveSnapshot {
    /// `Transcription\\EnableTranscripting` (spelling retained by Windows policy).
    pub enable_transcription: ValueSnapshot<u32>,
    /// `Transcription\\OutputDirectory`.
    pub transcript_output_directory: ValueSnapshot<String>,
    /// `Transcription\\EnableInvocationHeader`.
    pub enable_invocation_header: ValueSnapshot<u32>,
    /// `ScriptBlockLogging\\EnableScriptBlockLogging`.
    pub enable_script_block_logging: ValueSnapshot<u32>,
    /// `ScriptBlockLogging\\EnableScriptBlockInvocationLogging`.
    pub enable_script_block_invocation_logging: ValueSnapshot<u32>,
    /// `ModuleLogging\\EnableModuleLogging`.
    pub enable_module_logging: ValueSnapshot<u32>,
    /// The names under `ModuleLogging\\ModuleNames`.
    pub module_names: ModuleNamesSnapshot,
}

/// Module names as PowerShell reads them: the value names of the `ModuleNames` subkey. The
/// data of the values has no meaning.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct ModuleNamesSnapshot {
    /// Every value name that was read.
    pub names: Vec<String>,
    /// False means enumeration did not establish a safe replacement baseline.
    pub complete: bool,
}

impl ModuleNamesSnapshot {
    /// The complete snapshot of a missing subkey.
    #[must_use]
    pub const fn missing() -> Self {
        Self {
            names: Vec::new(),
            complete: true,
        }
    }
}

/// HKLM is always observed; HKCU appears only when explicitly requested.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct PowerShellLoggingObservation {
    /// Machine policy snapshot used for every mutation.
    pub hklm: PowerShellLoggingHiveSnapshot,
    /// Optional user policy snapshot, never changed by this capability.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hkcu: Option<PowerShellLoggingHiveSnapshot>,
}

/// Strict, partial configuration accepted from a profile's capability config.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, rename_all = "snake_case", deny_unknown_fields)]
pub struct PowerShellLoggingConfig {
    /// Default transcription enablement.
    pub enable_transcription: Option<bool>,
    /// Accepted for v2 catalogs and ignored: a configuration cannot choose the folder.
    pub transcript_output_directory: Option<String>,
    /// Default invocation-header enablement.
    pub enable_invocation_header: Option<bool>,
    /// Default script-block logging enablement.
    pub enable_script_block_logging: Option<bool>,
    /// Default script-block invocation logging enablement.
    pub enable_script_block_invocation_logging: Option<bool>,
    /// Default module logging enablement.
    pub enable_module_logging: Option<bool>,
    /// Default bounded module-name set.
    pub module_names: Option<Vec<String>>,
}

/// Strict operation parameters. Explicit values override `config`, then defaults.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, rename_all = "snake_case", deny_unknown_fields)]
pub struct PowerShellLoggingParameters {
    /// Optional bounded configuration-catalog defaults.
    pub config: Option<PowerShellLoggingConfig>,
    /// Explicit transcription enablement.
    pub enable_transcription: Option<bool>,
    /// Explicit bounded transcript output directory.
    pub transcript_output_directory: Option<String>,
    /// Explicit invocation-header enablement.
    pub enable_invocation_header: Option<bool>,
    /// Explicit script-block logging enablement.
    pub enable_script_block_logging: Option<bool>,
    /// Explicit script-block invocation logging enablement.
    pub enable_script_block_invocation_logging: Option<bool>,
    /// Explicit module logging enablement.
    pub enable_module_logging: Option<bool>,
    /// Explicit bounded module-name set.
    pub module_names: Option<Vec<String>>,
    /// Required before removing names from `ModuleNames`.
    pub replace_module_names: bool,
    /// Includes HKCU in the returned observation only.
    pub include_hkcu: bool,
}

/// Fully-resolved policy values ready for planning or application.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[allow(clippy::struct_excessive_bools)]
pub struct PowerShellLoggingDesiredState {
    /// Whether transcription is enabled.
    pub enable_transcription: bool,
    /// Bounded transcript output directory.
    pub transcript_output_directory: String,
    /// Whether invocation headers are enabled.
    pub enable_invocation_header: bool,
    /// Whether script-block logging is enabled.
    pub enable_script_block_logging: bool,
    /// Whether script-block invocation logging is enabled.
    pub enable_script_block_invocation_logging: bool,
    /// Whether module logging is enabled.
    pub enable_module_logging: bool,
    /// Bounded module-name set.
    pub module_names: Vec<String>,
    /// Whether names that are not wanted may be removed.
    pub replace_module_names: bool,
    /// The configuration named another transcript folder, which is not used.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub config_transcript_directory_ignored: bool,
}

/// One mutation to an exact allowlisted registry value.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PowerShellLoggingMutation {
    /// Set one fixed DWORD policy value.
    SetDword {
        /// Fixed field identity.
        field: PolicyField,
        /// Desired DWORD value.
        value: u32,
    },
    /// Set one fixed string policy value.
    SetString {
        /// Fixed field identity.
        field: PolicyField,
        /// Desired bounded string value.
        value: String,
    },
    /// Replace the complete set of module names.
    ReplaceModuleNames {
        /// Every value name to be present; each value holds its own name as data.
        names: Vec<String>,
    },
}

/// Field identifiers prevent raw registry paths and value names entering plans.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyField {
    /// Transcription enablement.
    EnableTranscription,
    /// Transcript output directory.
    TranscriptOutputDirectory,
    /// Invocation-header enablement.
    EnableInvocationHeader,
    /// Script-block logging enablement.
    EnableScriptBlockLogging,
    /// Script-block invocation logging enablement.
    EnableScriptBlockInvocationLogging,
    /// Module logging enablement.
    EnableModuleLogging,
}

/// A planned change contains before-state suitable for durable rollback records.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct PowerShellLoggingPlan {
    /// Observation used to derive the plan.
    pub observation: PowerShellLoggingObservation,
    /// Validated desired state.
    pub desired: PowerShellLoggingDesiredState,
    /// Finite mutations against allowlisted fields.
    pub mutations: Vec<PowerShellLoggingMutation>,
    /// A caller may retain this record; apply never rolls back automatically.
    pub rollback: PowerShellLoggingHiveSnapshot,
    /// Whether applying the mutations requires Administrator authority.
    pub requires_administrator: bool,
    /// Whether applying the mutations requires a reboot.
    pub reboot_required: bool,
    /// Whether new PowerShell sessions may be needed for policy activation.
    pub new_sessions_may_be_needed: bool,
}

/// Resolve explicit parameters over config values and fixed safe defaults.
///
/// # Errors
///
/// Returns an error for an oversized, empty, or invalid module-name set, or a
/// transcript folder outside a local drive.
pub fn resolve_desired_state(
    parameters: &PowerShellLoggingParameters,
) -> Result<PowerShellLoggingDesiredState, String> {
    let config = parameters.config.as_ref();
    let (transcript, config_transcript_directory_ignored) = transcript_directory(parameters)?;
    let modules = choose_modules(
        parameters.module_names.as_ref(),
        config.and_then(|value| value.module_names.as_ref()),
    )?;
    Ok(PowerShellLoggingDesiredState {
        enable_transcription: choose_bool(
            parameters.enable_transcription,
            config.and_then(|value| value.enable_transcription),
            true,
        ),
        transcript_output_directory: transcript,
        enable_invocation_header: choose_bool(
            parameters.enable_invocation_header,
            config.and_then(|value| value.enable_invocation_header),
            true,
        ),
        enable_script_block_logging: choose_bool(
            parameters.enable_script_block_logging,
            config.and_then(|value| value.enable_script_block_logging),
            true,
        ),
        enable_script_block_invocation_logging: choose_bool(
            parameters.enable_script_block_invocation_logging,
            config.and_then(|value| value.enable_script_block_invocation_logging),
            false,
        ),
        enable_module_logging: choose_bool(
            parameters.enable_module_logging,
            config.and_then(|value| value.enable_module_logging),
            true,
        ),
        module_names: modules,
        replace_module_names: parameters.replace_module_names,
        config_transcript_directory_ignored,
    })
}

/// The explicit folder or the fixed default, and whether a configured one was dropped.
fn transcript_directory(
    parameters: &PowerShellLoggingParameters,
) -> Result<(String, bool), String> {
    const DEFAULT: &str = r"C:\ProgramData\PowerShellTranscripts";
    let chosen = parameters.transcript_output_directory.as_deref();
    let chosen = chosen.unwrap_or(DEFAULT);
    if chosen.len() > MAX_POLICY_STRING_BYTES || !local_path::is_local_absolute(chosen) {
        return Err("transcript output directory must be a folder on a local drive".into());
    }
    let ignored = parameters
        .config
        .as_ref()
        .and_then(|config| config.transcript_output_directory.as_deref())
        .is_some_and(|configured| !local_path::same_path(configured, DEFAULT));
    Ok((chosen.to_owned(), ignored))
}

/// Build an idempotent plan from an already-observed snapshot.
///
/// Only switches that are on are managed; nothing is ever turned off.
///
/// # Errors
///
/// Rejects a module-name change unless every existing name was read.
pub fn build_plan(
    observation: PowerShellLoggingObservation,
    desired: PowerShellLoggingDesiredState,
) -> Result<PowerShellLoggingPlan, String> {
    let mut mutations = disabled_switches(&observation.hklm, &desired)
        .into_iter()
        .map(|(field, _)| PowerShellLoggingMutation::SetDword { field, value: 1 })
        .collect::<Vec<_>>();
    if transcript_differs(&observation.hklm, &desired) {
        mutations.push(PowerShellLoggingMutation::SetString {
            field: PolicyField::TranscriptOutputDirectory,
            value: desired.transcript_output_directory.clone(),
        });
    }
    if let Some(names) = module_replacement(&observation.hklm.module_names, &desired)? {
        mutations.push(PowerShellLoggingMutation::ReplaceModuleNames { names });
    }
    Ok(PowerShellLoggingPlan {
        rollback: observation.hklm.clone(),
        observation,
        desired,
        mutations,
        requires_administrator: true,
        reboot_required: false,
        new_sessions_may_be_needed: true,
    })
}

/// Managed switches that are not on yet, with their observed value.
pub(crate) fn disabled_switches(
    observed: &PowerShellLoggingHiveSnapshot,
    desired: &PowerShellLoggingDesiredState,
) -> Vec<(PolicyField, ValueSnapshot<u32>)> {
    let transcription = desired.enable_transcription;
    let script_block = desired.enable_script_block_logging;
    [
        (
            PolicyField::EnableTranscription,
            &observed.enable_transcription,
            transcription,
        ),
        (
            PolicyField::EnableInvocationHeader,
            &observed.enable_invocation_header,
            transcription && desired.enable_invocation_header,
        ),
        (
            PolicyField::EnableScriptBlockLogging,
            &observed.enable_script_block_logging,
            script_block,
        ),
        (
            PolicyField::EnableScriptBlockInvocationLogging,
            &observed.enable_script_block_invocation_logging,
            script_block && desired.enable_script_block_invocation_logging,
        ),
        (
            PolicyField::EnableModuleLogging,
            &observed.enable_module_logging,
            desired.enable_module_logging,
        ),
    ]
    .into_iter()
    .filter(|(_, before, managed)| *managed && **before != ValueSnapshot::Value(1))
    .map(|(field, before, _)| (field, before.clone()))
    .collect()
}

pub(crate) fn transcript_differs(
    observed: &PowerShellLoggingHiveSnapshot,
    desired: &PowerShellLoggingDesiredState,
) -> bool {
    let same = matches!(&observed.transcript_output_directory, ValueSnapshot::Value(path)
        if local_path::same_path(path, &desired.transcript_output_directory));
    desired.enable_transcription && !same
}

/// The names to write, or `None` when the observed ones already satisfy the policy.
///
/// Missing names are added to the existing ones; names are removed only with the flag.
pub(crate) fn module_replacement(
    observed: &ModuleNamesSnapshot,
    desired: &PowerShellLoggingDesiredState,
) -> Result<Option<Vec<String>>, String> {
    if !desired.enable_module_logging {
        return Ok(None);
    }
    let wanted = missing_names(&desired.module_names, BTreeSet::new());
    let present = folded(&observed.names);
    let stale = desired.replace_module_names && !present.is_subset(&folded(&wanted));
    let missing = uncovered_names(&wanted, present);
    if missing.is_empty() && !stale {
        return Ok(None);
    }
    if !observed.complete {
        return Err("ModuleNames cannot be changed without a complete snapshot".into());
    }
    let names = if desired.replace_module_names {
        wanted
    } else {
        [observed.names.clone(), missing].concat()
    };
    checked_names(names).map(Some)
}

fn checked_names(names: Vec<String>) -> Result<Vec<String>, String> {
    if names.is_empty() || names.len() > MAX_MODULE_NAMES {
        return Err("module_names must contain between one and 64 entries".into());
    }
    Ok(names)
}

/// Wanted names that the present ones do not cover; `*` covers every module.
fn uncovered_names(wanted: &[String], present: BTreeSet<String>) -> Vec<String> {
    if present.contains("*") {
        return Vec::new();
    }
    missing_names(wanted, present)
}

fn folded(names: &[String]) -> BTreeSet<String> {
    names.iter().map(|name| name.to_lowercase()).collect()
}

/// Wanted names absent from `seen`, each once without regard to case.
fn missing_names(wanted: &[String], mut seen: BTreeSet<String>) -> Vec<String> {
    wanted
        .iter()
        .filter(|name| seen.insert(name.to_lowercase()))
        .cloned()
        .collect()
}

fn choose_bool(explicit: Option<bool>, configured: Option<bool>, default: bool) -> bool {
    explicit.or(configured).unwrap_or(default)
}

fn choose_modules(
    explicit: Option<&Vec<String>>,
    configured: Option<&Vec<String>>,
) -> Result<Vec<String>, String> {
    explicit
        .or(configured)
        .cloned()
        .unwrap_or_else(|| vec!["*".into()])
        .into_iter()
        .map(validate_module_name)
        .collect()
}

fn validate_module_name(value: String) -> Result<String, String> {
    if value.is_empty() || value.len() > MAX_POLICY_STRING_BYTES || value.contains('\0') {
        return Err("module names must be bounded non-empty strings without NUL".into());
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn missing_hive() -> PowerShellLoggingHiveSnapshot {
        PowerShellLoggingHiveSnapshot {
            enable_transcription: ValueSnapshot::Missing,
            transcript_output_directory: ValueSnapshot::Missing,
            enable_invocation_header: ValueSnapshot::Missing,
            enable_script_block_logging: ValueSnapshot::Missing,
            enable_script_block_invocation_logging: ValueSnapshot::Missing,
            enable_module_logging: ValueSnapshot::Missing,
            module_names: ModuleNamesSnapshot::missing(),
        }
    }

    #[test]
    fn explicit_values_override_config_and_defaults() {
        let desired = resolve_desired_state(&PowerShellLoggingParameters {
            config: Some(PowerShellLoggingConfig {
                enable_transcription: Some(false),
                module_names: Some(vec!["configured".into()]),
                ..PowerShellLoggingConfig::default()
            }),
            enable_transcription: Some(true),
            module_names: Some(vec!["explicit".into()]),
            ..PowerShellLoggingParameters::default()
        })
        .expect("typed desired state");
        assert!(desired.enable_transcription);
        assert_eq!(desired.module_names, ["explicit"]);
        assert!(desired.enable_module_logging);
    }

    #[test]
    fn hklm_snapshot_drives_drift_not_optional_hkcu() {
        let desired = resolve_desired_state(&PowerShellLoggingParameters {
            replace_module_names: true,
            ..PowerShellLoggingParameters::default()
        })
        .expect("desired state");
        let plan = build_plan(
            PowerShellLoggingObservation {
                hklm: missing_hive(),
                hkcu: Some(missing_hive()),
            },
            desired,
        )
        .expect("plan");
        assert_eq!(plan.mutations.len(), 6);
        assert!(
            plan.requires_administrator && !plan.reboot_required && plan.new_sessions_may_be_needed
        );
    }

    #[test]
    fn second_plan_after_desired_snapshot_is_idempotent() {
        let desired = resolve_desired_state(&PowerShellLoggingParameters {
            replace_module_names: true,
            ..PowerShellLoggingParameters::default()
        })
        .expect("desired state");
        let hklm = PowerShellLoggingHiveSnapshot {
            enable_transcription: ValueSnapshot::Value(1),
            transcript_output_directory: ValueSnapshot::Value(
                desired.transcript_output_directory.clone(),
            ),
            enable_invocation_header: ValueSnapshot::Value(1),
            enable_script_block_logging: ValueSnapshot::Value(1),
            enable_script_block_invocation_logging: ValueSnapshot::Value(0),
            enable_module_logging: ValueSnapshot::Value(1),
            module_names: ModuleNamesSnapshot {
                names: desired.module_names.clone(),
                complete: true,
            },
        };
        let plan =
            build_plan(PowerShellLoggingObservation { hklm, hkcu: None }, desired).expect("plan");
        assert!(plan.mutations.is_empty());
    }

    #[test]
    fn module_replacement_requires_explicit_guard_and_complete_snapshot() {
        let desired =
            resolve_desired_state(&PowerShellLoggingParameters::default()).expect("desired state");
        let mut incomplete = missing_hive();
        incomplete.module_names.complete = false;
        assert!(
            build_plan(
                PowerShellLoggingObservation {
                    hklm: incomplete,
                    hkcu: None
                },
                desired
            )
            .is_err()
        );
    }

    #[test]
    fn missing_values_are_retained_for_rollback() {
        let desired = resolve_desired_state(&PowerShellLoggingParameters {
            replace_module_names: true,
            ..PowerShellLoggingParameters::default()
        })
        .expect("desired state");
        let plan = build_plan(
            PowerShellLoggingObservation {
                hklm: missing_hive(),
                hkcu: None,
            },
            desired,
        )
        .expect("plan");
        assert_eq!(plan.rollback.enable_transcription, ValueSnapshot::Missing);
        assert!(matches!(
            plan.mutations.first(),
            Some(PowerShellLoggingMutation::SetDword { .. })
        ));
    }
}
