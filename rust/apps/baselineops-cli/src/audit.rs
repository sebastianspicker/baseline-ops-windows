//! Read-only native audit composition and `ResultV3` normalization.

mod record;
#[cfg(test)]
pub(crate) mod tests;

use crate::error::CliError;
use crate::resources::SUPPORT_BUNDLE_PARSER;
use crate::{Selection, resolve_selection, step_descriptor};
use anyhow::{Result, anyhow};
use baselineops_capabilities::{CapabilityDescriptor, CapabilityOutcome, Operation};
use baselineops_domain::{
    ActionId, ExitCode, PlanId, ProfileId, ProfileRun, ProfileStepV3, ProfileV3, ResultId,
    ResultV3, RunId, SchemaVersion,
};
use chrono::Utc;
use record::{Action, AuditAccumulator};
use std::{collections::BTreeMap, path::Path};

const MISSING_SUPPORT_DIR: &str =
    "v3.support-bundle.parse requires --resource support_bundle=DIR or --support-dir DIR";

pub(crate) fn run(selection: &Selection) -> Result<ExitCode> {
    let audit = prepare(selection)?;
    let host = baselineops_windows::collect_host_identity().map_err(|error| anyhow!(error))?;
    let started_at = Utc::now();
    let profile_id = audit.profile.as_ref().map(|profile| profile.id);
    let accumulated = execute(&audit, dispatch_native_audit)?;
    let result = audit_result(profile_id, host, started_at, accumulated);
    result.validate()?;
    crate::print_json(&result)?;
    Ok(result.exit_code())
}

struct PreparedAudit {
    targets: Vec<AuditTarget>,
    profile: Option<ProfileV3>,
}

struct AuditTarget {
    descriptor: &'static CapabilityDescriptor,
    parameters: serde_json::Value,
    step: Option<ProfileStepV3>,
    /// Why this target cannot run with what the command line binds.
    missing: Option<&'static str>,
}

/// Resolves the targets and checks every bound resource before anything is observed.
fn prepare(selection: &Selection) -> Result<PreparedAudit> {
    let support_dir = crate::resources::support_directory(selection);
    let audit = match &selection.profile {
        Some(path) => profile_audit(path, support_dir)?,
        None => direct_audit(selection, support_dir)?,
    };
    let bindings = crate::resources::bind_selection(selection)?;
    crate::resources::refuse_unused(
        &bindings,
        audit.targets.iter().map(|target| target.descriptor.id),
    )?;
    Ok(audit)
}

fn direct_audit(selection: &Selection, support_dir: Option<&Path>) -> Result<PreparedAudit> {
    let targets = resolve_selection(selection)?
        .into_iter()
        .map(|descriptor| audit_target(descriptor, serde_json::Map::new(), None, support_dir))
        .collect();
    Ok(PreparedAudit {
        targets,
        profile: None,
    })
}

fn profile_audit(path: &Path, support_dir: Option<&Path>) -> Result<PreparedAudit> {
    let profile: ProfileV3 =
        baselineops_domain::load_json_file(path, baselineops_domain::JsonLoadLimits::default())?;
    let validation = profile.validate()?;
    profile.ensure_current(Utc::now())?;
    let targets = validation
        .topological_order
        .as_slice()
        .iter()
        .map(|id| profile_target(&profile, *id, support_dir))
        .collect::<Result<Vec<_>>>()?;
    Ok(PreparedAudit {
        targets,
        profile: Some(profile),
    })
}

fn profile_target(
    profile: &ProfileV3,
    step_id: ActionId,
    support_dir: Option<&Path>,
) -> Result<AuditTarget> {
    let step = profile
        .steps
        .iter()
        .find(|step| step.step_id == step_id)
        .ok_or_else(|| CliError::rejected("validated profile step is unavailable"))?;
    let parameters = step.parameters.clone().into_iter().collect();
    Ok(audit_target(
        step_descriptor(step)?,
        parameters,
        Some(step.clone()),
        support_dir,
    ))
}

/// Adds the operator-bound path the parser reads; nothing else may supply it.
fn audit_target(
    descriptor: &'static CapabilityDescriptor,
    mut parameters: serde_json::Map<String, serde_json::Value>,
    step: Option<ProfileStepV3>,
    support_dir: Option<&Path>,
) -> AuditTarget {
    let mut missing = None;
    if descriptor.id == SUPPORT_BUNDLE_PARSER {
        match support_dir {
            Some(path) => {
                parameters.insert("support_dir".into(), serde_json::json!(path));
            }
            None => missing = Some(MISSING_SUPPORT_DIR),
        }
    }
    AuditTarget {
        descriptor,
        parameters: serde_json::Value::Object(parameters),
        step,
        missing,
    }
}

/// Runs the targets in order; a profile's dependencies and continuation rules apply.
fn execute(
    audit: &PreparedAudit,
    mut dispatch: impl FnMut(&'static CapabilityDescriptor, &serde_json::Value) -> CapabilityOutcome,
) -> Result<AuditAccumulator> {
    let mut run = audit.profile.as_ref().map(ProfileRun::new);
    let mut accumulated = AuditAccumulator::new(audit.targets.len());
    for target in &audit.targets {
        let action = Action::start(target.descriptor, target.step.as_ref());
        let skipped = run
            .as_ref()
            .zip(target.step.as_ref())
            .and_then(|(run, step)| run.skip_reason(step))
            .or_else(|| target.missing.map(str::to_owned));
        let status = match skipped {
            Some(reason) => accumulated.skipped(&action, &reason),
            None => {
                accumulated.outcome(&action, dispatch(target.descriptor, &target.parameters))?
            }
        };
        if let Some((run, step)) = run.as_mut().zip(target.step.as_ref()) {
            run.record(step, status);
        }
    }
    Ok(accumulated)
}

fn audit_result(
    profile_id: Option<ProfileId>,
    host: baselineops_domain::HostIdentity,
    started_at: chrono::DateTime<Utc>,
    accumulated: AuditAccumulator,
) -> ResultV3 {
    let capability_id =
        (accumulated.actions.len() == 1).then(|| accumulated.actions[0].capability.clone());
    ResultV3 {
        schema_version: SchemaVersion::V3,
        id: ResultId::new(),
        run_id: RunId::new(),
        plan_id: PlanId::new(),
        profile_id: profile_id.unwrap_or_default(),
        capability_id,
        operation: baselineops_domain::Operation::Audit,
        host,
        status: accumulated.status,
        started_at,
        completed_at: Utc::now(),
        actions: accumulated.actions,
        findings: accumulated.findings,
        summary: "standard-user native audit completed without mutation".into(),
        artifacts: Vec::new(),
        metadata: BTreeMap::new(),
    }
}

#[cfg(test)]
pub(crate) fn native_audit_supported(descriptor: &CapabilityDescriptor) -> bool {
    descriptor.operations.supports(Operation::Audit)
        && baselineops_engine::has_native_handler(descriptor)
}

fn dispatch_native_audit(
    descriptor: &'static CapabilityDescriptor,
    parameters: &serde_json::Value,
) -> CapabilityOutcome {
    baselineops_engine::dispatch_native(descriptor, Operation::Audit, parameters)
}
