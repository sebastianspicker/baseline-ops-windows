use crate::error::CliError;
use anyhow::{Context, Result};
use baselineops_domain::{PlanV3, Sha256Digest, SourceKind, canonical_json_digest};

pub(super) fn load_profile_source(plan: &PlanV3) -> Result<String> {
    let canonical = canonical_source_path(plan)?;
    let source = baselineops_windows::read_bounded_utf8_no_follow(
        &canonical,
        baselineops_windows::MAX_INPUT_BYTES,
    )?;
    validate_profile_source(plan, &source)?;
    Ok(source)
}

fn canonical_source_path(plan: &PlanV3) -> Result<std::path::PathBuf> {
    if plan.source.kind != SourceKind::LocalFile {
        return Err(CliError::rejected(
            "apply accepts only a locally validated profile source",
        ));
    }
    let path = std::path::PathBuf::from(&plan.source.locator);
    if !path.is_absolute() {
        return Err(CliError::rejected(
            "profile source must use an absolute canonical path",
        ));
    }
    let parent = path
        .parent()
        .context("profile source has no parent directory")?;
    baselineops_windows::PathPolicy::new(parent)?
        .existing_file(&path)
        .map_err(Into::into)
}

fn validate_profile_source(plan: &PlanV3, source: &str) -> Result<()> {
    if Sha256Digest::of_bytes(source.as_bytes()) != plan.source.digest {
        return Err(CliError::rejected(
            "profile source digest changed since the plan was created",
        ));
    }
    let profile = crate::plan::current_profile(source.as_bytes())?;
    if canonical_json_digest(&profile)? != plan.profile_digest || profile.id != plan.profile_id {
        return Err(CliError::rejected(
            "profile source no longer matches the reviewed plan identity",
        ));
    }
    Ok(())
}
