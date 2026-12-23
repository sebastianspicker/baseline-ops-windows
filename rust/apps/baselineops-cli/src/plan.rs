//! Worker-plan-only proposal composition. Current registry entries reject mutations.

use crate::error::CliError;
use crate::resources::SUPPORT_BUNDLE_PARSER;
use crate::{Selection, step_descriptor, unsupported_response};
use anyhow::{Context, Result, anyhow};
use baselineops_domain::{
    ExecutionIntent, ExitCode, InputIdentityV3, JsonLoadLimits, ObservedStateV3, ProfileStepV3,
    ProfileV3, SourceIdentityV3, SourceKind, ToolIdentityV3,
};
use baselineops_engine::{InstalledPackageExpectation, verify_installed_package};
use baselineops_engine::{
    NativeObservationSource, PlanBuildContext, RegistryActionDeriver, TrustedObservationSource,
    build_plan,
};
use chrono::{Duration, Utc};
use std::path::Path;

pub(crate) fn run(selection: &Selection, output: &Path) -> Result<ExitCode> {
    require_output(output)?;
    if !cfg!(windows) {
        return unsupported_response("plan", &["Windows protected worker"]);
    }
    let (profile_path, bytes, profile) = load_profile(selection)?;
    let descriptors = profile
        .steps
        .iter()
        .map(step_descriptor)
        .collect::<Result<Vec<_>>>()?;
    let context = build_context(selection, &profile_path, &bytes, &profile)?;
    persist_or_report(
        build_plan(&profile, context, &RegistryActionDeriver, Utc::now()),
        output,
        &descriptors,
    )
}

fn require_output(output: &Path) -> Result<()> {
    if output.as_os_str().is_empty() {
        return Err(CliError::rejected("plan output path is empty"));
    }
    Ok(())
}

fn load_profile(selection: &Selection) -> Result<(std::path::PathBuf, Vec<u8>, ProfileV3)> {
    let path = selection.profile.as_ref().ok_or_else(|| {
        CliError::rejected("plan requires a profile so source and input bindings can be retained")
    })?;
    let path = crate::resources::resolve_input_file(path)?;
    let bytes = baselineops_windows::read_bounded_utf8_no_follow(
        &path,
        baselineops_windows::MAX_INPUT_BYTES,
    )?
    .into_bytes();
    let profile = current_profile(&bytes)?;
    Ok((path, bytes, profile))
}

/// Loads a profile that is valid and has not expired.
pub(crate) fn current_profile(bytes: &[u8]) -> Result<ProfileV3> {
    let profile: ProfileV3 = baselineops_domain::load_json(bytes, JsonLoadLimits::default())?;
    profile.validate()?;
    profile.ensure_current(Utc::now())?;
    Ok(profile)
}

fn build_context(
    selection: &Selection,
    path: &Path,
    bytes: &[u8],
    profile: &ProfileV3,
) -> Result<PlanBuildContext> {
    let digest = baselineops_domain::Sha256Digest::of_bytes(bytes);
    let resources = crate::resources::bind_selection(selection)?;
    let observed_state = observe(profile, crate::resources::support_directory(selection))?;
    let package_digest = current_package_digest()?;
    Ok(PlanBuildContext {
        intent: ExecutionIntent::Apply,
        host: baselineops_windows::collect_host_identity()?,
        tool: ToolIdentityV3 {
            name: "baselineops".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            build_digest: Some(package_digest),
        },
        package_digest,
        source: SourceIdentityV3 {
            kind: SourceKind::LocalFile,
            locator: path.display().to_string(),
            digest,
        },
        input: InputIdentityV3::from_resources(digest, u64::try_from(bytes.len())?, &resources)?,
        resources,
        observed_state,
        lifetime: Duration::minutes(5),
    })
}

fn current_package_digest() -> Result<baselineops_domain::Sha256Digest> {
    installed_package_digest(&std::env::current_exe()?)
}

fn persist_or_report(
    plan: Result<baselineops_engine::WorkerPlan, baselineops_engine::PlanningError>,
    output: &Path,
    descriptors: &[&'static baselineops_capabilities::CapabilityDescriptor],
) -> Result<ExitCode> {
    match plan {
        Ok(worker_plan) => {
            let body = serde_json::to_vec_pretty(worker_plan.proposal())?;
            baselineops_windows::atomic_write(output, &body)?;
            crate::print_json(
                &serde_json::json!({"status":"proposed","digest":worker_plan.digest().to_hex(),"plan":worker_plan.proposal()}),
            )?;
            Ok(ExitCode::Completed)
        }
        Err(baselineops_engine::PlanningError::Derivation(_)) => unsupported_response(
            "plan",
            &descriptors
                .iter()
                .map(|descriptor| descriptor.id)
                .collect::<Vec<_>>(),
        ),
        Err(error) => Err(error.into()),
    }
}

fn installed_package_digest(executable: &Path) -> Result<baselineops_domain::Sha256Digest> {
    let bin = executable
        .parent()
        .context("CLI executable has no package bin directory")?;
    let root = bin
        .parent()
        .context("CLI executable has no installation root")?;
    let signer = crate::release_signer_identity()?;
    let installation = baselineops_windows::verify_protected_install(
        &baselineops_windows::InstallationTrustPolicy {
            root: root.to_path_buf(),
            publisher_subject: signer.subject.clone(),
            publisher_spki_sha256: signer.spki_sha256.clone(),
            validate_ancestors: true,
        },
        executable,
    )?;
    Ok(verify_installed_package(
        installation.root(),
        InstalledPackageExpectation {
            product: "BaselineOps for Windows",
            package_version: env!("CARGO_PKG_VERSION"),
            target: "x86_64-pc-windows-msvc",
            signer_subject: &signer.subject,
        },
        &crate::PlatformDetachedSignatureVerifier::new(&signer),
        &crate::PlatformSignatureVerifier::new(&signer),
    )?
    .binding_digest())
}

/// Observes with the operator-bound support directory, which a profile may not name.
struct BoundObservationSource<'a> {
    support_dir: Option<&'a Path>,
}

impl TrustedObservationSource for BoundObservationSource<'_> {
    fn observe(&self, step: &ProfileStepV3) -> Result<serde_json::Value, String> {
        NativeObservationSource.observe(&bound_step(step, self.support_dir))
    }
}

fn bound_step(step: &ProfileStepV3, support_dir: Option<&Path>) -> ProfileStepV3 {
    let mut bound = step.clone();
    if let Some(path) = support_dir
        && step.capability_id.as_str() == SUPPORT_BUNDLE_PARSER
    {
        bound
            .parameters
            .insert("support_dir".into(), serde_json::json!(path));
    }
    bound
}

fn observe(profile: &ProfileV3, support_dir: Option<&Path>) -> Result<ObservedStateV3> {
    let parses = profile
        .steps
        .iter()
        .any(|step| step.capability_id.as_str() == SUPPORT_BUNDLE_PARSER);
    if parses && support_dir.is_none() {
        return Err(CliError::rejected(
            "v3.support-bundle.parse requires --resource support_bundle=DIR",
        ));
    }
    baselineops_engine::reobserve_profile(
        profile,
        &BoundObservationSource { support_dir },
        Utc::now(),
    )
    .map_err(|error| anyhow!(error))
}
