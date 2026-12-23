//! What a failure means for the exit code, where the source error does not say it.

use anyhow::{Context, Result};
use baselineops_domain::ExitCode;
use baselineops_engine::{PackageError, PlanningError};

/// A refusal by the operator, or input the command line does not accept.
#[derive(Debug)]
pub(crate) enum CliError {
    #[cfg_attr(not(windows), allow(dead_code))]
    Cancelled(String),
    Rejected(String),
}

impl CliError {
    pub(crate) fn rejected(message: impl Into<String>) -> anyhow::Error {
        Self::Rejected(message.into()).into()
    }
}

impl std::fmt::Display for CliError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Cancelled(message) | Self::Rejected(message) => formatter.write_str(message),
        }
    }
}

impl std::error::Error for CliError {}

/// Marks an error raised once the worker may have received the approval.
#[derive(Debug)]
pub(crate) struct ApprovalConsumed;

impl std::fmt::Display for ApprovalConsumed {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(
            "execution failed after approval was sent; the host may be partly changed. Preserve any protected run and check the host manually before retrying",
        )
    }
}

/// Runs what follows the approval: none of its errors means that nothing changed.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn after_approval<T>(work: impl FnOnce() -> Result<T>) -> Result<T> {
    work().context(ApprovalConsumed)
}

pub(crate) fn classify_error(error: &anyhow::Error) -> ExitCode {
    if error.downcast_ref::<ApprovalConsumed>().is_some() {
        return ExitCode::ExecutionFailure;
    }
    match error.downcast_ref::<CliError>() {
        Some(CliError::Cancelled(_)) => ExitCode::Cancelled,
        Some(CliError::Rejected(_)) => ExitCode::Rejected,
        None => classify_source_error(error),
    }
}

fn classify_source_error(error: &anyhow::Error) -> ExitCode {
    if let Some(platform) = error.downcast_ref::<baselineops_windows::PlatformError>() {
        return classify_platform_error(platform);
    }
    let refused = error.is::<PackageError>()
        || error.is::<PlanningError>()
        || error.is::<baselineops_domain::DomainError>();
    if refused {
        ExitCode::Rejected
    } else {
        ExitCode::ExecutionFailure
    }
}

fn classify_platform_error(error: &baselineops_windows::PlatformError) -> ExitCode {
    if matches!(
        error,
        baselineops_windows::PlatformError::ElevationCancelled
    ) {
        ExitCode::Cancelled
    } else if error.is_unsupported_host() {
        ExitCode::Unsupported
    } else {
        ExitCode::Rejected
    }
}
