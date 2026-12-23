//! Tells a refusal before the approval from a failure after it.

use anyhow::{Context, Result};
use baselineops_domain::ExitCode;

/// Marks an error raised once the approval was received.
#[derive(Debug)]
struct ApprovalConsumed;

impl std::fmt::Display for ApprovalConsumed {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(
            "execution failed after approval; the host may be partly changed. Preserve any protected run and recover manually",
        )
    }
}

/// Runs what follows the approval: none of its errors means that nothing changed.
#[cfg_attr(not(windows), allow(dead_code))]
pub(super) fn after_approval<T>(work: impl FnOnce() -> Result<T>) -> Result<T> {
    work().context(ApprovalConsumed)
}

pub(super) fn failure_exit(error: &anyhow::Error) -> ExitCode {
    if error.downcast_ref::<ApprovalConsumed>().is_some() {
        ExitCode::ExecutionFailure
    } else {
        ExitCode::Rejected
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_transport_error_after_approval_is_an_execution_failure() {
        let before = anyhow::anyhow!("pipe broke");
        assert_eq!(failure_exit(&before), ExitCode::Rejected);
        let after = after_approval(|| -> Result<()> { Err(anyhow::anyhow!("pipe broke")) })
            .expect_err("transport failure");
        assert_eq!(failure_exit(&after).as_i32(), 1);
        assert!(format!("{after:#}").contains("recover manually"));
    }
}
