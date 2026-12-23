use chrono::{DateTime, Utc};

use super::validation;
use crate::{DomainResult, ProfileStepV3, ProfileV3};

/// A profile must not choose what gets read; refused before any file access.
pub(super) fn refuse_paths(step: &ProfileStepV3) -> DomainResult<()> {
    if step.parameters.contains_key("support_dir") {
        return validation(
            "profiles may not choose a support directory (support_dir); bind it with --resource support_bundle=DIR",
        );
    }
    Ok(())
}

impl ProfileV3 {
    /// Refuses a profile that has expired at `now`.
    ///
    /// # Errors
    ///
    /// Returns an error when the profile has an expiry that is not in the future.
    pub fn ensure_current(&self, now: DateTime<Utc>) -> DomainResult<()> {
        if self.expires_at.is_some_and(|expiry| expiry <= now) {
            return validation("profile is expired and cannot be audited or reviewed");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_locator_may_not_name_a_drive_or_a_stream() {
        for locator in [r"C:\x", "C:x", "report.json:stream"] {
            assert!(
                super::super::validate_relative_locator(locator).is_err(),
                "{locator}"
            );
        }
        super::super::validate_relative_locator("run/report.json").expect("relative locator");
    }
}
