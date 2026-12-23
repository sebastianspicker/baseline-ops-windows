//! Effective Remote Desktop state: Group Policy values override the local ones.

use crate::PlatformError;
use baselineops_capabilities::{Observation, PolicyValueSnapshot};

#[allow(clippy::needless_pass_by_value)] // used as a `map_or_else` function
pub(super) fn dword_observation(value: PolicyValueSnapshot) -> Observation<u32> {
    match value {
        PolicyValueSnapshot::Dword(value) => Observation::Present(value),
        PolicyValueSnapshot::Missing => Observation::Missing,
        PolicyValueSnapshot::String(_) => Observation::Unparsed,
    }
}

#[allow(clippy::needless_pass_by_value)] // used as a `map_or_else` function
pub(super) fn read_failure(error: PlatformError) -> Observation<u32> {
    match error {
        PlatformError::Io(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            Observation::AccessDenied
        }
        _ => Observation::Unparsed,
    }
}

/// An absent policy value leaves the local one in force; an unreadable policy value
/// leaves the effective value unknown, so the local one is not consulted.
pub(crate) fn effective_value<T>(
    policy: Observation<T>,
    local: impl FnOnce() -> Observation<T>,
) -> Observation<T> {
    match policy {
        Observation::Missing => local(),
        other => other,
    }
}

/// Interpret `fDenyTSConnections`.
pub(super) fn rdp_enabled_from(deny: &Observation<u32>) -> Observation<bool> {
    match *deny {
        Observation::Present(0) => Observation::Present(true),
        Observation::Present(1) => Observation::Present(false),
        Observation::Missing => Observation::Missing,
        Observation::AccessDenied => Observation::AccessDenied,
        _ => Observation::Unparsed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enabled(policy: Observation<u32>, local: u32) -> Observation<bool> {
        rdp_enabled_from(&effective_value(policy, || Observation::Present(local)))
    }

    #[test]
    fn group_policy_overrides_the_local_setting() {
        assert_eq!(
            enabled(Observation::Present(0), 1),
            Observation::Present(true)
        );
        assert_eq!(
            enabled(Observation::Present(1), 0),
            Observation::Present(false)
        );
        assert_eq!(enabled(Observation::Missing, 0), Observation::Present(true));
        assert_eq!(
            enabled(Observation::AccessDenied, 1),
            Observation::AccessDenied
        );
        assert_eq!(enabled(Observation::Present(7), 0), Observation::Unparsed);
    }

    #[test]
    fn a_refused_read_is_not_an_absent_value() {
        let denied = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        assert_eq!(read_failure(denied.into()), Observation::AccessDenied);
        assert_eq!(
            dword_observation(PolicyValueSnapshot::Missing),
            Observation::Missing
        );
        assert_eq!(
            dword_observation(PolicyValueSnapshot::String("1".into())),
            Observation::Unparsed
        );
    }
}
