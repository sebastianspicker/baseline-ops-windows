//! Fixed, read-only SMB encryption acquisition for capability 22.
//!
//! This adapter reads three compile-time HKLM DWORD locations through the
//! bounded private registry reader. It exposes neither registry addressing nor
//! mutation, and it never invokes PowerShell, `cmd`, or a shell.

use crate::PlatformError;
#[cfg(windows)]
use crate::policy_registry;
use baselineops_capabilities::SmbEncryptionObservation;
#[cfg(any(windows, test))]
use baselineops_capabilities::{Observation, PolicyValueSnapshot};

/// Observe the fixed local SMB server and client encryption configuration.
///
/// # Errors
///
/// Returns [`PlatformError::UnsupportedPlatform`] outside Windows. On Windows,
/// absent, denied, and malformed values are retained as typed field evidence.
pub fn audit_smb_encryption() -> Result<SmbEncryptionObservation, PlatformError> {
    #[cfg(not(windows))]
    {
        Err(PlatformError::UnsupportedPlatform)
    }
    #[cfg(windows)]
    {
        Ok(effective(
            policy_registry::read_dword(SERVER_PARAMETERS, "EncryptData"),
            policy_registry::read_dword(SERVER_PARAMETERS, "RejectUnencryptedAccess"),
            policy_registry::read_dword(CLIENT_PARAMETERS, "RequireEncryption"),
        ))
    }
}

#[cfg(windows)]
const SERVER_PARAMETERS: &str = r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters";
#[cfg(windows)]
const CLIENT_PARAMETERS: &str = r"SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters";

/// Apply the Windows defaults for values that are not set explicitly.
#[cfg(any(windows, test))]
fn effective(
    server_encrypt_data: Result<PolicyValueSnapshot, PlatformError>,
    server_reject_unencrypted_access: Result<PolicyValueSnapshot, PlatformError>,
    client_require_encryption: Result<PolicyValueSnapshot, PlatformError>,
) -> SmbEncryptionObservation {
    SmbEncryptionObservation {
        server_encrypt_data: observed(server_encrypt_data, false),
        server_reject_unencrypted_access: observed(server_reject_unencrypted_access, true),
        client_require_encryption: observed(client_require_encryption, false),
    }
}

#[cfg(any(windows, test))]
fn observed(
    result: Result<PolicyValueSnapshot, PlatformError>,
    default: bool,
) -> Observation<bool> {
    match result {
        Ok(PolicyValueSnapshot::Dword(0)) => Observation::Present(false),
        Ok(PolicyValueSnapshot::Dword(1)) => Observation::Present(true),
        Ok(PolicyValueSnapshot::Missing) => Observation::Present(default),
        Err(PlatformError::Io(error)) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            Observation::AccessDenied
        }
        Ok(PolicyValueSnapshot::Dword(_) | PolicyValueSnapshot::String(_)) | Err(_) => {
            Observation::Unparsed
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn unset_values_mean_the_windows_defaults() {
        use super::{Observation, PolicyValueSnapshot::Missing, effective};
        let observed = effective(Ok(Missing), Ok(Missing), Ok(Missing));
        assert_eq!(observed.server_encrypt_data, Observation::Present(false));
        assert_eq!(
            observed.server_reject_unencrypted_access,
            Observation::Present(true)
        );
        assert_eq!(
            observed.client_require_encryption,
            Observation::Present(false)
        );
    }

    #[test]
    fn non_windows_observation_is_explicitly_unsupported() {
        #[cfg(not(windows))]
        assert!(matches!(
            super::audit_smb_encryption(),
            Err(super::PlatformError::UnsupportedPlatform)
        ));
    }
}
