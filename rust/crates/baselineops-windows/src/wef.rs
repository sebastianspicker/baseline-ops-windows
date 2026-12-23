//! Read-only Windows Event Forwarding client acquisition for capability 45.

use crate::{KnownService, PlatformError, observe_service};
use baselineops_capabilities::{Observation, WefReadinessObservation};

/// Acquire fixed WEF client indicators without configuring forwarding.
///
/// `wecutil qc` is never started: quick-config reconfigures the collector service.
///
/// # Errors
///
/// Returns an error for unsupported hosts or registry failures that cannot be
/// represented as missing or access-denied observations.
pub fn audit_wef_readiness() -> Result<WefReadinessObservation, PlatformError> {
    Ok(WefReadinessObservation {
        winrm: observe_service(KnownService::WinRm)?,
        subscription_managers: platform::subscription_managers()?,
        wecutil_qc: Observation::NotRun,
    })
}

/// Split a `REG_SZ` or `REG_MULTI_SZ` value into its strings; other types hold none.
#[cfg(any(windows, test))]
fn decode_subscription_values(
    kind: u32,
    data: &[u8],
) -> Result<Option<Vec<String>>, PlatformError> {
    const REG_SZ: u32 = 1;
    const REG_MULTI_SZ: u32 = 7;
    if kind != REG_SZ && kind != REG_MULTI_SZ || !data.len().is_multiple_of(2) {
        return Ok(Some(Vec::new()));
    }
    let units = data
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect::<Vec<_>>();
    let values = units
        .split(|unit| *unit == 0)
        .filter(|item| !item.is_empty())
        .map(String::from_utf16)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| PlatformError::TrustFailure(error.to_string()))?;
    Ok(Some(values))
}

#[cfg(not(windows))]
mod platform {
    use super::{Observation, PlatformError};

    pub(super) fn subscription_managers() -> Result<Observation<Vec<String>>, PlatformError> {
        Err(PlatformError::UnsupportedPlatform)
    }
}

#[cfg(windows)]
mod platform {
    #![allow(unsafe_code, unsafe_op_in_unsafe_fn)]

    use super::{Observation, PlatformError, decode_subscription_values};
    use windows::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_ITEMS,
    };
    use windows::Win32::System::Registry::{
        HKEY, HKEY_LOCAL_MACHINE, KEY_READ, RegCloseKey, RegEnumValueW, RegOpenKeyExW,
    };
    use windows::core::{PCWSTR, PWSTR};

    const PATH: &str =
        r"SOFTWARE\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager";
    const MAX_VALUES: u32 = 128;
    const MAX_VALUE_BYTES: u32 = 64 * 1024;

    pub(super) fn subscription_managers() -> Result<Observation<Vec<String>>, PlatformError> {
        match unsafe { subscription_managers_inner() } {
            Err(PlatformError::Io(error))
                if error.kind() == std::io::ErrorKind::PermissionDenied =>
            {
                Ok(Observation::AccessDenied)
            }
            other => other,
        }
    }

    unsafe fn subscription_managers_inner() -> Result<Observation<Vec<String>>, PlatformError> {
        unsafe {
            let path = wide(PATH);
            let mut raw = HKEY::default();
            let status = RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                PCWSTR(path.as_ptr()),
                None,
                KEY_READ,
                &raw mut raw,
            );
            if status == ERROR_FILE_NOT_FOUND {
                return Ok(Observation::Missing);
            }
            if status == ERROR_ACCESS_DENIED {
                return Ok(Observation::AccessDenied);
            }
            check(status)?;
            let key = OwnedKey(raw);
            let mut values = Vec::new();
            for index in 0..=MAX_VALUES {
                match read_value(&key, index)? {
                    None => return Ok(Observation::Present(values)),
                    Some(value) => values.extend(value),
                }
            }
            Ok(Observation::Truncated)
        }
    }

    unsafe fn read_value(key: &OwnedKey, index: u32) -> Result<Option<Vec<String>>, PlatformError> {
        let mut name = vec![0_u16; 16_384];
        let mut name_len = u32::try_from(name.len() - 1).expect("name capacity fits u32");
        let mut kind = 0_u32;
        let mut data_len = MAX_VALUE_BYTES;
        let mut data = vec![0_u8; usize::try_from(data_len).unwrap_or(0)];
        let status = RegEnumValueW(
            key.0,
            index,
            Some(PWSTR(name.as_mut_ptr())),
            &raw mut name_len,
            None,
            Some(&raw mut kind),
            Some(data.as_mut_ptr()),
            Some(&raw mut data_len),
        );
        if status == ERROR_NO_MORE_ITEMS {
            return Ok(None);
        }
        if status == ERROR_ACCESS_DENIED {
            return Err(PlatformError::Io(std::io::Error::from(
                std::io::ErrorKind::PermissionDenied,
            )));
        }
        check(status)?;
        data.truncate(usize::try_from(data_len).unwrap_or(0));
        decode_subscription_values(kind, &data)
    }

    use crate::native_values::check_status as check;

    fn wide(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(std::iter::once(0)).collect()
    }
    struct OwnedKey(HKEY);
    impl Drop for OwnedKey {
        fn drop(&mut self) {
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subscription_values_decode_from_single_and_multi_strings() {
        let utf16 = |text: &str| {
            text.encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect::<Vec<_>>()
        };
        let decode = |kind, text: &str| {
            decode_subscription_values(kind, &utf16(text))
                .expect("valid UTF-16")
                .expect("values")
        };
        assert_eq!(decode(1, "Server=a\0"), ["Server=a"]);
        assert_eq!(decode(7, "a\0b\0\0"), ["a", "b"]);
        assert!(decode(4, "a\0").is_empty());
    }

    #[cfg(windows)]
    #[test]
    fn every_windows_host_has_a_winrm_service() {
        let readiness = audit_wef_readiness().expect("WEF readiness");
        assert!(matches!(readiness.winrm, Observation::Present(_)));
    }
}
