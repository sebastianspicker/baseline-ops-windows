//! Read-only Windows Time acquisition for capability 34.

use crate::{
    NativeArgumentRule, NativeExecutableTrust, NativeProcessPolicy, NativeProcessSpec,
    PlatformError, observe_service, run_native,
};
use baselineops_capabilities::{
    Observation, TimeSyncObservation, parse_w32tm_last_sync_error, parse_w32tm_leap_indicator,
    parse_w32tm_status,
};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::time::Duration;

/// Group Policy overrides the service's own configuration value by value.
#[cfg(any(windows, test))]
fn policy_first<T>(policy: Observation<T>, local: Observation<T>) -> Observation<T> {
    match policy {
        Observation::Missing => local,
        other => other,
    }
}

const TIMEOUT: Duration = Duration::from_secs(30);
const OUTPUT_LIMIT: usize = 256 * 1024;

/// Acquire the bounded, read-only observations used by capability 34.
///
/// `always_run_w32tm_even_if_service_stopped` only controls observation. It
/// never starts `w32time`; the legacy `AutoStartService` switch has no native
/// equivalent and is rejected by the engine parameter type.
///
/// # Errors
///
/// Returns an error for unsupported hosts, invalid bounded registry values, or
/// operating-system failures that cannot be represented as incomplete data.
pub fn audit_time_sync(
    always_run_w32tm_even_if_service_stopped: bool,
) -> Result<TimeSyncObservation, PlatformError> {
    let service = observe_service(crate::KnownService::WindowsTime)?;
    let registry = platform::registry()?;
    let should_run = always_run_w32tm_even_if_service_stopped
        || !matches!(service, Observation::Present(ref service) if service.state != baselineops_capabilities::ServiceState::Running);
    let (source, status) = if should_run {
        (
            parse_command(command(&["/query", "/source"]), source_from_output),
            command(&["/query", "/status", "/verbose"]),
        )
    } else {
        (Observation::NotRun, Observation::NotRun)
    };
    Ok(TimeSyncObservation {
        service,
        time_type: registry.time_type,
        ntp_server: registry.ntp_server,
        ntp_client_enabled: registry.ntp_client_enabled,
        source,
        leap_indicator: parse_command(status.clone(), parse_w32tm_leap_indicator),
        last_sync_error: parse_command(status.clone(), parse_w32tm_last_sync_error),
        root_dispersion_ms: parse_command(status.clone(), |text| parse_w32tm_status(text).0),
        phase_offset_ms: parse_command(status, |text| parse_w32tm_status(text).1),
    })
}

#[derive(Debug)]
struct RegistryObservation {
    time_type: Observation<String>,
    ntp_server: Observation<String>,
    ntp_client_enabled: Observation<u32>,
}

fn command(args: &[&str]) -> Observation<String> {
    let executable = match crate::trust::windows_system32_file("w32tm.exe") {
        Ok(executable) => executable,
        Err(error) => return command_error(error),
    };
    let working_directory = executable
        .parent()
        .expect("an API-resolved System32 executable has a parent")
        .to_path_buf();
    let policy = NativeProcessPolicy {
        executable,
        executable_trust: NativeExecutableTrust::WindowsSystemPublisher,
        working_directory,
        argument_patterns: vec![
            args.iter()
                .map(|arg| NativeArgumentRule::Exact((*arg).into()))
                .collect(),
        ],
        environment: BTreeMap::<OsString, OsString>::new(),
        max_timeout: TIMEOUT,
        max_output_limit: OUTPUT_LIMIT,
    };
    let spec = NativeProcessSpec {
        args: args.iter().map(|arg| (*arg).into()).collect(),
        timeout: TIMEOUT,
        output_limit: OUTPUT_LIMIT,
    };
    match run_native(&policy, &spec) {
        Ok(result) if result.exit_code == 0 => crate::oem_text::decode(&result.stdout)
            .map_or(Observation::Unparsed, Observation::Present),
        Ok(result) => Observation::Failed {
            exit_code: result.exit_code,
        },
        Err(error) => command_error(error),
    }
}

/// `w32tm /query /source` prints only the source name, without a label.
fn source_from_output(text: &str) -> Observation<String> {
    let mut lines = text.lines().map(str::trim).filter(|line| !line.is_empty());
    match (lines.next(), lines.next()) {
        // "(0x8" is an error code; a peer flag such as ",0x8" is part of the name.
        (Some(source), None) if !source.contains("(0x8") => Observation::Present(source.into()),
        _ => Observation::Unparsed,
    }
}

fn parse_command<T>(
    value: Observation<String>,
    parser: impl FnOnce(&str) -> Observation<T>,
) -> Observation<T> {
    match value {
        Observation::Present(text) => parser(&text),
        Observation::Missing => Observation::Missing,
        Observation::AccessDenied => Observation::AccessDenied,
        Observation::TimedOut => Observation::TimedOut,
        Observation::Truncated => Observation::Truncated,
        Observation::Failed { exit_code } => Observation::Failed { exit_code },
        Observation::NotRun => Observation::NotRun,
        Observation::Unparsed => Observation::Unparsed,
    }
}

fn command_error(error: PlatformError) -> Observation<String> {
    match error {
        PlatformError::ProcessTimeout { .. } => Observation::TimedOut,
        PlatformError::OutputTooLarge { .. } => Observation::Truncated,
        PlatformError::Io(error) if error.kind() == std::io::ErrorKind::NotFound => {
            Observation::Missing
        }
        PlatformError::Io(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            Observation::AccessDenied
        }
        _ => Observation::Unparsed,
    }
}

#[cfg(not(windows))]
mod platform {
    use super::{PlatformError, RegistryObservation};

    pub(super) fn registry() -> Result<RegistryObservation, PlatformError> {
        Err(PlatformError::UnsupportedPlatform)
    }
}

#[cfg(windows)]
mod platform {
    #![allow(unsafe_code, unsafe_op_in_unsafe_fn)]

    use super::{Observation, PlatformError, RegistryObservation, policy_first};
    use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND};
    use windows::Win32::System::Registry::{
        HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_DWORD, REG_SZ, REG_VALUE_TYPE, RegCloseKey,
        RegOpenKeyExW, RegQueryValueExW,
    };
    use windows::core::PCWSTR;

    const MAX_BYTES: u32 = 64 * 1024;

    const POLICY_PARAMETERS: &str = r"SOFTWARE\Policies\Microsoft\W32Time\Parameters";
    const PARAMETERS: &str = r"SYSTEM\CurrentControlSet\Services\W32Time\Parameters";
    const POLICY_NTP_CLIENT: &str = r"SOFTWARE\Policies\Microsoft\W32Time\TimeProviders\NtpClient";
    const NTP_CLIENT: &str = r"SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders\NtpClient";

    pub(super) fn registry() -> Result<RegistryObservation, PlatformError> {
        Ok(RegistryObservation {
            time_type: parameter("Type")?,
            ntp_server: parameter("NtpServer")?,
            ntp_client_enabled: policy_first(
                typed(read_dword(POLICY_NTP_CLIENT, "Enabled"))?,
                typed(read_dword(NTP_CLIENT, "Enabled"))?,
            ),
        })
    }

    fn parameter(name: &str) -> Result<Observation<String>, PlatformError> {
        Ok(policy_first(
            typed(read_string(POLICY_PARAMETERS, name))?,
            typed(read_string(PARAMETERS, name))?,
        ))
    }

    fn typed<T>(
        result: Result<Observation<T>, PlatformError>,
    ) -> Result<Observation<T>, PlatformError> {
        match result {
            Err(PlatformError::Io(error))
                if error.kind() == std::io::ErrorKind::PermissionDenied =>
            {
                Ok(Observation::AccessDenied)
            }
            other => other,
        }
    }

    unsafe fn open(path: &str) -> Result<Option<OwnedKey>, PlatformError> {
        let path = wide(path);
        let mut raw = HKEY::default();
        let status = RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(path.as_ptr()),
            None,
            KEY_READ,
            &raw mut raw,
        );
        if status == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if status == ERROR_ACCESS_DENIED {
            return Err(PlatformError::Io(std::io::Error::from(
                std::io::ErrorKind::PermissionDenied,
            )));
        }
        check(status)?;
        Ok(Some(OwnedKey(raw)))
    }

    fn read_string(path: &str, name: &str) -> Result<Observation<String>, PlatformError> {
        unsafe {
            let Some(key) = open(path)? else {
                return Ok(Observation::Missing);
            };
            let name = wide(name);
            let Some((kind, bytes)) = value(&key, &name)? else {
                return Ok(Observation::Missing);
            };
            if kind != REG_SZ || !bytes.len().is_multiple_of(2) {
                return Ok(Observation::Unparsed);
            }
            let units = bytes
                .chunks_exact(2)
                .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                .collect::<Vec<_>>();
            let end = units
                .iter()
                .position(|unit| *unit == 0)
                .unwrap_or(units.len());
            String::from_utf16(&units[..end])
                .map(Observation::Present)
                .map_err(|error| PlatformError::TrustFailure(error.to_string()))
        }
    }

    fn read_dword(path: &str, name: &str) -> Result<Observation<u32>, PlatformError> {
        unsafe {
            let Some(key) = open(path)? else {
                return Ok(Observation::Missing);
            };
            let name = wide(name);
            let Some((kind, bytes)) = value(&key, &name)? else {
                return Ok(Observation::Missing);
            };
            if kind != REG_DWORD || bytes.len() != 4 {
                return Ok(Observation::Unparsed);
            }
            Ok(Observation::Present(u32::from_le_bytes(
                bytes.try_into().expect("DWORD length checked"),
            )))
        }
    }

    unsafe fn value(
        key: &OwnedKey,
        name: &[u16],
    ) -> Result<Option<(REG_VALUE_TYPE, Vec<u8>)>, PlatformError> {
        let mut kind = REG_VALUE_TYPE::default();
        let mut size = 0_u32;
        let status = RegQueryValueExW(
            key.0,
            PCWSTR(name.as_ptr()),
            None,
            Some(&raw mut kind),
            None,
            Some(&raw mut size),
        );
        if status == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if status == ERROR_ACCESS_DENIED {
            return Err(PlatformError::Io(std::io::Error::from(
                std::io::ErrorKind::PermissionDenied,
            )));
        }
        check(status)?;
        if size > MAX_BYTES {
            return Err(PlatformError::TrustFailure(
                "time registry value exceeds the 64 KiB observation limit".into(),
            ));
        }
        let mut bytes = vec![0_u8; usize::try_from(size).unwrap_or(0)];
        let status = RegQueryValueExW(
            key.0,
            PCWSTR(name.as_ptr()),
            None,
            Some(&raw mut kind),
            Some(bytes.as_mut_ptr()),
            Some(&raw mut size),
        );
        if status == ERROR_ACCESS_DENIED {
            return Err(PlatformError::Io(std::io::Error::from(
                std::io::ErrorKind::PermissionDenied,
            )));
        }
        check(status)?;
        bytes.truncate(usize::try_from(size).unwrap_or(0));
        Ok(Some((kind, bytes)))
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
    fn group_policy_time_values_override_local_ones() {
        let local = || Observation::Present("NT5DS");
        assert_eq!(
            policy_first(Observation::Present("NoSync"), local()),
            Observation::Present("NoSync")
        );
        assert_eq!(policy_first(Observation::Missing, local()), local());
        assert_eq!(
            policy_first(Observation::AccessDenied, local()),
            Observation::AccessDenied
        );
    }

    #[test]
    fn source_is_the_printed_line_without_a_label() {
        for name in ["time.windows.com,0x8", "Local CMOS Clock"] {
            assert_eq!(
                source_from_output(&format!("{name}\r\n")),
                Observation::Present(name.into())
            );
        }
        for output in [
            "",
            "The following error occurred: not started. (0x80070426)\r\n",
            "one\r\ntwo\r\n",
        ] {
            assert_eq!(source_from_output(output), Observation::Unparsed);
        }
    }

    #[test]
    fn process_failures_remain_explicit_observations() {
        assert_eq!(
            command_error(PlatformError::ProcessTimeout { seconds: 1 }),
            Observation::TimedOut
        );
        assert_eq!(
            command_error(PlatformError::OutputTooLarge {
                stream: "stdout",
                limit: 1
            }),
            Observation::Truncated
        );
    }
}
