//! Windows 11 x64 host identity collection at the execution boundary.

use crate::PlatformError;
use baselineops_domain::HostIdentityV3;
#[cfg(windows)]
use baselineops_domain::OsFamily;

#[cfg(any(windows, test))]
const WINDOWS_11_24H2_MIN_BUILD: u32 = 26_100;
#[cfg(any(windows, test))]
const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;

#[cfg(any(windows, test))]
const SYSTEM_TIME_OF_DAY_INFORMATION_BYTES: usize = 48;
#[cfg(any(windows, test))]
const BOOT_TIME_BYTES: usize = 8;
/// Offset of `BootTimeBias` in `SYSTEM_TIMEOFDAY_INFORMATION`.
#[cfg(any(windows, test))]
const BOOT_TIME_BIAS_OFFSET: usize = 32;

#[cfg(any(windows, test))]
#[repr(align(8))]
struct SystemTimeOfDayBuffer([u8; SYSTEM_TIME_OF_DAY_INFORMATION_BYTES]);

/// Windows shifts `BootTime` whenever the clock is stepped and records the same
/// shift in `BootTimeBias`, so only their difference identifies a boot.
#[cfg(any(windows, test))]
fn boot_time_from_system_time_of_day(bytes: &[u8], returned: usize) -> Result<i64, PlatformError> {
    if returned < BOOT_TIME_BIAS_OFFSET + BOOT_TIME_BYTES || returned > bytes.len() {
        return Err(PlatformError::TrustFailure(
            "native Windows boot time buffer is incomplete".into(),
        ));
    }
    let boot_time = time_field(bytes, 0)?;
    time_field(bytes, BOOT_TIME_BIAS_OFFSET)
        .ok()
        .and_then(|bias| boot_time.checked_sub(bias))
        .filter(|unbiased| boot_time > 0 && *unbiased > 0)
        .ok_or_else(|| {
            PlatformError::TrustFailure("native Windows boot time could not be read".into())
        })
}

#[cfg(any(windows, test))]
fn time_field(bytes: &[u8], offset: usize) -> Result<i64, PlatformError> {
    bytes
        .get(offset..offset + BOOT_TIME_BYTES)
        .and_then(|field| field.try_into().ok())
        .map(i64::from_ne_bytes)
        .ok_or_else(|| PlatformError::TrustFailure("native boot time is malformed".into()))
}

/// Collect a validated identity bound to the native Windows boot and logon session.
///
/// # Errors
///
/// Returns an error unless the host can be proven to be Windows 11 24H2 or later
/// on native x64, and every identity input can be read inside its explicit bounds.
pub fn collect_host_identity() -> Result<HostIdentityV3, PlatformError> {
    platform::collect()
}

#[cfg(not(windows))]
mod platform {
    use super::{HostIdentityV3, PlatformError};

    pub fn collect() -> Result<HostIdentityV3, PlatformError> {
        Err(PlatformError::UnsupportedPlatform)
    }
}

#[cfg(windows)]
mod platform {
    #![allow(unsafe_code)]

    use super::{
        HostIdentityV3, OsFamily, PlatformError, SYSTEM_TIME_OF_DAY_INFORMATION_BYTES,
        SystemTimeOfDayBuffer, boot_time_from_system_time_of_day, classify_host,
    };
    use std::mem::size_of;
    use windows::Win32::System::SystemInformation::{
        ComputerNamePhysicalDnsHostname, GetComputerNameExW,
    };
    use windows::core::PWSTR;

    #[repr(C)]
    struct OsVersionInfo {
        size: u32,
        major: u32,
        minor: u32,
        build: u32,
        platform_id: u32,
        csd_version: [u16; 128],
    }

    struct HostFacts {
        version: OsVersionInfo,
        edition: String,
        sku: u32,
        hostname: String,
        session_id: u32,
        boot_id: String,
        serial: u32,
    }

    pub fn collect() -> Result<HostIdentityV3, PlatformError> {
        let facts = host_facts()?;
        let host_id = format!(
            "{}-{:08x}",
            facts.hostname.to_ascii_lowercase(),
            facts.serial
        );
        let mut identity = HostIdentityV3 {
            host_id,
            boot_id: facts.boot_id,
            session_id: facts.session_id.to_string(),
            hostname: facts.hostname,
            os_family: OsFamily::Windows,
            os_version: format!(
                "Windows {}.{}.{} edition {} (sku-{sku:08x})",
                facts.version.major,
                facts.version.minor,
                facts.version.build,
                facts.edition,
                sku = facts.sku
            ),
            architecture: "x86_64".into(),
            fingerprint: baselineops_domain::Sha256Digest::of_bytes([]),
        };
        identity.fingerprint = identity.calculated_fingerprint().map_err(|error| {
            PlatformError::TrustFailure(format!("host fingerprint failed: {error}"))
        })?;
        identity.validate().map_err(|error| {
            PlatformError::TrustFailure(format!("host identity validation failed: {error}"))
        })?;
        Ok(identity)
    }

    fn host_facts() -> Result<HostFacts, PlatformError> {
        let (version, edition, sku) = host_edition()?;
        Ok(HostFacts {
            version,
            edition,
            sku,
            hostname: hostname()?,
            session_id: session_id()?,
            boot_id: boot_id()?,
            serial: system_volume_serial()?,
        })
    }

    fn host_edition() -> Result<(OsVersionInfo, String, u32), PlatformError> {
        let version = os_version()?;
        let sku = edition_sku(version.major, version.minor)?;
        let edition = classify_host(
            version.major,
            version.minor,
            version.build,
            native_machine()?,
            sku,
        )?;
        Ok((version, edition.to_owned(), sku))
    }

    fn os_version() -> Result<OsVersionInfo, PlatformError> {
        let mut version = OsVersionInfo {
            size: u32::try_from(size_of::<OsVersionInfo>()).expect("version size"),
            major: 0,
            minor: 0,
            build: 0,
            platform_id: 0,
            csd_version: [0; 128],
        };
        if unsafe { RtlGetVersion(&raw mut version) } < 0 {
            return Err(PlatformError::TrustFailure(
                "Windows 11 build identity could not be proved".into(),
            ));
        }
        Ok(version)
    }

    /// `GetNativeSystemInfo` reports AMD64 to an emulated x64 process on ARM64;
    /// only `IsWow64Process2` names the real machine.
    fn native_machine() -> Result<u16, PlatformError> {
        let (mut process_machine, mut native_machine) = (0_u16, 0_u16);
        // SAFETY: the pseudo handle of this process is always valid and both
        // out-pointers refer to live `u16` values.
        let succeeded = unsafe {
            IsWow64Process2(
                GetCurrentProcess(),
                &raw mut process_machine,
                &raw mut native_machine,
            )
        };
        if succeeded == 0 {
            return Err(PlatformError::TrustFailure(
                "native machine architecture could not be read".into(),
            ));
        }
        Ok(native_machine)
    }

    fn hostname() -> Result<String, PlatformError> {
        let mut length = 0_u32;
        let _ =
            unsafe { GetComputerNameExW(ComputerNamePhysicalDnsHostname, None, &raw mut length) };
        if length == 0 || length > 255 {
            return Err(PlatformError::TrustFailure(
                "Windows returned an invalid hostname length".into(),
            ));
        }
        let mut buffer = vec![0_u16; usize::try_from(length).expect("hostname length")];
        unsafe {
            GetComputerNameExW(
                ComputerNamePhysicalDnsHostname,
                Some(PWSTR(buffer.as_mut_ptr())),
                &raw mut length,
            )
        }
        .map_err(|error| {
            PlatformError::TrustFailure(format!("GetComputerNameExW failed: {error}"))
        })?;
        buffer.truncate(usize::try_from(length).expect("hostname length"));
        String::from_utf16(&buffer).map_err(|error| {
            PlatformError::TrustFailure(format!("hostname was not UTF-16: {error}"))
        })
    }

    fn session_id() -> Result<u32, PlatformError> {
        let mut session_id = 0_u32;
        if unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &raw mut session_id) } == 0 {
            return Err(PlatformError::TrustFailure(
                "ProcessIdToSessionId failed".into(),
            ));
        }
        Ok(session_id)
    }

    pub(super) fn boot_id() -> Result<String, PlatformError> {
        const SYSTEM_TIME_OF_DAY_INFORMATION: u32 = 3;
        let mut information = SystemTimeOfDayBuffer([0; SYSTEM_TIME_OF_DAY_INFORMATION_BYTES]);
        let mut returned = 0_u32;
        let status = unsafe {
            NtQuerySystemInformation(
                SYSTEM_TIME_OF_DAY_INFORMATION,
                (&raw mut information).cast(),
                u32::try_from(size_of::<SystemTimeOfDayBuffer>()).expect("time-of-day size"),
                &raw mut returned,
            )
        };
        if status < 0 {
            return Err(PlatformError::TrustFailure(
                "native Windows boot time could not be read".into(),
            ));
        }
        let boot_time = boot_time_from_system_time_of_day(
            &information.0,
            usize::try_from(returned).expect("u32 fits usize"),
        )?;
        Ok(format!(
            "windows-boot-filetime-{:016x}",
            boot_time.cast_unsigned()
        ))
    }

    fn system_volume_serial() -> Result<u32, PlatformError> {
        let root = [u16::from(b'C'), u16::from(b':'), u16::from(b'\\'), 0];
        let mut serial = 0_u32;
        if unsafe {
            GetVolumeInformationW(
                root.as_ptr(),
                std::ptr::null_mut(),
                0,
                &raw mut serial,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                0,
            )
        } == 0
        {
            return Err(PlatformError::TrustFailure(
                "system volume serial could not be read".into(),
            ));
        }
        Ok(serial)
    }

    fn edition_sku(major: u32, minor: u32) -> Result<u32, PlatformError> {
        let mut sku = 0_u32;
        if unsafe { GetProductInfo(major, minor, 0, 0, &raw mut sku) } == 0 {
            return Err(PlatformError::TrustFailure(
                "Windows edition SKU could not be read".into(),
            ));
        }
        Ok(sku)
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetProductInfo(
            major: u32,
            minor: u32,
            service_pack_major: u32,
            service_pack_minor: u32,
            product_type: *mut u32,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    #[rustfmt::skip]
    unsafe extern "system" { fn GetVolumeInformationW(root_path: *const u16, volume_name: *mut u16, volume_name_size: u32, serial: *mut u32, maximum_component_length: *mut u32, file_system_flags: *mut u32, file_system_name: *mut u16, file_system_name_size: u32) -> i32; }

    #[link(name = "kernel32")]
    #[rustfmt::skip]
    unsafe extern "system" { fn ProcessIdToSessionId(process_id: u32, session_id: *mut u32) -> i32; }

    #[link(name = "kernel32")]
    #[rustfmt::skip]
    unsafe extern "system" { fn GetCurrentProcessId() -> u32; }

    #[link(name = "kernel32")]
    #[rustfmt::skip]
    unsafe extern "system" { fn GetCurrentProcess() -> isize; }

    #[link(name = "kernel32")]
    #[rustfmt::skip]
    unsafe extern "system" { fn IsWow64Process2(process: isize, process_machine: *mut u16, native_machine: *mut u16) -> i32; }

    #[link(name = "ntdll")]
    #[rustfmt::skip]
    unsafe extern "system" { fn RtlGetVersion(version: *mut OsVersionInfo) -> i32; }

    #[link(name = "ntdll")]
    #[rustfmt::skip]
    unsafe extern "system" { fn NtQuerySystemInformation(class: u32, information: *mut core::ffi::c_void, length: u32, return_length: *mut u32) -> i32; }
}

#[cfg(any(windows, test))]
fn classify_host(
    major: u32,
    minor: u32,
    build: u32,
    machine: u16,
    sku: u32,
) -> Result<&'static str, PlatformError> {
    if machine != IMAGE_FILE_MACHINE_AMD64 {
        return Err(PlatformError::UnsupportedHost(
            "native x64 Windows is required".into(),
        ));
    }
    if (major, minor) != (10, 0) || build < WINDOWS_11_24H2_MIN_BUILD {
        return Err(PlatformError::UnsupportedHost(format!(
            "Windows 11 24H2 build {WINDOWS_11_24H2_MIN_BUILD} or later is required (reported {major}.{minor}.{build})"
        )));
    }
    supported_edition(sku).ok_or_else(|| {
        PlatformError::UnsupportedHost(format!("Windows edition sku-{sku:08x} is not supported"))
    })
}

#[cfg(any(windows, test))]
const fn supported_edition(sku: u32) -> Option<&'static str> {
    match sku {
        0x0000_0030 => Some("Pro"),
        0x0000_0031 => Some("Pro N"),
        0x0000_0045 => Some("Pro E"),
        0x0000_0004 => Some("Enterprise"),
        0x0000_001b => Some("Enterprise N"),
        0x0000_0046 => Some("Enterprise E"),
        0x0000_007d => Some("Enterprise LTSC"),
        0x0000_007e => Some("Enterprise LTSC N"),
        0x0000_0081 => Some("Enterprise LTSC Evaluation"),
        0x0000_0082 => Some("Enterprise LTSC N Evaluation"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boot_time_parser_requires_complete_aligned_layout() {
        let aligned_buffer = SystemTimeOfDayBuffer([0; SYSTEM_TIME_OF_DAY_INFORMATION_BYTES]);
        assert_eq!(
            std::mem::size_of::<SystemTimeOfDayBuffer>(),
            SYSTEM_TIME_OF_DAY_INFORMATION_BYTES
        );
        assert!(std::mem::align_of::<SystemTimeOfDayBuffer>() >= std::mem::align_of::<i64>());
        assert_eq!(aligned_buffer.0.len(), SYSTEM_TIME_OF_DAY_INFORMATION_BYTES);
        let buffer = time_of_day(123, 0);
        assert_eq!(
            boot_time_from_system_time_of_day(&buffer, buffer.len()).expect("boot time"),
            123
        );
        assert!(boot_time_from_system_time_of_day(&buffer, BOOT_TIME_BIAS_OFFSET).is_err());
        assert!(boot_time_from_system_time_of_day(&buffer, buffer.len() + 1).is_err());
        assert!(boot_time_from_system_time_of_day(&time_of_day(5, 9), buffer.len()).is_err());
    }

    fn time_of_day(boot: i64, bias: i64) -> [u8; SYSTEM_TIME_OF_DAY_INFORMATION_BYTES] {
        let mut buffer = [0_u8; SYSTEM_TIME_OF_DAY_INFORMATION_BYTES];
        buffer[..BOOT_TIME_BYTES].copy_from_slice(&boot.to_ne_bytes());
        buffer[BOOT_TIME_BIAS_OFFSET..][..BOOT_TIME_BYTES].copy_from_slice(&bias.to_ne_bytes());
        buffer
    }

    #[test]
    fn a_stepped_clock_keeps_the_boot_time() {
        let read = |buffer: [u8; SYSTEM_TIME_OF_DAY_INFORMATION_BYTES]| {
            boot_time_from_system_time_of_day(&buffer, buffer.len()).expect("boot time")
        };
        assert_eq!(read(time_of_day(1_000, 0)), read(time_of_day(1_600, 600)));
        assert_eq!(read(time_of_day(1_000, 0)), read(time_of_day(400, -600)));
    }

    #[test]
    fn host_contract_allows_only_supported_24h2_x64_skus() {
        for (sku, edition) in [
            (0x0000_0030, "Pro"),
            (0x0000_0031, "Pro N"),
            (0x0000_0045, "Pro E"),
            (0x0000_0004, "Enterprise"),
            (0x0000_001b, "Enterprise N"),
            (0x0000_0046, "Enterprise E"),
            (0x0000_007d, "Enterprise LTSC"),
            (0x0000_007e, "Enterprise LTSC N"),
            (0x0000_0081, "Enterprise LTSC Evaluation"),
            (0x0000_0082, "Enterprise LTSC N Evaluation"),
        ] {
            assert_eq!(
                classify_host(
                    10,
                    0,
                    WINDOWS_11_24H2_MIN_BUILD,
                    IMAGE_FILE_MACHINE_AMD64,
                    sku
                )
                .expect("supported host"),
                edition
            );
        }
    }

    #[test]
    fn host_contract_rejects_unsupported_build_architecture_and_skus() {
        for (major, minor, build, architecture, sku) in [
            (
                10,
                0,
                WINDOWS_11_24H2_MIN_BUILD - 1,
                IMAGE_FILE_MACHINE_AMD64,
                0x30,
            ),
            (10, 0, WINDOWS_11_24H2_MIN_BUILD, 0xaa64, 0x30),
            (
                10,
                0,
                WINDOWS_11_24H2_MIN_BUILD,
                IMAGE_FILE_MACHINE_AMD64,
                0x65,
            ),
            (
                10,
                0,
                WINDOWS_11_24H2_MIN_BUILD,
                IMAGE_FILE_MACHINE_AMD64,
                0x79,
            ),
            (
                10,
                0,
                WINDOWS_11_24H2_MIN_BUILD,
                IMAGE_FILE_MACHINE_AMD64,
                0x07,
            ),
        ] {
            assert!(matches!(
                classify_host(major, minor, build, architecture, sku),
                Err(PlatformError::UnsupportedHost(_))
            ));
        }
    }

    /// Windows CI runs on a Server edition, which the contract rejects.
    #[cfg(windows)]
    #[test]
    fn repeated_identity_collection_is_stable_or_the_host_is_unsupported() {
        match collect_host_identity() {
            Ok(first) => assert_eq!(first, collect_host_identity().expect("second read")),
            Err(error) => assert!(
                matches!(error, PlatformError::UnsupportedHost(_)),
                "{error}"
            ),
        }
    }

    #[cfg(windows)]
    #[test]
    fn boot_id_is_stable_on_every_windows_host() {
        let first = platform::boot_id().expect("boot identity");
        assert_eq!(first, platform::boot_id().expect("second read"));
    }

    #[cfg(not(windows))]
    #[test]
    fn unsupported_hosts_fail_closed() {
        assert!(matches!(
            collect_host_identity(),
            Err(PlatformError::UnsupportedPlatform)
        ));
    }
}
