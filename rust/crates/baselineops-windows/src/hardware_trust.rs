//! Native, read-only TPM, `BitLocker`, and Secure Boot observations.
//!
//! The collector uses fixed TBS, firmware, registry, and local-WMI calls. It
//! accepts no commands, paths, WQL, or mutation inputs from a caller.

use crate::PlatformError;
#[cfg(any(windows, test))]
use baselineops_capabilities::Observation;
use baselineops_capabilities::{
    BitLockerObservation, HardwareTpmObservation, SecureBootObservation,
};

/// Observe the legacy capability 15 hardware-trust inputs without mutation.
///
/// # Errors
///
/// Returns [`PlatformError::UnsupportedPlatform`] outside Windows. Individual
/// provider failures remain typed incomplete observations whenever possible.
pub fn audit_hardware_tpm() -> Result<HardwareTpmObservation, PlatformError> {
    platform::audit_hardware_tpm()
}

/// Observe operating-system `BitLocker` protection without mutation.
///
/// # Errors
///
/// Returns [`PlatformError::UnsupportedPlatform`] outside Windows. A missing,
/// denied, malformed, or unavailable WMI result remains typed evidence.
pub fn audit_bitlocker_os_volume() -> Result<BitLockerObservation, PlatformError> {
    platform::audit_bitlocker_os_volume()
}

/// Observe firmware and Secure Boot state without mutation.
///
/// # Errors
///
/// Returns [`PlatformError::UnsupportedPlatform`] outside Windows. Registry
/// failures remain typed incomplete observations.
pub fn audit_secure_boot() -> Result<SecureBootObservation, PlatformError> {
    platform::audit_secure_boot()
}

/// Win32 `Win32_EncryptableVolume.GetProtectionStatus` result.
#[cfg(any(windows, test))]
fn protection_state(status: &Observation<u32>) -> Observation<bool> {
    match status {
        Observation::Present(1) => Observation::Present(true),
        Observation::Present(0 | 2) => Observation::Present(false),
        _ => Observation::Unparsed,
    }
}

/// Recovery and EFI volumes have no drive letter and are never the system volume.
#[cfg(any(windows, test))]
fn is_system_volume(drive_letter: Option<&str>, system_drive: &str) -> bool {
    drive_letter.is_some_and(|letter| letter.eq_ignore_ascii_case(system_drive))
}

#[cfg(not(windows))]
mod platform {
    use super::{
        BitLockerObservation, HardwareTpmObservation, PlatformError, SecureBootObservation,
    };

    pub(super) fn audit_hardware_tpm() -> Result<HardwareTpmObservation, PlatformError> {
        Err(PlatformError::UnsupportedPlatform)
    }

    pub(super) fn audit_bitlocker_os_volume() -> Result<BitLockerObservation, PlatformError> {
        Err(PlatformError::UnsupportedPlatform)
    }

    pub(super) fn audit_secure_boot() -> Result<SecureBootObservation, PlatformError> {
        Err(PlatformError::UnsupportedPlatform)
    }
}

#[cfg(windows)]
mod platform {
    #![allow(unsafe_code, unsafe_op_in_unsafe_fn)]

    use super::{
        BitLockerObservation, HardwareTpmObservation, Observation, PlatformError,
        SecureBootObservation, is_system_volume, protection_state,
    };
    use crate::wmi_value;
    use baselineops_capabilities::{FirmwareType, TpmDeviceObservation};
    use std::mem::size_of;
    use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
    use windows::Win32::System::Com::{
        CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx,
        CoSetProxyBlanket, CoUninitialize, EOAC_NONE, RPC_C_AUTHN_LEVEL_CALL,
        RPC_C_IMP_LEVEL_IMPERSONATE,
    };
    use windows::Win32::System::Registry::{
        HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_DWORD, REG_VALUE_TYPE, RegCloseKey, RegOpenKeyExW,
        RegQueryValueExW,
    };
    use windows::Win32::System::SystemInformation::{
        FIRMWARE_TYPE, FirmwareTypeBios, FirmwareTypeUefi, GetFirmwareType,
    };
    use windows::Win32::System::TpmBaseServices::{
        TBS_SUCCESS, TPM_DEVICE_INFO, TPM_VERSION_12, TPM_VERSION_20, Tbsi_GetDeviceInfo,
    };
    use windows::Win32::System::Variant::{VARIANT, VARIANT_0_0, VT_BSTR, VariantClear};
    use windows::Win32::System::Wmi::{
        IEnumWbemClassObject, IWbemClassObject, IWbemLocator, WBEM_FLAG_FORWARD_ONLY,
        WBEM_FLAG_RETURN_IMMEDIATELY, WBEM_GENERIC_FLAG_TYPE, WBEM_INFINITE, WbemLocator,
    };
    use windows::core::{BSTR, PCWSTR};

    const SECURE_BOOT_STATE: &str = r"SYSTEM\CurrentControlSet\Control\SecureBoot\State";
    const UEFI_SECURE_BOOT_ENABLED: &str = "UEFISecureBootEnabled";
    const PLATFORM_SECURE_BOOT_ENABLED: &str = "PlatformSecureBootEnabled";
    const VOLUME_ENCRYPTION_NAMESPACE: &str = r"ROOT\CIMV2\Security\MicrosoftVolumeEncryption";
    const BITLOCKER_QUERY: &str = "SELECT DriveLetter, __PATH FROM Win32_EncryptableVolume";
    const RPC_C_AUTHN_WINNT: u32 = 10;
    const RPC_C_AUTHZ_NONE: u32 = 0;

    pub(super) fn audit_hardware_tpm() -> Result<HardwareTpmObservation, PlatformError> {
        Ok(HardwareTpmObservation {
            tpm: tpm(),
            secure_boot: audit_secure_boot()?,
            bitlocker: audit_bitlocker_os_volume()?,
        })
    }

    #[allow(clippy::unnecessary_wraps)] // Public contract distinguishes unsupported platforms.
    pub(super) fn audit_secure_boot() -> Result<SecureBootObservation, PlatformError> {
        Ok(SecureBootObservation {
            firmware: firmware_type(),
            uefi_secure_boot_enabled: secure_boot_value(UEFI_SECURE_BOOT_ENABLED),
            platform_secure_boot_enabled: secure_boot_value(PLATFORM_SECURE_BOOT_ENABLED),
        })
    }

    #[allow(clippy::unnecessary_wraps)] // Public contract distinguishes unsupported platforms.
    pub(super) fn audit_bitlocker_os_volume() -> Result<BitLockerObservation, PlatformError> {
        Ok(BitLockerObservation {
            os_volume_protected: bitlocker_protection(),
        })
    }

    fn tpm() -> Observation<TpmDeviceObservation> {
        let mut info = TPM_DEVICE_INFO::default();
        let status = unsafe {
            Tbsi_GetDeviceInfo(
                u32::try_from(size_of::<TPM_DEVICE_INFO>()).expect("TPM info size fits u32"),
                (&raw mut info).cast(),
            )
        };
        if status != TBS_SUCCESS {
            return Observation::Failed {
                exit_code: i32::try_from(status).unwrap_or(-1),
            };
        }
        let major_version = match info.tpmVersion {
            TPM_VERSION_12 => 1,
            TPM_VERSION_20 => 2,
            _ => return Observation::Unparsed,
        };
        Observation::Present(TpmDeviceObservation { major_version })
    }

    fn firmware_type() -> Observation<FirmwareType> {
        let mut firmware = FIRMWARE_TYPE::default();
        if unsafe { GetFirmwareType(&raw mut firmware) }.is_err() {
            return Observation::Unparsed;
        }
        match firmware {
            value if value == FirmwareTypeUefi => Observation::Present(FirmwareType::Uefi),
            value if value == FirmwareTypeBios => Observation::Present(FirmwareType::LegacyBios),
            value => Observation::Present(FirmwareType::Other(u32::try_from(value.0).unwrap_or(0))),
        }
    }

    fn secure_boot_value(name: &str) -> Observation<u32> {
        unsafe {
            let key = match secure_boot_key() {
                Ok(key) => key,
                Err(value) => return value,
            };
            secure_boot_dword(&key, name)
        }
    }

    unsafe fn secure_boot_key() -> Result<OwnedKey, Observation<u32>> {
        let path = wide(SECURE_BOOT_STATE);
        let mut key = HKEY::default();
        match RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(path.as_ptr()),
            None,
            KEY_READ,
            &raw mut key,
        ) {
            value if value == ERROR_SUCCESS => Ok(OwnedKey(key)),
            value if value == ERROR_FILE_NOT_FOUND => Err(Observation::Missing),
            value if value == ERROR_ACCESS_DENIED => Err(Observation::AccessDenied),
            _ => Err(Observation::Unparsed),
        }
    }

    unsafe fn secure_boot_dword(key: &OwnedKey, name: &str) -> Observation<u32> {
        let name = wide(name);
        let mut kind = REG_VALUE_TYPE::default();
        let mut value = 0_u32;
        let mut bytes = u32::try_from(size_of::<u32>()).expect("DWORD length fits u32");
        let status = RegQueryValueExW(
            key.0,
            PCWSTR(name.as_ptr()),
            None,
            Some(&raw mut kind),
            Some((&raw mut value).cast()),
            Some(&raw mut bytes),
        );
        if status == ERROR_FILE_NOT_FOUND {
            return Observation::Missing;
        }
        if status == ERROR_ACCESS_DENIED {
            return Observation::AccessDenied;
        }
        if status != ERROR_SUCCESS
            || kind != REG_DWORD
            || bytes != u32::try_from(size_of::<u32>()).expect("DWORD size fits u32")
        {
            return Observation::Unparsed;
        }
        Observation::Present(value)
    }

    type Failure = Observation<bool>;

    fn failure(error: &windows::core::Error) -> Failure {
        wmi_value::error_state(error.code().0)
    }

    fn bitlocker_protection() -> Observation<bool> {
        bitlocker_protection_inner().unwrap_or_else(|state| state)
    }

    fn bitlocker_protection_inner() -> Result<Observation<bool>, Failure> {
        let _apartment = ComApartment::initialize()?;
        unsafe {
            let (services, volumes) = bitlocker_provider()?;
            protection_for_system_drive(&services, &volumes, &system_drive()?)
        }
    }

    unsafe fn bitlocker_provider() -> Result<
        (
            windows::Win32::System::Wmi::IWbemServices,
            IEnumWbemClassObject,
        ),
        Failure,
    > {
        crate::com_security::initialize_wmi_security().map_err(|error| failure(&error))?;
        let services = bitlocker_services()?;
        let volumes = bitlocker_query(&services)?;
        Ok((services, volumes))
    }

    unsafe fn bitlocker_services() -> Result<windows::Win32::System::Wmi::IWbemServices, Failure> {
        let locator: IWbemLocator = CoCreateInstance(&WbemLocator, None, CLSCTX_INPROC_SERVER)
            .map_err(|error| failure(&error))?;
        let empty = BSTR::new();
        let services = locator
            .ConnectServer(
                &BSTR::from(VOLUME_ENCRYPTION_NAMESPACE),
                &empty,
                &empty,
                &empty,
                0,
                &empty,
                None,
            )
            .map_err(|error| failure(&error))?;
        CoSetProxyBlanket(
            &services,
            RPC_C_AUTHN_WINNT,
            RPC_C_AUTHZ_NONE,
            PCWSTR::null(),
            RPC_C_AUTHN_LEVEL_CALL,
            RPC_C_IMP_LEVEL_IMPERSONATE,
            None,
            EOAC_NONE,
        )
        .map_err(|error| failure(&error))?;
        Ok(services)
    }

    unsafe fn bitlocker_query(
        services: &windows::Win32::System::Wmi::IWbemServices,
    ) -> Result<IEnumWbemClassObject, Failure> {
        services
            .ExecQuery(
                &BSTR::from("WQL"),
                &BSTR::from(BITLOCKER_QUERY),
                WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
                None,
            )
            .map_err(|error| failure(&error))
    }

    unsafe fn protection_for_system_drive(
        services: &windows::Win32::System::Wmi::IWbemServices,
        volumes: &IEnumWbemClassObject,
        system_drive: &str,
    ) -> Result<Observation<bool>, Failure> {
        loop {
            let volume = next_volume(volumes)?;
            let letter = string_property(&volume, "DriveLetter")?;
            if is_system_volume(letter.as_deref(), system_drive) {
                let path = string_property(&volume, "__PATH")?.ok_or(Observation::Unparsed)?;
                return protection_status(services, &path);
            }
        }
    }

    /// The next volume; `Missing` once no system volume was among them.
    unsafe fn next_volume(volumes: &IEnumWbemClassObject) -> Result<IWbemClassObject, Failure> {
        let mut values = [None];
        let mut returned = 0_u32;
        volumes
            .Next(WBEM_INFINITE, &mut values, &raw mut returned)
            .ok()
            .map_err(|error| failure(&error))?;
        if returned == 0 {
            return Err(Observation::Missing);
        }
        values[0].take().ok_or(Observation::Unparsed)
    }

    unsafe fn protection_status(
        services: &windows::Win32::System::Wmi::IWbemServices,
        path: &str,
    ) -> Result<Observation<bool>, Failure> {
        let mut output = None;
        // Synchronous call: with WBEM_FLAG_RETURN_IMMEDIATELY the output stays empty.
        services
            .ExecMethod(
                &BSTR::from(path),
                &BSTR::from("GetProtectionStatus"),
                WBEM_GENERIC_FLAG_TYPE(0),
                None,
                None,
                Some(&raw mut output),
                None,
            )
            .map_err(|error| failure(&error))?;
        let output = output.ok_or(Observation::Unparsed)?;
        let status = integer_property(&output, "ProtectionStatus")?;
        Ok(protection_state(&status))
    }

    /// Read one property; the caller clears the returned variant.
    unsafe fn property(object: &IWbemClassObject, name: &str) -> Result<VARIANT, Failure> {
        let mut value = VARIANT::default();
        let name = wide(name);
        object
            .Get(PCWSTR(name.as_ptr()), 0, &raw mut value, None, None)
            .map_err(|error| failure(&error))?;
        Ok(value)
    }

    /// Read one string property; `None` when WMI reports it without a value.
    unsafe fn string_property(
        object: &IWbemClassObject,
        name: &str,
    ) -> Result<Option<String>, Failure> {
        let mut value = property(object, name)?;
        let body = variant_body(&value);
        let result = if body.vt == VT_BSTR {
            let raw = (&raw const body.Anonymous.bstrVal).cast::<BSTR>();
            Ok(Some((*raw).to_string()))
        } else if wmi_value::is_unset(body.vt.0) {
            Ok(None)
        } else {
            Err(Observation::Unparsed)
        };
        let _ = VariantClear(&raw mut value);
        result
    }

    unsafe fn integer_property(
        object: &IWbemClassObject,
        name: &str,
    ) -> Result<Observation<u32>, Failure> {
        let mut value = property(object, name)?;
        let body = variant_body(&value);
        let result = wmi_value::unsigned(body.vt.0, body.Anonymous.ulVal);
        let _ = VariantClear(&raw mut value);
        Ok(result)
    }

    unsafe fn variant_body(value: &VARIANT) -> VARIANT_0_0 {
        std::ptr::read_unaligned(std::ptr::from_ref(&value.Anonymous).cast::<VARIANT_0_0>())
    }

    fn system_drive() -> Result<String, Failure> {
        use windows::Win32::System::SystemInformation::GetWindowsDirectoryW;

        let mut path = vec![0_u16; 32_768];
        let length = unsafe { GetWindowsDirectoryW(Some(&mut path)) };
        if !(3..u32::try_from(path.len()).expect("path length fits u32")).contains(&length) {
            return Err(Observation::Unparsed);
        }
        let value = String::from_utf16(&path[..usize::try_from(length).unwrap_or(0)])
            .map_err(|_| Observation::Unparsed)?;
        let bytes = value.as_bytes();
        if bytes.len() < 2 || bytes[1] != b':' || !bytes[0].is_ascii_alphabetic() {
            return Err(Observation::Unparsed);
        }
        Ok(value[..2].to_ascii_uppercase())
    }

    fn wide(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(Some(0)).collect()
    }

    struct OwnedKey(HKEY);

    impl Drop for OwnedKey {
        fn drop(&mut self) {
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }

    struct ComApartment {
        uninitialize: bool,
    }

    impl ComApartment {
        fn initialize() -> Result<Self, Failure> {
            let result = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
            if result.is_ok() {
                Ok(Self { uninitialize: true })
            } else {
                Err(Failure::Unparsed)
            }
        }
    }

    impl Drop for ComApartment {
        fn drop(&mut self) {
            if self.uninitialize {
                unsafe {
                    CoUninitialize();
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protection_status_is_read_from_the_system_volume_only() {
        assert!(!is_system_volume(None, "C:"));
        assert!(!is_system_volume(Some("D:"), "C:"));
        assert!(is_system_volume(Some("c:"), "C:"));
        let decoded = |raw| protection_state(&crate::wmi_value::unsigned(3, raw));
        assert_eq!(decoded(1), Observation::Present(true));
        assert_eq!(decoded(0), Observation::Present(false));
        assert_eq!(decoded(9), Observation::Unparsed);
    }
}
