use super::{
    ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_ITEMS, HKEY, HKEY_LOCAL_MACHINE, KEY_READ, OwnedKey,
    PCWSTR, PlatformError, RegEnumValueW, RegOpenKeyExW, RegistryLocation, check_status,
    location_path, wide,
};
use crate::module_name_rules::collect_module_names;
use baselineops_capabilities::ModuleNamesSnapshot;

/// The longest registry value name, 16,383 characters, and its terminator.
const MAX_VALUE_NAME_UNITS: usize = 16_384;

pub(crate) fn list_hklm_module_names() -> Result<ModuleNamesSnapshot, PlatformError> {
    unsafe {
        let path = wide(location_path(RegistryLocation::PowerShellModuleNames));
        let mut raw_key = HKEY::default();
        let status = RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(path.as_ptr()),
            None,
            KEY_READ,
            &raw mut raw_key,
        );
        if status == ERROR_FILE_NOT_FOUND {
            return Ok(ModuleNamesSnapshot::missing());
        }
        check_status(status)?;
        let key = OwnedKey(raw_key);
        collect_module_names(|index| module_name(&key, index))
    }
}

unsafe fn module_name(key: &OwnedKey, index: u32) -> Result<Option<String>, PlatformError> {
    let mut name = vec![0_u16; MAX_VALUE_NAME_UNITS];
    let mut name_len = u32::try_from(name.len())
        .map_err(|_| PlatformError::TrustFailure("module name length overflow".into()))?;
    let status = RegEnumValueW(
        key.0,
        index,
        Some(windows::core::PWSTR(name.as_mut_ptr())),
        &raw mut name_len,
        None,
        None,
        None,
        None,
    );
    if status == ERROR_NO_MORE_ITEMS {
        return Ok(None);
    }
    check_status(status)?;
    module_name_text(&name, name_len).map(Some)
}

fn module_name_text(name: &[u16], length: u32) -> Result<String, PlatformError> {
    String::from_utf16(
        &name[..usize::try_from(length)
            .map_err(|_| PlatformError::TrustFailure("module name length overflow".into()))?],
    )
    .map_err(|error| PlatformError::TrustFailure(error.to_string()))
}
