//! Shell-free installed-software and Windows Update history acquisition.

use crate::PlatformError;
use baselineops_capabilities::{Observation, SoftwareInventoryObservation};

#[cfg(any(windows, test))]
mod update_history;

/// Enumerate bounded HKLM 32-bit and 64-bit uninstall entries without execution data.
///
/// # Errors
///
/// Returns [`PlatformError::UnsupportedPlatform`] outside Windows. Per-value
/// access failures remain in the returned typed observation.
pub fn audit_software_inventory() -> Result<SoftwareInventoryObservation, PlatformError> {
    platform::audit_software_inventory()
}

/// Observe installed KB identities from bounded Windows Update Agent history.
///
/// The WUA history title is used only to extract canonical `KB` identities; entries
/// without exactly one, such as drivers and Store apps, are not guessed and are skipped.
/// Only the newest successful installation or removal of a KB decides.
///
/// # Errors
///
/// Returns an error when the platform is unsupported or the Windows Update Agent cannot be read.
pub fn audit_installed_kbs() -> Result<Observation<Vec<String>>, PlatformError> {
    platform::audit_installed_kbs()
}

/// Installers write names as plain or expandable strings; any other type is no name.
#[cfg(any(windows, test))]
fn unusable_text_value(kind: u32, bytes: u32, limit: u32) -> Option<Observation<String>> {
    const REG_SZ: u32 = 1;
    const REG_EXPAND_SZ: u32 = 2;
    if !matches!(kind, REG_SZ | REG_EXPAND_SZ) {
        return Some(Observation::Unparsed);
    }
    if bytes == 0 {
        return Some(Observation::Missing);
    }
    (bytes > limit || !bytes.is_multiple_of(2)).then_some(Observation::Truncated)
}

#[cfg(not(windows))]
mod platform {
    use super::{Observation, PlatformError, SoftwareInventoryObservation};
    pub(super) fn audit_software_inventory() -> Result<SoftwareInventoryObservation, PlatformError>
    {
        Err(PlatformError::UnsupportedPlatform)
    }
    pub(super) fn audit_installed_kbs() -> Result<Observation<Vec<String>>, PlatformError> {
        Err(PlatformError::UnsupportedPlatform)
    }
}

#[cfg(windows)]
mod platform {
    #![allow(unsafe_code, unsafe_op_in_unsafe_fn)]
    use super::{Observation, PlatformError, SoftwareInventoryObservation, unusable_text_value};
    use baselineops_capabilities::{
        MAX_SOFTWARE_RECORDS, SoftwareInventoryRecord, SoftwareRegistryView,
    };
    use windows::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS,
        ERROR_SUCCESS,
    };
    use windows::Win32::System::Com::{
        CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx,
        CoUninitialize,
    };
    use windows::Win32::System::Registry::{
        HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY, REG_SAM_FLAGS,
        REG_VALUE_TYPE, RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW,
    };
    use windows::Win32::System::UpdateAgent::{
        IUpdateHistoryEntry, IUpdateHistoryEntryCollection, IUpdateSession, UpdateSession,
    };
    use windows::core::{PCWSTR, PWSTR};

    use super::update_history::{HistoryEntry, HistoryWindow, history_window, installed_kbs};

    const UNINSTALL: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
    const MAX_VALUE_BYTES: u32 = 64 * 1024;

    pub(super) fn audit_software_inventory() -> Result<SoftwareInventoryObservation, PlatformError>
    {
        unsafe {
            let (mut records, first_complete) =
                uninstall_view(SoftwareRegistryView::Registry64, KEY_WOW64_64KEY)?;
            let (second, second_complete) =
                uninstall_view(SoftwareRegistryView::Registry32, KEY_WOW64_32KEY)?;
            records.extend(second);
            Ok(SoftwareInventoryObservation {
                records,
                enumeration_complete: first_complete && second_complete,
            })
        }
    }

    pub(super) fn audit_installed_kbs() -> Result<Observation<Vec<String>>, PlatformError> {
        unsafe {
            let _apartment = ComApartment::initialize()?;
            update_history()
        }
    }

    unsafe fn uninstall_view(
        view: SoftwareRegistryView,
        wow: REG_SAM_FLAGS,
    ) -> Result<(Vec<Observation<SoftwareInventoryRecord>>, bool), PlatformError> {
        let Some(root) = open_uninstall_view(wow)? else {
            return Ok((vec![Observation::AccessDenied], true));
        };
        let mut records = Vec::new();
        let mut complete = true;
        for index in 0..u32::try_from(MAX_SOFTWARE_RECORDS).expect("software bound fits u32") {
            let key_name = match uninstall_key_name(root.0, index) {
                Ok(Some(name)) => name,
                Ok(None) => break,
                Err(observation) => {
                    records.push(observation);
                    continue;
                }
            };
            records.push(read_entry(root.0, &key_name, view));
            if index + 1 == u32::try_from(MAX_SOFTWARE_RECORDS).expect("software bound fits u32") {
                complete = false;
            }
        }
        Ok((records, complete))
    }

    unsafe fn uninstall_key_name(
        root: HKEY,
        index: u32,
    ) -> Result<Option<String>, Observation<SoftwareInventoryRecord>> {
        let mut name = vec![0_u16; 512];
        let mut length = u32::try_from(name.len()).expect("key buffer fits u32");
        let status = RegEnumKeyExW(
            root,
            index,
            Some(PWSTR(name.as_mut_ptr())),
            &raw mut length,
            None,
            None,
            None,
            None,
        );
        if status == ERROR_NO_MORE_ITEMS {
            return Ok(None);
        }
        if status == ERROR_MORE_DATA {
            return Err(Observation::Truncated);
        }
        if status == ERROR_ACCESS_DENIED {
            return Err(Observation::AccessDenied);
        }
        if status != ERROR_SUCCESS {
            return Err(Observation::Unparsed);
        }
        let Ok(key_name) = String::from_utf16(&name[..usize::try_from(length).unwrap_or(0)]) else {
            return Err(Observation::Unparsed);
        };
        Ok(Some(key_name))
    }

    unsafe fn open_uninstall_view(wow: REG_SAM_FLAGS) -> Result<Option<OwnedKey>, PlatformError> {
        let path = wide(UNINSTALL);
        let mut root = HKEY::default();
        let status = RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(path.as_ptr()),
            None,
            KEY_READ | wow,
            &raw mut root,
        );
        if status == ERROR_ACCESS_DENIED {
            return Ok(None);
        }
        if status != ERROR_SUCCESS {
            return Err(PlatformError::TrustFailure(format!(
                "uninstall registry open failed: {}",
                status.0
            )));
        }
        Ok(Some(OwnedKey(root)))
    }

    unsafe fn read_entry(
        root: HKEY,
        key_name: &str,
        source_view: SoftwareRegistryView,
    ) -> Observation<SoftwareInventoryRecord> {
        let key = wide(key_name);
        let mut handle = HKEY::default();
        let status = RegOpenKeyExW(root, PCWSTR(key.as_ptr()), None, KEY_READ, &raw mut handle);
        if status == ERROR_ACCESS_DENIED {
            return Observation::AccessDenied;
        }
        if status != ERROR_SUCCESS {
            return Observation::Unparsed;
        }
        let handle = OwnedKey(handle);
        let record = SoftwareInventoryRecord {
            source_view,
            key_name: key_name.into(),
            display_name: read_string(handle.0, "DisplayName"),
            display_version: read_string(handle.0, "DisplayVersion"),
            publisher: read_string(handle.0, "Publisher"),
        };
        Observation::Present(record)
    }

    unsafe fn read_string(key: HKEY, name: &str) -> Observation<String> {
        let name = wide(name);
        let mut kind = REG_VALUE_TYPE::default();
        let mut bytes = 0_u32;
        let status = RegQueryValueExW(
            key,
            PCWSTR(name.as_ptr()),
            None,
            Some(&raw mut kind),
            None,
            Some(&raw mut bytes),
        );
        if let Some(observation) = registry_string_status(status) {
            return observation;
        }
        if let Some(observation) = unusable_text_value(kind.0, bytes, MAX_VALUE_BYTES) {
            return observation;
        }
        read_string_value(key, &name, kind, bytes)
    }

    unsafe fn read_string_value(
        key: HKEY,
        name: &[u16],
        mut kind: REG_VALUE_TYPE,
        mut bytes: u32,
    ) -> Observation<String> {
        let mut value = vec![0_u16; bytes as usize / 2];
        let capacity = bytes;
        let status = RegQueryValueExW(
            key,
            PCWSTR(name.as_ptr()),
            None,
            Some(&raw mut kind),
            Some(value.as_mut_ptr().cast()),
            Some(&raw mut bytes),
        );
        if status == ERROR_ACCESS_DENIED {
            return Observation::AccessDenied;
        }
        if status != ERROR_SUCCESS || bytes > capacity || !bytes.is_multiple_of(2) {
            return Observation::Unparsed;
        }
        let length = value[..usize::try_from(bytes / 2).unwrap_or(0)]
            .iter()
            .position(|unit| *unit == 0)
            .unwrap_or(usize::try_from(bytes / 2).unwrap_or(0));
        String::from_utf16(&value[..length]).map_or(Observation::Unparsed, Observation::Present)
    }

    fn registry_string_status(
        status: windows::Win32::Foundation::WIN32_ERROR,
    ) -> Option<Observation<String>> {
        if status == ERROR_FILE_NOT_FOUND {
            return Some(Observation::Missing);
        }
        if status == ERROR_ACCESS_DENIED {
            return Some(Observation::AccessDenied);
        }
        if status != ERROR_SUCCESS {
            return Some(Observation::Unparsed);
        }
        None
    }

    unsafe fn update_history() -> Result<Observation<Vec<String>>, PlatformError> {
        let session: IUpdateSession = CoCreateInstance(&UpdateSession, None, CLSCTX_INPROC_SERVER)
            .map_err(|error| com_error(&error))?;
        let searcher = session
            .CreateUpdateSearcher()
            .map_err(|error| com_error(&error))?;
        let total = searcher
            .GetTotalHistoryCount()
            .map_err(|error| com_error(&error))?;
        let (count, complete) = match history_window(total) {
            HistoryWindow::Done(observation) => return Ok(observation),
            HistoryWindow::Query { count, complete } => (count, complete),
        };
        let history = searcher
            .QueryHistory(0, count)
            .map_err(|error| com_error(&error))?;
        collect_history_kbs(&history, complete)
    }

    unsafe fn collect_history_kbs(
        history: &IUpdateHistoryEntryCollection,
        mut complete: bool,
    ) -> Result<Observation<Vec<String>>, PlatformError> {
        let mut entries = Vec::new();
        for index in 0..history.Count().map_err(|error| com_error(&error))? {
            match history
                .get_Item(index)
                .and_then(|entry| history_entry(&entry))
            {
                Ok(entry) => entries.push(entry),
                Err(_) => complete = false,
            }
        }
        Ok(if complete {
            Observation::Present(installed_kbs(entries))
        } else {
            Observation::Truncated
        })
    }

    unsafe fn history_entry(entry: &IUpdateHistoryEntry) -> windows::core::Result<HistoryEntry> {
        Ok(HistoryEntry {
            title: entry.Title()?.to_string(),
            operation: entry.Operation()?.0,
            result: entry.ResultCode()?.0,
            date: entry.Date()?,
        })
    }

    fn wide(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(std::iter::once(0)).collect()
    }
    fn com_error(error: &windows::core::Error) -> PlatformError {
        PlatformError::TrustFailure(format!("Windows Update Agent COM failed: {error}"))
    }
    struct OwnedKey(HKEY);
    impl Drop for OwnedKey {
        fn drop(&mut self) {
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }
    struct ComApartment;
    impl ComApartment {
        unsafe fn initialize() -> Result<Self, PlatformError> {
            CoInitializeEx(None, COINIT_MULTITHREADED)
                .ok()
                .map_err(|error| com_error(&error))?;
            Ok(Self)
        }
    }
    impl Drop for ComApartment {
        fn drop(&mut self) {
            unsafe {
                CoUninitialize();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn expandable_names_are_text_and_other_types_are_not_missing() {
        use super::{Observation, unusable_text_value};
        assert_eq!(unusable_text_value(1, 8, 64), None);
        assert_eq!(unusable_text_value(2, 8, 64), None);
        assert_eq!(unusable_text_value(4, 4, 64), Some(Observation::Unparsed));
        assert_eq!(unusable_text_value(1, 0, 64), Some(Observation::Missing));
        assert_eq!(unusable_text_value(1, 66, 64), Some(Observation::Truncated));
    }

    #[cfg(not(windows))]
    #[test]
    fn non_windows_inventory_adapters_are_explicitly_unsupported() {
        assert!(matches!(
            super::audit_software_inventory(),
            Err(super::PlatformError::UnsupportedPlatform)
        ));
        assert!(matches!(
            super::audit_installed_kbs(),
            Err(super::PlatformError::UnsupportedPlatform)
        ));
    }

    #[cfg(windows)]
    #[test]
    fn every_windows_host_lists_installed_software() {
        let inventory = super::audit_software_inventory().expect("uninstall registry");
        assert!(
            inventory
                .records
                .iter()
                .any(|record| matches!(record, super::Observation::Present(_)))
        );
    }

    #[cfg(windows)]
    #[test]
    fn update_history_is_readable() {
        assert!(matches!(
            super::audit_installed_kbs(),
            Ok(super::Observation::Present(_))
        ));
    }
}
