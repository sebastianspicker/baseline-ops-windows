//! Read-only Advanced Audit Policy acquisition through the local security authority.
//!
//! The `Audit*` functions return success and failure flags, so the result does
//! not depend on the display language as `auditpol` text does.

use crate::PlatformError;
use baselineops_capabilities::AdvancedAuditObservation;
#[cfg(any(windows, test))]
use baselineops_capabilities::{AuditSubcategoryObservation, MAX_AUDIT_SUBCATEGORIES, Observation};

/// Observe all Advanced Audit Policy subcategories.
///
/// # Errors
///
/// Returns an error outside Windows. Query failures become typed observations.
pub fn audit_advanced_policy() -> Result<AdvancedAuditObservation, PlatformError> {
    #[cfg(not(windows))]
    {
        Err(PlatformError::UnsupportedPlatform)
    }
    #[cfg(windows)]
    {
        Ok(AdvancedAuditObservation {
            subcategories: observation(platform::query()),
        })
    }
}

/// One raw policy entry: GUID as an integer, display name, and auditing flags.
#[cfg(any(windows, test))]
struct RawSubcategory {
    guid: u128,
    name: Option<String>,
    flags: u32,
}

/// Map the Win32 query result; `Err` carries the Win32 error code.
#[cfg(any(windows, test))]
fn observation(
    result: Result<Vec<RawSubcategory>, u32>,
) -> Observation<Vec<AuditSubcategoryObservation>> {
    const ERROR_ACCESS_DENIED: u32 = 5;
    const ERROR_PRIVILEGE_NOT_HELD: u32 = 1314;
    match result {
        Ok(rows) if rows.len() > MAX_AUDIT_SUBCATEGORIES => Observation::Truncated,
        // Windows defines more than fifty subcategories.
        Ok(rows) if rows.len() < 10 => Observation::Unparsed,
        Ok(rows) => rows
            .into_iter()
            .map(subcategory)
            .collect::<Option<Vec<_>>>()
            .map_or(Observation::Unparsed, Observation::Present),
        Err(ERROR_ACCESS_DENIED | ERROR_PRIVILEGE_NOT_HELD) => Observation::AccessDenied,
        Err(code) => Observation::Failed {
            exit_code: code.cast_signed(),
        },
    }
}

#[cfg(any(windows, test))]
fn subcategory(raw: RawSubcategory) -> Option<AuditSubcategoryObservation> {
    const SUCCESS: u32 = 1;
    const FAILURE: u32 = 2;
    const NONE: u32 = 4;
    if raw.flags & !(SUCCESS | FAILURE | NONE) != 0 {
        return None;
    }
    let guid = guid_text(raw.guid);
    Some(AuditSubcategoryObservation {
        display_name: raw.name.unwrap_or_else(|| guid.clone()),
        success: raw.flags & SUCCESS != 0,
        failure: raw.flags & FAILURE != 0,
        guid,
    })
}

#[cfg(any(windows, test))]
fn guid_text(guid: u128) -> String {
    let hex = format!("{guid:032x}");
    format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    )
}

#[cfg(windows)]
mod platform {
    #![allow(unsafe_code)]

    use super::{MAX_AUDIT_SUBCATEGORIES, RawSubcategory};
    use std::ffi::c_void;
    use windows::Win32::Foundation::GetLastError;
    use windows::core::{GUID, PWSTR};

    /// `AUDIT_POLICY_INFORMATION` from `ntsecapi.h`.
    #[repr(C)]
    struct AuditPolicyInformation {
        subcategory: GUID,
        auditing: u32,
        category: GUID,
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn AuditEnumerateSubCategories(
            category: *const GUID,
            retrieve_all: u8,
            subcategories: *mut *mut GUID,
            count: *mut u32,
        ) -> u8;
        fn AuditQuerySystemPolicy(
            subcategories: *const GUID,
            count: u32,
            policy: *mut *mut AuditPolicyInformation,
        ) -> u8;
        fn AuditLookupSubCategoryNameW(subcategory: *const GUID, name: *mut PWSTR) -> u8;
        fn AuditFree(buffer: *mut c_void);
    }

    struct AuditBuffer<T>(*mut T);

    impl<T> Drop for AuditBuffer<T> {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: the pointer was allocated by an `Audit*` function and is freed once.
                unsafe { AuditFree(self.0.cast()) };
            }
        }
    }

    fn last_error() -> u32 {
        // SAFETY: reads the calling thread's last-error value.
        unsafe { GetLastError() }.0
    }

    pub(super) fn query() -> Result<Vec<RawSubcategory>, u32> {
        let mut guids = AuditBuffer::<GUID>(std::ptr::null_mut());
        let mut count = 0_u32;
        // SAFETY: a null category with `retrieve_all` lists every subcategory.
        if unsafe {
            AuditEnumerateSubCategories(std::ptr::null(), 1, &raw mut guids.0, &raw mut count)
        } == 0
        {
            return Err(last_error());
        }
        let length = usize::try_from(count).unwrap_or(usize::MAX);
        if guids.0.is_null() || length > MAX_AUDIT_SUBCATEGORIES {
            return Ok(Vec::new());
        }
        let mut policy = AuditBuffer::<AuditPolicyInformation>(std::ptr::null_mut());
        // SAFETY: `guids` holds `count` entries returned by the enumeration above.
        if unsafe { AuditQuerySystemPolicy(guids.0, count, &raw mut policy.0) } == 0 {
            return Err(last_error());
        }
        if policy.0.is_null() {
            return Ok(Vec::new());
        }
        // SAFETY: a successful query returns one entry for each requested GUID.
        let entries = unsafe { std::slice::from_raw_parts(policy.0, length) };
        Ok(entries
            .iter()
            .map(|entry| RawSubcategory {
                guid: entry.subcategory.to_u128(),
                name: name(&entry.subcategory),
                flags: entry.auditing,
            })
            .collect())
    }

    fn name(subcategory: &GUID) -> Option<String> {
        let mut name = PWSTR::null();
        // SAFETY: `subcategory` is a live GUID and `name` receives an allocation.
        let found = unsafe { AuditLookupSubCategoryNameW(subcategory, &raw mut name) };
        let buffer = AuditBuffer(name.0);
        if found == 0 || buffer.0.is_null() {
            return None;
        }
        // SAFETY: the lookup returns a nul-terminated string that `buffer` keeps alive.
        unsafe { name.to_string() }.ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rows(flags: u32) -> Vec<RawSubcategory> {
        (0..10)
            .map(|index| RawSubcategory {
                guid: 0x0cce_9215_69ae_11d9_bed3_5050_5450_3030 + (index << 96),
                name: Some("Anmelden".into()),
                flags,
            })
            .collect()
    }

    #[test]
    fn flags_are_read_independently_of_the_display_language() {
        let Observation::Present(found) = observation(Ok(rows(3))) else {
            panic!("rows expected");
        };
        assert_eq!(found[0].guid, "0cce9215-69ae-11d9-bed3-505054503030");
        assert!(found[0].success && found[0].failure);
        let Observation::Present(off) = observation(Ok(rows(4))) else {
            panic!("rows expected");
        };
        assert!(!off[0].success && !off[0].failure);
        assert_eq!(observation(Ok(rows(8))), Observation::Unparsed);
    }

    #[test]
    fn failed_queries_stay_explicit() {
        assert_eq!(observation(Err(1314)), Observation::AccessDenied);
        assert_eq!(observation(Err(87)), Observation::Failed { exit_code: 87 });
        assert_eq!(observation(Ok(Vec::new())), Observation::Unparsed);
    }

    #[test]
    fn non_windows_acquisition_is_explicitly_unsupported() {
        #[cfg(not(windows))]
        assert!(matches!(
            audit_advanced_policy(),
            Err(PlatformError::UnsupportedPlatform)
        ));
    }
}
