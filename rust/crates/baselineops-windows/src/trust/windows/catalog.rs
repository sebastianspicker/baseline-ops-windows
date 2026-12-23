//! Signature check for Windows components that are listed in a system catalog.
//!
//! Many files in System32 have no signature of their own. A catalog that Microsoft signed
//! lists their hashes. The caller has already checked path, owner, and access list.

use super::authenticode::{TrustSubject, TrustVerification};
use crate::PlatformError;
use std::marker::PhantomData;
use std::mem::size_of;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::Security::Cryptography::Catalog::{
    CATALOG_INFO, CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2,
    CryptCATAdminEnumCatalogFromHash, CryptCATAdminReleaseCatalogContext,
    CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext,
};
use windows::Win32::Security::WinTrust::{DRIVER_ACTION_VERIFY, WINTRUST_CATALOG_INFO};
use windows::core::{PCWSTR, w};

const SHA256_BYTES: usize = 32;

pub(super) fn verify_member(
    handle: HANDLE,
    path: &[u16],
    expected_subject: &str,
) -> Result<(), PlatformError> {
    let admin = CatalogAdmin::acquire()?;
    let mut hash = admin.hash(handle)?;
    let catalog = Catalog::containing(&admin, &hash)?;
    let catalog_path = catalog.path()?;
    let member_tag = member_tag(&hash);
    let subject = TrustSubject::CatalogMember(
        Box::new(WINTRUST_CATALOG_INFO {
            cbStruct: u32::try_from(size_of::<WINTRUST_CATALOG_INFO>())
                .expect("WINTRUST_CATALOG_INFO size"),
            pcwszCatalogFilePath: PCWSTR(catalog_path.as_ptr()),
            pcwszMemberTag: PCWSTR(member_tag.as_ptr()),
            pcwszMemberFilePath: PCWSTR(path.as_ptr()),
            hMemberFile: handle,
            pbCalculatedFileHash: hash.as_mut_ptr(),
            cbCalculatedFileHash: u32::try_from(hash.len()).expect("SHA-256 size"),
            hCatAdmin: admin.0,
            ..Default::default()
        }),
        PhantomData,
    );
    TrustVerification::open(subject).finish(expected_subject, None)
}

/// The tag of a member is its hash as uppercase hexadecimal text, ending with NUL.
fn member_tag(hash: &[u8]) -> Vec<u16> {
    hash.iter()
        .flat_map(|byte| [byte >> 4, byte & 0x0f])
        .map(|digit| u16::from(b"0123456789ABCDEF"[usize::from(digit)]))
        .chain([0])
        .collect()
}

struct CatalogAdmin(isize);

impl CatalogAdmin {
    fn acquire() -> Result<Self, PlatformError> {
        let mut admin = 0_isize;
        // Selects the catalogs of operating system components.
        let subsystem = DRIVER_ACTION_VERIFY;
        unsafe {
            CryptCATAdminAcquireContext2(
                &raw mut admin,
                Some(&raw const subsystem),
                w!("SHA256"),
                None,
                None,
            )
        }
        .map_err(|error| catalog_error("open the system catalogs", &error))?;
        Ok(Self(admin))
    }

    fn hash(&self, handle: HANDLE) -> Result<[u8; SHA256_BYTES], PlatformError> {
        let mut hash = [0_u8; SHA256_BYTES];
        let mut length = u32::try_from(hash.len()).expect("SHA-256 size");
        unsafe {
            CryptCATAdminCalcHashFromFileHandle2(
                self.0,
                handle,
                &raw mut length,
                Some(hash.as_mut_ptr()),
                None,
            )
        }
        .map_err(|error| catalog_error("hash the system executable", &error))?;
        if usize::try_from(length) != Ok(SHA256_BYTES) {
            return Err(PlatformError::TrustFailure(
                "the catalog hash of the system executable has an unexpected size".into(),
            ));
        }
        Ok(hash)
    }
}

impl Drop for CatalogAdmin {
    fn drop(&mut self) {
        let _ = unsafe { CryptCATAdminReleaseContext(self.0, 0) };
    }
}

struct Catalog<'a> {
    admin: &'a CatalogAdmin,
    context: isize,
}

impl<'a> Catalog<'a> {
    fn containing(admin: &'a CatalogAdmin, hash: &[u8]) -> Result<Self, PlatformError> {
        let context = unsafe { CryptCATAdminEnumCatalogFromHash(admin.0, hash, None, None) };
        if context == 0 {
            return Err(PlatformError::TrustFailure(
                "the system executable has no signature and no system catalog lists it".into(),
            ));
        }
        Ok(Self { admin, context })
    }

    fn path(&self) -> Result<Vec<u16>, PlatformError> {
        let mut info = CATALOG_INFO {
            cbStruct: u32::try_from(size_of::<CATALOG_INFO>()).expect("CATALOG_INFO size"),
            ..Default::default()
        };
        unsafe { CryptCATCatalogInfoFromContext(self.context, &raw mut info, 0) }
            .map_err(|error| catalog_error("read the system catalog path", &error))?;
        let path = info.wszCatalogFile;
        if path[0] == 0 || !path.contains(&0) {
            return Err(PlatformError::TrustFailure(
                "Windows returned an invalid system catalog path".into(),
            ));
        }
        Ok(path.to_vec())
    }
}

impl Drop for Catalog<'_> {
    fn drop(&mut self) {
        let _ = unsafe { CryptCATAdminReleaseCatalogContext(self.admin.0, self.context, 0) };
    }
}

fn catalog_error(operation: &str, error: &windows::core::Error) -> PlatformError {
    PlatformError::TrustFailure(format!("could not {operation}: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn member_tag_is_uppercase_hexadecimal_with_an_end_marker() {
        let tag = member_tag(&[0x0a, 0xff, 0x30]);
        assert_eq!(String::from_utf16(&tag).expect("tag"), "0AFF30\0");
    }

    #[test]
    fn a_windows_tool_is_trusted_and_a_user_file_is_not() {
        let system = super::super::system32_directory().expect("System32");
        super::super::verify_windows_system_executable(&system.join("w32tm.exe"))
            .expect("a Windows component");
        let own = std::env::current_exe().expect("test executable");
        assert!(super::super::verify_windows_system_executable(&own).is_err());
    }
}
