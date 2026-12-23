use super::handle_path::OpenedPath;
use crate::PlatformError;
use crate::trust::ace::{
    ACCESS_ACE_PREFIX_SIZE, ACL_HEADER_SIZE, SID_HEADER_SIZE, WriterPolicy, grants_any_right,
    grants_forbidden_right, read_u16, sid_length, trust_error, walk_acl_aces,
};
use std::ffi::c_void;
use std::mem::{align_of, size_of};
use windows::Win32::Foundation::{HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::{
    GetSecurityInfo, SE_FILE_OBJECT, SE_OBJECT_TYPE, SE_REGISTRY_KEY,
};
use windows::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, EqualSid, GetSecurityDescriptorControl,
    GetSecurityDescriptorLength, IsValidSecurityDescriptor, OWNER_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, PSID, SE_DACL_PROTECTED,
};
use windows::core::{PCWSTR, w};

const TRUSTED_INSTALLER_SID: &str =
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
const DWORD_ALIGNMENT: usize = align_of::<u32>();

pub(super) struct TrustedSids {
    system: SidAllocation,
    administrators: SidAllocation,
    trusted_installer: SidAllocation,
}

impl TrustedSids {
    pub(super) fn new() -> Result<Self, PlatformError> {
        Ok(Self {
            system: SidAllocation::from_sddl(w!("S-1-5-18"))?,
            administrators: SidAllocation::from_sddl(w!("S-1-5-32-544"))?,
            trusted_installer: SidAllocation::from_text(TRUSTED_INSTALLER_SID)?,
        })
    }

    fn contains(&self, sid: PSID) -> bool {
        for trusted in [&self.system, &self.administrators, &self.trusted_installer] {
            if unsafe { EqualSid(sid, trusted.sid) }.is_ok() {
                return true;
            }
        }
        false
    }
}

struct SidAllocation {
    sid: PSID,
}

impl SidAllocation {
    fn from_sddl(value: PCWSTR) -> Result<Self, PlatformError> {
        let mut sid = PSID::default();
        unsafe {
            windows::Win32::Security::Authorization::ConvertStringSidToSidW(value, &raw mut sid)
        }
        .map_err(|error| {
            PlatformError::TrustFailure(format!("could not build trusted SID: {error}"))
        })?;
        if sid.is_invalid() {
            return Err(PlatformError::TrustFailure(
                "trusted SID allocation was null".into(),
            ));
        }
        Ok(Self { sid })
    }

    fn from_text(value: &str) -> Result<Self, PlatformError> {
        let mut wide: Vec<u16> = value.encode_utf16().collect();
        wide.push(0);
        Self::from_sddl(PCWSTR(wide.as_ptr()))
    }
}

impl Drop for SidAllocation {
    fn drop(&mut self) {
        let _ = unsafe { LocalFree(Some(HLOCAL(self.sid.0))) };
    }
}

pub(super) fn verify_object_acl(
    object: &OpenedPath,
    trusted_sids: &TrustedSids,
    require_protected_dacl: bool,
) -> Result<(), PlatformError> {
    verify_handle_acl(object.handle(), trusted_sids, require_protected_dacl)
}

pub(super) fn verify_handle_acl(
    handle: windows::Win32::Foundation::HANDLE,
    trusted_sids: &TrustedSids,
    require_protected_dacl: bool,
) -> Result<(), PlatformError> {
    let descriptor = SecurityDescriptor::for_handle(handle)?;
    if require_protected_dacl && !descriptor.dacl_protected()? {
        return Err(trust_error(
            "protected root DACL is not protected from inheritance",
        ));
    }
    descriptor.verify_writers(trusted_sids, WriterPolicy::NoWrite)
}

/// Accepts the stock access list of `C:\ProgramData`, where users may create new children.
/// Everything below it needs [`verify_object_acl`].
pub(super) fn verify_program_data_acl(
    program_data: &OpenedPath,
    trusted_sids: &TrustedSids,
) -> Result<(), PlatformError> {
    SecurityDescriptor::for_handle(program_data.handle())?
        .verify_writers(trusted_sids, WriterPolicy::NoReplace)
}

/// Accepts a registry key when a trusted account owns it and no other account holds `rights`.
/// Reads the raw access list, so inherited entries count as well.
pub(crate) fn verify_registry_writers(
    key: windows::Win32::Foundation::HANDLE,
    rights: u32,
) -> Result<(), PlatformError> {
    SecurityDescriptor::read(key, SE_REGISTRY_KEY)?
        .verify_entries(&TrustedSids::new()?, |ace| grants_any_right(ace, rights))
}

struct SecurityDescriptor {
    owner: PSID,
    dacl: *mut ACL,
    descriptor: PSECURITY_DESCRIPTOR,
    extent: DescriptorExtent,
}

impl SecurityDescriptor {
    fn for_handle(handle: windows::Win32::Foundation::HANDLE) -> Result<Self, PlatformError> {
        Self::read(handle, SE_FILE_OBJECT)
    }

    fn read(
        handle: windows::Win32::Foundation::HANDLE,
        object_type: SE_OBJECT_TYPE,
    ) -> Result<Self, PlatformError> {
        let (owner, dacl, descriptor) = security_info(handle, object_type)?;
        let extent = DescriptorExtent::from_security_descriptor(descriptor)?;
        validate_sid_pointer(extent, owner)?;
        extent.bytes_at(dacl.cast(), size_of::<ACL>(), DWORD_ALIGNMENT)?;
        Ok(Self {
            owner,
            dacl,
            descriptor,
            extent,
        })
    }

    fn verify_writers(
        &self,
        trusted_sids: &TrustedSids,
        policy: WriterPolicy,
    ) -> Result<(), PlatformError> {
        self.verify_entries(trusted_sids, |ace| grants_forbidden_right(ace, policy))
    }

    fn verify_entries(
        &self,
        trusted_sids: &TrustedSids,
        is_forbidden: impl Fn(&[u8]) -> Result<bool, PlatformError>,
    ) -> Result<(), PlatformError> {
        if !trusted_sids.contains(self.owner) {
            return Err(trust_error(
                "protected object owner is not SYSTEM, Administrators, or TrustedInstaller",
            ));
        }
        walk_acl_aces(self.acl_bytes()?, |ace| {
            if is_forbidden(ace)? {
                require_trusted_account(ace, trusted_sids)?;
            }
            Ok(())
        })
    }

    fn acl_bytes(&self) -> Result<&[u8], PlatformError> {
        let acl_header =
            self.extent
                .bytes_at(self.dacl.cast(), ACL_HEADER_SIZE, DWORD_ALIGNMENT)?;
        let acl_size = usize::from(read_u16(acl_header, 2)?);
        if acl_size < ACL_HEADER_SIZE {
            return Err(trust_error("DACL is smaller than its required header"));
        }
        self.extent
            .bytes_at(self.dacl.cast(), acl_size, DWORD_ALIGNMENT)
    }
}

fn security_info(
    handle: windows::Win32::Foundation::HANDLE,
    object_type: SE_OBJECT_TYPE,
) -> Result<(PSID, *mut ACL, PSECURITY_DESCRIPTOR), PlatformError> {
    let mut owner = PSID::default();
    let mut dacl = std::ptr::null_mut();
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    let status = unsafe {
        GetSecurityInfo(
            handle,
            object_type,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            Some(&raw mut owner),
            None,
            Some(&raw mut dacl),
            None,
            Some(&raw mut descriptor),
        )
    };
    if status.0 != 0 || owner.is_invalid() || dacl.is_null() || descriptor.is_invalid() {
        return Err(trust_error("could not obtain an explicit owner and DACL"));
    }
    Ok((owner, dacl, descriptor))
}

impl SecurityDescriptor {
    fn dacl_protected(&self) -> Result<bool, PlatformError> {
        let mut control = 0_u16;
        let mut revision = 0_u32;
        unsafe {
            GetSecurityDescriptorControl(self.descriptor, &raw mut control, &raw mut revision)
        }
        .map_err(|error| trust_error(&format!("could not read DACL control: {error}")))?;
        Ok(control & SE_DACL_PROTECTED.0 != 0)
    }
}

fn require_trusted_account(ace: &[u8], trusted_sids: &TrustedSids) -> Result<(), PlatformError> {
    let sid = PSID(
        ace.as_ptr()
            .wrapping_add(ACCESS_ACE_PREFIX_SIZE)
            .cast_mut()
            .cast::<c_void>(),
    );
    if !trusted_sids.contains(sid) {
        return Err(trust_error(
            "DACL grants write or replacement rights to an untrusted SID",
        ));
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct DescriptorExtent {
    start: usize,
    end: usize,
}

impl DescriptorExtent {
    fn from_security_descriptor(descriptor: PSECURITY_DESCRIPTOR) -> Result<Self, PlatformError> {
        // SAFETY: GetSecurityInfo allocated and returned this descriptor. Validate its
        // structure before asking Windows for the extent, because that API has undefined
        // behavior for an invalid descriptor.
        if !unsafe { IsValidSecurityDescriptor(descriptor) }.as_bool() {
            return Err(trust_error(
                "Windows returned an invalid security descriptor",
            ));
        }
        // SAFETY: IsValidSecurityDescriptor accepted the LocalAlloc-backed descriptor.
        let length = usize::try_from(unsafe { GetSecurityDescriptorLength(descriptor) })
            .map_err(|_| trust_error("security descriptor length does not fit this process"))?;
        Self::new(descriptor.0, length)
            .ok_or_else(|| trust_error("security descriptor has an invalid allocation extent"))
    }

    fn new(start: *mut c_void, length: usize) -> Option<Self> {
        let start = start as usize;
        let end = start.checked_add(length)?;
        (start != 0 && length != 0).then_some(Self { start, end })
    }

    fn bytes_at<'a>(
        self,
        pointer: *const c_void,
        length: usize,
        alignment: usize,
    ) -> Result<&'a [u8], PlatformError> {
        if !self.contains(pointer as usize, length, alignment) {
            return Err(trust_error(
                "security descriptor contains an unaligned or out-of-bounds component",
            ));
        }
        // SAFETY: the checks above prove that the requested byte range lies within the
        // LocalAlloc-backed descriptor extent returned by GetSecurityDescriptorLength.
        Ok(unsafe { std::slice::from_raw_parts(pointer.cast::<u8>(), length) })
    }

    fn contains(self, pointer: usize, length: usize, alignment: usize) -> bool {
        alignment != 0
            && pointer.is_multiple_of(alignment)
            && pointer >= self.start
            && pointer
                .checked_add(length)
                .is_some_and(|end| end <= self.end)
    }
}

fn validate_sid_pointer(extent: DescriptorExtent, sid: PSID) -> Result<(), PlatformError> {
    let header = extent.bytes_at(sid.0, SID_HEADER_SIZE, DWORD_ALIGNMENT)?;
    let sid_length = sid_length(header)?;
    extent.bytes_at(sid.0, sid_length, DWORD_ALIGNMENT)?;
    Ok(())
}

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        let _ = unsafe { LocalFree(Some(HLOCAL(self.descriptor.0))) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trustedinstaller_sid_is_fixed_service_identity() {
        assert!(TRUSTED_INSTALLER_SID.starts_with("S-1-5-80-"));
    }

    #[test]
    fn descriptor_extent_rejects_unaligned_or_out_of_range_components() {
        let extent = DescriptorExtent::new(0x1000_usize as *mut c_void, 32)
            .expect("non-empty non-overflowing extent");
        assert!(extent.contains(0x1004, 8, 4));
        assert!(!extent.contains(0x1002, 8, 4));
        assert!(!extent.contains(0x101c, 8, 4));
    }
}
