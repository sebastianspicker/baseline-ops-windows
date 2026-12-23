//! Bounded access-list walk and the decision which entries make an object unsafe.
//!
//! This module works on bytes only, so its rules are tested on every host.

use crate::PlatformError;

pub(super) const ACL_HEADER_SIZE: usize = 8;
pub(super) const ACCESS_ACE_PREFIX_SIZE: usize = 8;
pub(super) const SID_HEADER_SIZE: usize = 8;
const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
const ACCESS_DENIED_ACE_TYPE: u8 = 1;
/// The entry is only a template for new children and gives no access to the object itself.
const INHERIT_ONLY_ACE: u8 = 0x08;
const ACE_HEADER_SIZE: usize = 4;
const SID_SUBAUTHORITY_SIZE: usize = 4;
const SID_REVISION: u8 = 1;
const SID_MAX_SUBAUTHORITIES: usize = 15;
const DWORD_SIZE: usize = 4;

const FILE_WRITE_DATA: u32 = 0x0000_0002;
const FILE_APPEND_DATA: u32 = 0x0000_0004;
const FILE_WRITE_EA: u32 = 0x0000_0010;
const FILE_DELETE_CHILD: u32 = 0x0000_0040;
const FILE_WRITE_ATTRIBUTES: u32 = 0x0000_0100;
const DELETE: u32 = 0x0001_0000;
const WRITE_DAC: u32 = 0x0004_0000;
const WRITE_OWNER: u32 = 0x0008_0000;
const GENERIC_ALL: u32 = 0x1000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;

// READ_CONTROL and FILE_EXECUTE/FILE_TRAVERSE are not mutation rights.
const REPLACE_RIGHTS: u32 =
    DELETE | WRITE_DAC | WRITE_OWNER | FILE_DELETE_CHILD | GENERIC_ALL | GENERIC_WRITE;
const WRITE_RIGHTS: u32 =
    REPLACE_RIGHTS | FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES;

/// Rights that an account outside the trusted set must not hold on an object.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum WriterPolicy {
    /// No change of any kind.
    NoWrite,
    /// New children are allowed, as Windows grants them on `C:\ProgramData`, but no
    /// existing child may be removed, replaced, or taken over. Only for that folder.
    NoReplace,
}

impl WriterPolicy {
    const fn forbidden_rights(self) -> u32 {
        match self {
            Self::NoWrite => WRITE_RIGHTS,
            Self::NoReplace => REPLACE_RIGHTS,
        }
    }
}

/// Returns whether this entry gives its account a forbidden right on the object itself.
pub(super) fn grants_forbidden_right(
    ace: &[u8],
    policy: WriterPolicy,
) -> Result<bool, PlatformError> {
    grants_any_right(ace, policy.forbidden_rights())
}

/// Returns whether this entry gives its account one of `rights` on the object itself.
/// Inherited entries count like all others; only templates for new children do not.
pub(crate) fn grants_any_right(ace: &[u8], rights: u32) -> Result<bool, PlatformError> {
    let [ace_type, flags, ..] = ace else {
        return Err(trust_error("DACL ACE is smaller than its header"));
    };
    Ok(*ace_type == ACCESS_ALLOWED_ACE_TYPE
        && flags & INHERIT_ONLY_ACE == 0
        && read_u32(ace, ACE_HEADER_SIZE)? & rights != 0)
}

pub(super) fn walk_acl_aces(
    acl: &[u8],
    mut visitor: impl FnMut(&[u8]) -> Result<(), PlatformError>,
) -> Result<(), PlatformError> {
    let ace_count = validated_acl_header(acl)?;
    let mut offset = ACL_HEADER_SIZE;
    for _ in 0..ace_count {
        let (ace, end) = bounded_ace(acl, offset)?;
        reject_unsupported_ace(ace[0])?;
        validate_sid_bytes(&ace[ACCESS_ACE_PREFIX_SIZE..])?;
        visitor(ace)?;
        offset = end;
    }
    Ok(())
}

fn validated_acl_header(acl: &[u8]) -> Result<usize, PlatformError> {
    if acl.len() < ACL_HEADER_SIZE {
        return Err(trust_error("DACL is smaller than its required header"));
    }
    if usize::from(read_u16(acl, 2)?) != acl.len() {
        return Err(trust_error("DACL extent does not match its declared size"));
    }
    Ok(usize::from(read_u16(acl, 4)?))
}

fn bounded_ace(acl: &[u8], offset: usize) -> Result<(&[u8], usize), PlatformError> {
    let header = ace_header(acl, offset)?;
    let ace_length = validated_ace_length(header)?;
    let end = ace_end(offset, ace_length)?;
    let ace = acl
        .get(offset..end)
        .ok_or_else(|| trust_error("DACL ACE exceeds the declared DACL size"))?;
    Ok((ace, end))
}

fn validated_ace_length(header: &[u8]) -> Result<usize, PlatformError> {
    let ace_length = usize::from(read_u16(header, 2)?);
    if ace_length < ACCESS_ACE_PREFIX_SIZE || !ace_length.is_multiple_of(DWORD_SIZE) {
        return Err(trust_error("DACL ACE has an invalid size or alignment"));
    }
    Ok(ace_length)
}

fn ace_header(acl: &[u8], offset: usize) -> Result<&[u8], PlatformError> {
    let end = offset
        .checked_add(ACE_HEADER_SIZE)
        .ok_or_else(|| trust_error("DACL ACE offset overflows this process"))?;
    acl.get(offset..end)
        .ok_or_else(|| trust_error("DACL ACE header exceeds the declared DACL size"))
}

fn ace_end(offset: usize, ace_length: usize) -> Result<usize, PlatformError> {
    offset
        .checked_add(ace_length)
        .ok_or_else(|| trust_error("DACL ACE size overflows this process"))
}

fn reject_unsupported_ace(ace_type: u8) -> Result<(), PlatformError> {
    if ace_type != ACCESS_ALLOWED_ACE_TYPE && ace_type != ACCESS_DENIED_ACE_TYPE {
        return Err(trust_error(
            "DACL contains an unsupported ACE type; cannot prove writer policy",
        ));
    }
    Ok(())
}

fn validate_sid_bytes(sid: &[u8]) -> Result<(), PlatformError> {
    let sid_length = sid_length(sid)?;
    if sid_length > sid.len() {
        return Err(trust_error("DACL ACE SID exceeds the declared ACE size"));
    }
    Ok(())
}

pub(super) fn sid_length(sid: &[u8]) -> Result<usize, PlatformError> {
    let header = sid_header(sid)?;
    if header[0] != SID_REVISION {
        return Err(trust_error("SID has an unsupported revision"));
    }
    let subauthorities = usize::from(header[1]);
    if subauthorities > SID_MAX_SUBAUTHORITIES {
        return Err(trust_error("SID has too many subauthorities"));
    }
    sid_size(subauthorities)
}

fn sid_header(sid: &[u8]) -> Result<&[u8], PlatformError> {
    sid.get(..SID_HEADER_SIZE)
        .ok_or_else(|| trust_error("SID is smaller than its required header"))
}

fn sid_size(subauthorities: usize) -> Result<usize, PlatformError> {
    let suffix = subauthorities
        .checked_mul(SID_SUBAUTHORITY_SIZE)
        .ok_or_else(|| trust_error("SID size overflows this process"))?;
    SID_HEADER_SIZE
        .checked_add(suffix)
        .ok_or_else(|| trust_error("SID size overflows this process"))
}

pub(super) fn read_u16(bytes: &[u8], offset: usize) -> Result<u16, PlatformError> {
    let value = bytes
        .get(
            offset..offset.checked_add(2).ok_or_else(|| {
                trust_error("security descriptor field offset overflows this process")
            })?,
        )
        .ok_or_else(|| trust_error("security descriptor field exceeds its declared extent"))?;
    Ok(u16::from_le_bytes([value[0], value[1]]))
}

fn read_u32(bytes: &[u8], offset: usize) -> Result<u32, PlatformError> {
    let value = bytes
        .get(
            offset..offset.checked_add(DWORD_SIZE).ok_or_else(|| {
                trust_error("security descriptor field offset overflows this process")
            })?,
        )
        .ok_or_else(|| trust_error("security descriptor field exceeds its declared extent"))?;
    Ok(u32::from_le_bytes([value[0], value[1], value[2], value[3]]))
}

pub(super) fn trust_error(reason: &str) -> PlatformError {
    PlatformError::TrustFailure(reason.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILE_GENERIC_READ: u32 = 0x0012_0089;
    const FILE_GENERIC_EXECUTE: u32 = 0x0012_00a0;
    /// `(CI)(WD,AD,WEA,WA)`, which BUILTIN\Users hold on a stock `C:\ProgramData`.
    const PROGRAM_DATA_USERS: u32 =
        FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES;

    fn ace(ace_type: u8, flags: u8, rights: u32) -> Vec<u8> {
        let mut ace = vec![ace_type, flags, 16, 0];
        ace.extend_from_slice(&rights.to_le_bytes());
        ace.extend_from_slice(&[SID_REVISION, 0, 0, 0, 0, 0, 0, 3]);
        ace
    }

    fn acl(entries: &[Vec<u8>]) -> Vec<u8> {
        let mut acl = vec![0_u8; ACL_HEADER_SIZE];
        acl.extend(entries.concat());
        let size = u16::try_from(acl.len()).expect("test ACL fits a u16");
        acl[2..4].copy_from_slice(&size.to_le_bytes());
        acl[4..6].copy_from_slice(&u16::try_from(entries.len()).expect("count").to_le_bytes());
        acl
    }

    fn forbidden(flags: u8, rights: u32, policy: WriterPolicy) -> bool {
        grants_forbidden_right(&ace(ACCESS_ALLOWED_ACE_TYPE, flags, rights), policy)
            .expect("well-formed entry")
    }

    #[test]
    fn every_content_and_security_change_is_forbidden() {
        for rights in [
            FILE_WRITE_DATA,
            FILE_APPEND_DATA,
            FILE_WRITE_EA,
            FILE_DELETE_CHILD,
            FILE_WRITE_ATTRIBUTES,
            DELETE,
            WRITE_DAC,
            WRITE_OWNER,
            GENERIC_ALL,
            GENERIC_WRITE,
        ] {
            assert!(forbidden(0, rights, WriterPolicy::NoWrite));
        }
        for rights in [FILE_GENERIC_READ, FILE_GENERIC_EXECUTE] {
            assert!(!forbidden(0, rights, WriterPolicy::NoWrite));
        }
    }

    #[test]
    fn an_inherit_only_entry_does_not_apply_to_the_object_itself() {
        // Windows grants CREATOR OWNER full control this way on `C:\Program Files`.
        let container_and_object = 0x03;
        assert!(!forbidden(
            INHERIT_ONLY_ACE | container_and_object,
            GENERIC_ALL,
            WriterPolicy::NoWrite
        ));
        assert!(forbidden(
            container_and_object,
            GENERIC_ALL,
            WriterPolicy::NoWrite
        ));
    }

    #[test]
    fn only_the_program_data_policy_allows_new_children() {
        let inherited_by_containers = 0x02;
        assert!(forbidden(
            inherited_by_containers,
            PROGRAM_DATA_USERS,
            WriterPolicy::NoWrite
        ));
        assert!(!forbidden(
            inherited_by_containers,
            PROGRAM_DATA_USERS,
            WriterPolicy::NoReplace
        ));
        for rights in [
            FILE_DELETE_CHILD,
            DELETE,
            WRITE_DAC,
            WRITE_OWNER,
            GENERIC_ALL,
            GENERIC_WRITE,
        ] {
            assert!(forbidden(
                0,
                PROGRAM_DATA_USERS | rights,
                WriterPolicy::NoReplace
            ));
        }
    }

    #[test]
    fn a_deny_entry_never_grants_a_right() {
        let entry = ace(ACCESS_DENIED_ACE_TYPE, 0, GENERIC_ALL);
        assert!(!grants_forbidden_right(&entry, WriterPolicy::NoWrite).expect("entry"));
        assert!(grants_forbidden_right(&[0], WriterPolicy::NoWrite).is_err());
    }

    #[test]
    fn walker_visits_every_bounded_entry() {
        let acl = acl(&[ace(0, 0, 1), ace(1, 0, 2)]);
        let mut observed = Vec::new();
        walk_acl_aces(&acl, |ace| {
            observed.push(read_u32(ace, ACE_HEADER_SIZE)?);
            Ok(())
        })
        .expect("well-formed ACL must be accepted");
        assert_eq!(observed, [1, 2]);
    }

    #[test]
    fn walker_rejects_an_entry_without_a_complete_sid() {
        let mut acl = acl(&[ace(0, 0, 0)]);
        acl[ACL_HEADER_SIZE + 9] = 15;
        assert!(walk_acl_aces(&acl, |_| Ok(())).is_err());
    }

    #[test]
    fn walker_rejects_truncated_and_unsupported_entries() {
        let mut truncated = acl(&[ace(0, 0, 0)]);
        truncated[ACL_HEADER_SIZE + 2..ACL_HEADER_SIZE + 4].copy_from_slice(&8_u16.to_le_bytes());
        truncated.truncate(ACL_HEADER_SIZE + 8);
        let size = u16::try_from(truncated.len()).expect("test ACL fits a u16");
        truncated[2..4].copy_from_slice(&size.to_le_bytes());
        assert!(walk_acl_aces(&truncated, |_| Ok(())).is_err());

        let unsupported = acl(&[ace(0x42, 0, 0)]);
        assert!(walk_acl_aces(&unsupported, |_| Ok(())).is_err());
    }
}
