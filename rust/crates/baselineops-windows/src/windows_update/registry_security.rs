//! Decides whether a registry key can be changed only by trusted accounts.

#[cfg(windows)]
use {
    crate::{PlatformError, trust::verify_registry_writers},
    windows::Win32::Foundation::HANDLE,
    windows::Win32::System::Registry::{HKEY, HKEY_LOCAL_MACHINE},
};

const KEY_SET_VALUE: u32 = 0x0000_0002;
const KEY_CREATE_SUB_KEY: u32 = 0x0000_0004;
const KEY_CREATE_LINK: u32 = 0x0000_0020;
const DELETE: u32 = 0x0001_0000;
const WRITE_DAC: u32 = 0x0004_0000;
const WRITE_OWNER: u32 = 0x0008_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const GENERIC_ALL: u32 = 0x1000_0000;
const MUTATION_RIGHTS: u32 = KEY_SET_VALUE
    | KEY_CREATE_SUB_KEY
    | KEY_CREATE_LINK
    | DELETE
    | WRITE_DAC
    | WRITE_OWNER
    | GENERIC_WRITE
    | GENERIC_ALL;

#[cfg(windows)]
pub(super) fn verify_hive_root() -> Result<(), PlatformError> {
    verify_key_security(HKEY_LOCAL_MACHINE)
}

#[cfg(windows)]
pub(super) fn verify_key(key: &super::native::Key) -> Result<(), PlatformError> {
    verify_key_security(key.raw())
}

/// Every key on the path is checked on its own, so an entry that only new subkeys inherit
/// is judged where it takes effect.
#[cfg(windows)]
fn verify_key_security(key: HKEY) -> Result<(), PlatformError> {
    verify_registry_writers(HANDLE(key.0), MUTATION_RIGHTS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trust::ace::grants_any_right;

    const CONTAINER_INHERIT: u8 = 0x02;
    const INHERIT_ONLY: u8 = 0x08;
    const INHERITED: u8 = 0x10;

    fn entry(ace_type: u8, flags: u8, mask: u32) -> Vec<u8> {
        let mut ace = vec![ace_type, flags, 20, 0];
        ace.extend(mask.to_le_bytes());
        // S-1-5-11, authenticated users
        ace.extend([1, 1, 0, 0, 0, 0, 0, 5, 11, 0, 0, 0]);
        ace
    }

    fn changes_the_key(ace_type: u8, flags: u8, mask: u32) -> bool {
        grants_any_right(&entry(ace_type, flags, mask), MUTATION_RIGHTS).expect("well-formed")
    }

    #[test]
    fn mutation_mask_covers_registry_content_replacement_and_security() {
        for right in [
            KEY_SET_VALUE,
            KEY_CREATE_SUB_KEY,
            KEY_CREATE_LINK,
            DELETE,
            WRITE_DAC,
            WRITE_OWNER,
            GENERIC_WRITE,
            GENERIC_ALL,
        ] {
            assert!(changes_the_key(0, 0, right));
        }
        for right in [0x0000_0001, 0x0000_0008, 0x0000_0010, 0x0002_0000] {
            assert!(!changes_the_key(0, 0, right));
        }
    }

    #[test]
    fn an_inherited_entry_counts_on_the_key_where_it_takes_effect() {
        // The template on the parent key gives no access there, its copy on the subkey does.
        let template = INHERIT_ONLY | CONTAINER_INHERIT;
        assert!(!changes_the_key(0, template, KEY_SET_VALUE));
        assert!(changes_the_key(0, INHERITED, KEY_SET_VALUE));
        assert!(changes_the_key(
            0,
            INHERITED | CONTAINER_INHERIT,
            GENERIC_ALL
        ));
    }

    #[test]
    fn a_deny_entry_grants_nothing() {
        assert!(!changes_the_key(1, 0, GENERIC_ALL));
    }
}
