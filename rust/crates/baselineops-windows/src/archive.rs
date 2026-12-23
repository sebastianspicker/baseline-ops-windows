use crate::PlatformError;
use std::fs;
use std::io::{Read, Seek};
use std::path::{Path, PathBuf};

mod extract;

/// Quotas for extracting an untrusted package or evidence archive.
#[derive(Clone, Copy, Debug)]
pub struct ArchivePolicy {
    /// Maximum number of regular files.
    pub max_files: usize,
    /// Maximum uncompressed size of one file.
    pub max_file_bytes: u64,
    /// Maximum total uncompressed bytes.
    pub max_total_bytes: u64,
    /// Maximum path depth below the extraction root.
    pub max_depth: usize,
}

impl Default for ArchivePolicy {
    fn default() -> Self {
        Self {
            max_files: 4096,
            max_file_bytes: 128 * 1024 * 1024,
            max_total_bytes: 512 * 1024 * 1024,
            max_depth: 16,
        }
    }
}

/// One regular file of an inspected archive, as its central directory describes it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ArchiveMember {
    /// Position of the member in the archive.
    pub index: usize,
    /// Validated relative path with forward slashes.
    pub path: String,
    /// Uncompressed size that the archive declares.
    pub size_bytes: u64,
}

/// Apply the name, link, encryption, and quota rules of extraction without writing anything.
///
/// # Errors
///
/// Returns an error when a member violates a quota or path rule, is a link or
/// special file, is encrypted, or cannot be opened.
pub fn inspect_zip_safely<R: Read + Seek>(
    archive: &mut zip::ZipArchive<R>,
    policy: ArchivePolicy,
) -> Result<Vec<ArchiveMember>, PlatformError> {
    reject_entry_count(archive.len(), policy)?;
    extract::inspect(archive, policy)
}

/// Whether a `/`-separated relative name is already in the only form Windows reads it as.
#[must_use]
pub fn is_canonical_relative_name(name: &str) -> bool {
    !name.contains('\\')
        && extract::validate_entry_name(name, usize::MAX)
            .is_ok_and(|clean| clean.to_string_lossy().replace('\\', "/") == name)
}

fn reject_entry_count(entries: usize, policy: ArchivePolicy) -> Result<(), PlatformError> {
    if entries > policy.max_files.saturating_mul(2) {
        return Err(PlatformError::ArchiveRejected(
            "archive contains too many entries".into(),
        ));
    }
    Ok(())
}

/// Extract a ZIP after rejecting ambiguous names, links, traversal, and quota abuse.
///
/// # Errors
///
/// Returns an error when the archive is malformed, violates a quota or path rule,
/// contains a link or special file, or cannot be extracted safely.
pub fn extract_zip_safely(
    reader: impl Read + Seek,
    destination: impl AsRef<Path>,
    policy: ArchivePolicy,
) -> Result<Vec<PathBuf>, PlatformError> {
    let destination = destination.as_ref();
    fs::create_dir_all(destination)?;
    let destination = fs::canonicalize(destination)?;
    if !destination.is_dir() {
        return Err(PlatformError::ArchiveRejected(
            "destination is not a directory".into(),
        ));
    }

    let mut archive = zip::ZipArchive::new(reader)
        .map_err(|error| PlatformError::ArchiveRejected(error.to_string()))?;
    reject_entry_count(archive.len(), policy)?;

    extract::entries(&mut archive, &destination, policy)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Cursor, Write};
    use zip::write::SimpleFileOptions;

    fn archive_with(name: &str, bytes: &[u8]) -> Vec<u8> {
        let mut buffer = Cursor::new(Vec::new());
        {
            let mut writer = zip::ZipWriter::new(&mut buffer);
            writer
                .start_file(name, SimpleFileOptions::default())
                .expect("member");
            writer.write_all(bytes).expect("content");
            writer.finish().expect("finish");
        }
        buffer.into_inner()
    }

    #[test]
    fn inspection_applies_the_extraction_rules_without_writing() {
        let inspect = |name: &str| {
            let mut archive =
                zip::ZipArchive::new(Cursor::new(archive_with(name, b"{}"))).expect("archive");
            inspect_zip_safely(&mut archive, ArchivePolicy::default())
        };
        assert_eq!(
            inspect("eventlogs\\System.evtx").expect("member")[0].path,
            "eventlogs/System.evtx"
        );
        for name in ["../escape", "..\\escape", "CON.txt", "data:stream", "a. /b"] {
            assert!(inspect(name).is_err(), "{name}");
        }
    }

    #[test]
    fn inspection_rejects_a_file_that_is_also_a_directory() {
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for name in ["proofs", "proofs-x", "Proofs/a.json"] {
            writer
                .start_file(name, SimpleFileOptions::default())
                .expect("member");
        }
        let mut archive = zip::ZipArchive::new(writer.finish().expect("finish")).expect("archive");
        assert!(inspect_zip_safely(&mut archive, ArchivePolicy::default()).is_err());
    }

    #[test]
    fn canonical_names_have_one_spelling() {
        assert!(is_canonical_relative_name("nested/receipt.txt"));
        for name in [
            "a//b", "a/./b", "a/b.", "a/b ", "nul.txt", "a\\b", "../a", "",
        ] {
            assert!(!is_canonical_relative_name(name), "{name:?}");
        }
    }

    #[test]
    fn extracts_a_regular_member() {
        let bytes = archive_with("schemas/profile.json", b"{}");
        let root = tempfile::tempdir().expect("root");
        let paths = extract_zip_safely(Cursor::new(bytes), root.path(), ArchivePolicy::default())
            .expect("extract");
        assert_eq!(paths.len(), 1);
        assert_eq!(fs::read(&paths[0]).expect("read"), b"{}");
    }

    fn set_unix_mode(bytes: &mut [u8], mode: u32) {
        let central = bytes
            .windows(4)
            .position(|part| part == b"PK\x01\x02")
            .expect("central header");
        bytes[central + 5] = 3; // ZIP creator system: Unix.
        bytes[central + 38..central + 42].copy_from_slice(&(mode << 16).to_le_bytes());
    }

    #[test]
    fn rejects_a_symlink_member_without_touching_its_target() {
        let mut bytes = archive_with("link", b"../outside");
        set_unix_mode(&mut bytes, 0o120_777);
        let root = tempfile::tempdir().expect("root");
        let destination = root.path().join("destination");
        let outside = root.path().join("outside");
        fs::write(&outside, b"keep").expect("outside control");
        assert!(
            extract_zip_safely(Cursor::new(bytes), &destination, ArchivePolicy::default()).is_err()
        );
        assert!(fs::symlink_metadata(destination.join("link")).is_err());
        assert_eq!(fs::read(outside).expect("outside unchanged"), b"keep");
    }

    #[cfg(unix)]
    #[test]
    fn extraction_does_not_preserve_privileged_permission_bits() {
        use std::os::unix::fs::PermissionsExt;

        let mut bytes = archive_with("regular", b"content");
        set_unix_mode(&mut bytes, 0o107_755);
        let root = tempfile::tempdir().expect("root");
        let paths = extract_zip_safely(Cursor::new(bytes), root.path(), ArchivePolicy::default())
            .expect("extract");
        assert_eq!(
            fs::metadata(&paths[0])
                .expect("metadata")
                .permissions()
                .mode()
                & 0o7_000,
            0
        );
        assert_eq!(fs::read(&paths[0]).expect("read"), b"content");
    }

    #[test]
    fn preserves_a_non_ascii_member_name() {
        let bytes = archive_with("résumé.json", b"content");
        let root = tempfile::tempdir().expect("root");
        let paths = extract_zip_safely(Cursor::new(bytes), root.path(), ArchivePolicy::default())
            .expect("extract");
        assert_eq!(
            paths,
            [fs::canonicalize(root.path())
                .expect("canonical root")
                .join("résumé.json")]
        );
        assert_eq!(fs::read(&paths[0]).expect("read"), b"content");
    }

    #[test]
    fn rejects_traversal_and_reserved_names() {
        for name in [
            "../escape",
            "CON.txt",
            "data:stream",
            "conin$",
            "CONOUT$.log",
            "com\u{b9}",
            "COM\u{b2}.txt",
            "COM\u{b3}",
            "lpt\u{b9}.dat",
            "LPT\u{b2}",
            "LPT\u{b3}.txt",
            "CON .txt",
            "nul  .log",
        ] {
            let bytes = archive_with(name, b"x");
            let root = tempfile::tempdir().expect("root");
            assert!(
                extract_zip_safely(Cursor::new(bytes), root.path(), ArchivePolicy::default())
                    .is_err()
            );
        }
    }

    #[test]
    fn rejects_quota_before_creating_an_output_parent() {
        let bytes = archive_with("later/member.bin", b"too large");
        let root = tempfile::tempdir().expect("root");
        let policy = ArchivePolicy {
            max_file_bytes: 1,
            ..ArchivePolicy::default()
        };
        assert!(extract_zip_safely(Cursor::new(bytes), root.path(), policy).is_err());
        assert!(!root.path().join("later").exists());
    }
}
