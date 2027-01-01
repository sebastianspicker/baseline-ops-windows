use super::*;

/// Write a file and return it in the spelling that retained readers require.
///
/// On Windows `TEMP` can hold an 8.3 name such as `RUNNER~1`, which differs from
/// the final handle path.
fn resolved_fixture(root: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    fs::write(root.join(name), bytes).expect("write");
    PathPolicy::new(root)
        .expect("policy")
        .existing_file(name)
        .expect("resolve")
}

#[test]
fn policy_rejects_parent_traversal() {
    let root = tempfile::tempdir().expect("root");
    let policy = PathPolicy::new(root.path()).expect("policy");
    assert!(policy.existing_file("../escape.json").is_err());
}

#[test]
fn bounded_reader_rejects_oversized_input() {
    let root = tempfile::tempdir().expect("root");
    let path = root.path().join("large.json");
    fs::write(&path, b"12345").expect("write");
    assert!(matches!(
        read_bounded_utf8(path, 4),
        Err(PlatformError::InputTooLarge { .. })
    ));
}

#[test]
fn retained_reader_uses_the_same_bounded_input_contract() {
    let root = tempfile::tempdir().expect("root");
    let path = resolved_fixture(root.path(), "profile.json", br#"{"schema_version":"v3"}"#);
    assert_eq!(
        read_bounded_utf8_no_follow(&path, 1024).expect("retained read"),
        r#"{"schema_version":"v3"}"#
    );
    assert!(matches!(
        read_bounded_utf8_no_follow(&path, 4),
        Err(PlatformError::InputTooLarge { .. })
    ));
}

#[test]
fn streamed_hash_matches_exact_bytes_and_size() {
    let root = tempfile::tempdir().expect("root");
    let bytes = vec![0x5a; HASH_BUFFER_BYTES * 2 + 17];
    let path = resolved_fixture(root.path(), "resource.bin", &bytes);
    let actual = hash_bounded_file_no_follow(&path, bytes.len() as u64).expect("hash");
    assert_eq!(actual.digest, Sha256Digest::of_bytes(&bytes));
    assert_eq!(actual.size_bytes, bytes.len() as u64);
}

#[test]
fn streamed_hash_accepts_exact_limit_and_rejects_one_more_byte() {
    let root = tempfile::tempdir().expect("root");
    let path = resolved_fixture(root.path(), "bounded.bin", b"12345");
    assert!(hash_bounded_file_no_follow(&path, 5).is_ok());
    assert!(matches!(
        hash_bounded_file_no_follow(&path, 4),
        Err(PlatformError::InputTooLarge { limit: 4, .. })
    ));
}

#[test]
fn streamed_hash_rejects_growth_after_handle_validation() {
    let root = tempfile::tempdir().expect("root");
    let path = root.path().join("growing.bin");
    fs::write(&path, b"1234").expect("write");
    let file = File::open(&path).expect("retained handle");
    OpenOptions::new()
        .append(true)
        .open(&path)
        .expect("append handle")
        .write_all(b"5")
        .expect("grow fixture");
    assert!(matches!(
        hash_bounded_file_from_handle(file, &path, 4),
        Err(PlatformError::InputTooLarge { limit: 4, .. })
    ));
}

#[cfg(unix)]
#[test]
fn streamed_hash_does_not_follow_a_symbolic_link() {
    use std::os::unix::fs::symlink;

    let root = tempfile::tempdir().expect("root");
    let target = root.path().join("target.bin");
    let link = root.path().join("link.bin");
    fs::write(&target, b"fixture").expect("write target");
    symlink(&target, &link).expect("create link");
    assert!(matches!(
        hash_bounded_file_no_follow(link, 1024),
        Err(PlatformError::UntrustedPath { .. })
    ));
}

#[test]
fn retained_identity_rejects_a_final_handle_path_that_changed() {
    assert!(
        validate_retained_identity(
            Path::new(r"C:\trusted\profile.json"),
            Path::new(r"\\?\C:\escaped\profile.json"),
        )
        .is_err()
    );
    assert!(
        validate_retained_identity(
            Path::new(r"C:\trusted\profile.json"),
            Path::new(r"\\?\C:\trusted\profile.json"),
        )
        .is_ok()
    );
}

#[test]
fn retained_identity_rejects_a_short_name_spelling_of_the_same_path() {
    assert!(
        validate_retained_identity(
            Path::new(r"C:\Users\RUNNER~1\profile.json"),
            Path::new(r"\\?\C:\Users\runneradmin\profile.json"),
        )
        .is_err()
    );
}

#[test]
fn atomic_write_replaces_the_complete_file() {
    let root = tempfile::tempdir().expect("root");
    let path = root.path().join("result.json");
    atomic_write(&path, b"first").expect("first");
    atomic_write(&path, b"second").expect("second");
    assert_eq!(fs::read(path).expect("read"), b"second");
}

#[test]
fn atomic_write_accepts_a_bare_file_name() {
    let (parent, temporary) = atomic_paths(Path::new("plan.json")).expect("paths");
    assert_eq!(parent, Path::new("."));
    assert_eq!(temporary.parent(), Some(Path::new(".")));
    sync_directory(&parent).expect("the current directory can be synchronized");
}

#[test]
fn network_and_device_paths_are_refused_before_any_file_access() {
    let root = tempfile::tempdir().expect("root");
    let policy = PathPolicy::new(root.path()).expect("policy");
    for path in [
        r"\\localhost\c$\x",
        r"\/localhost\c$\x",
        r"/\localhost\c$\x",
        r"\\?\UNC\localhost\c$\x",
    ] {
        for error in [
            PathPolicy::new(path).map(|_| ()).expect_err(path),
            policy.existing_file(path).map(|_| ()).expect_err(path),
        ] {
            assert!(
                matches!(&error, PlatformError::UntrustedPath { reason, .. } if reason.contains("UNC")),
                "{path}: {error}"
            );
        }
    }
}

#[test]
fn a_canonical_result_is_accepted_again() {
    let root = tempfile::tempdir().expect("root");
    fs::write(root.path().join("p.json"), b"{}").expect("write");
    let policy = PathPolicy::new(root.path()).expect("policy");
    // On Windows both forms carry the extended prefix `\\?\C:`.
    let resolved = policy.existing_file("p.json").expect("relative");
    assert_eq!(
        policy.existing_file(&resolved).expect("canonical"),
        resolved
    );
}
