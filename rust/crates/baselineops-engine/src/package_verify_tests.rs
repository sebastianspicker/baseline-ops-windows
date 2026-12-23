use super::*;
use std::io::{Cursor, Write};
use zip::write::SimpleFileOptions;

const SIGNER: &str = "CN=BaselineOps Test";
const SIGNATURE: &[u8] = b"fixture signature";
const PAYLOADS: [(&str, &[u8]); 3] = [
    ("bin/baselineops.exe", b"cli"),
    ("bin/baselineops-gui.exe", b"gui"),
    ("bin/baselineops-worker.exe", b"worker"),
];

struct Detached;
impl DetachedSignatureVerifier for Detached {
    fn verify(&self, _: &[u8], signature: &[u8], _: &str) -> Result<(), PackageError> {
        if signature == SIGNATURE {
            Ok(())
        } else {
            Err(PackageError::Signature("fixture rejected".into()))
        }
    }
}

/// Refuses the executable whose content is `gui` when told to.
struct Executables {
    reject_gui: bool,
}
impl SignatureVerifier for Executables {
    fn verify(&self, executable: &Path, _: &str) -> Result<(), PackageError> {
        if self.reject_gui && fs::read(executable)? == b"gui" {
            return Err(PackageError::Signature("unsigned executable".into()));
        }
        Ok(())
    }
}

/// A valid package with `changes` applied to its members: new content, or `None` to leave one out.
fn package(signer: &str, changes: &[(&str, Option<&[u8]>)]) -> tempfile::NamedTempFile {
    let manifest = PackageManifestV1 {
        schema_version: "1.0".into(),
        product: "BaselineOps for Windows".into(),
        package_version: "3.0.0".into(),
        target: "x86_64-pc-windows-msvc".into(),
        signer_subject: signer.into(),
        files: PAYLOADS
            .iter()
            .map(|(path, bytes)| ManifestFile {
                path: (*path).into(),
                size_bytes: bytes.len() as u64,
                sha256: Sha256Digest::of_bytes(bytes),
            })
            .collect(),
    };
    let manifest = serde_json::to_vec(&manifest).expect("manifest");
    let mut members: BTreeMap<&str, Option<&[u8]>> = PAYLOADS
        .iter()
        .map(|(name, content)| (*name, Some(*content)))
        .collect();
    members.insert(MANIFEST_PATH, Some(&manifest));
    members.insert(MANIFEST_SIGNATURE_PATH, Some(SIGNATURE));
    for (name, content) in changes {
        members.insert(name, *content);
    }
    let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
    for (name, content) in members {
        if let Some(content) = content {
            zip.start_file(name, SimpleFileOptions::default())
                .expect("member");
            zip.write_all(content).expect("content");
        }
    }
    let mut file = tempfile::NamedTempFile::new().expect("package");
    file.write_all(&zip.finish().expect("finish").into_inner())
        .expect("write");
    file
}

fn verify(
    package: &tempfile::NamedTempFile,
    reject_gui: bool,
) -> Result<PackageVerification, PackageError> {
    verify_package(
        package.path(),
        SIGNER,
        &Detached,
        &Executables { reject_gui },
    )
}

#[test]
fn an_unchanged_package_verifies() {
    let verified = verify(&package(SIGNER, &[]), false).expect("verified");
    assert_eq!(verified.verified_files, 3);
}

#[test]
fn changed_extra_and_missing_files_are_inventory_mismatches() {
    for change in [
        ("bin/baselineops.exe", Some(b"CLI".as_slice())),
        ("bin/extra.dll", Some(b"extra".as_slice())),
        ("bin/baselineops-worker.exe", None),
    ] {
        let error = verify(&package(SIGNER, &[change]), false).expect_err(change.0);
        assert!(
            matches!(error, PackageError::InventoryMismatch(_)),
            "{}: {error}",
            change.0
        );
    }
}

#[test]
fn missing_wrong_and_foreign_signatures_are_rejected() {
    for (name, package, reject_gui) in [
        (
            "no manifest signature",
            package(SIGNER, &[(MANIFEST_SIGNATURE_PATH, None)]),
            false,
        ),
        (
            "wrong manifest signature",
            package(SIGNER, &[(MANIFEST_SIGNATURE_PATH, Some(b"forged"))]),
            false,
        ),
        ("signer mismatch", package("CN=Someone Else", &[]), false),
        ("unsigned executable", package(SIGNER, &[]), true),
    ] {
        let error = verify(&package, reject_gui).expect_err(name);
        assert!(
            matches!(error, PackageError::Signature(_)),
            "{name}: {error}"
        );
    }
}
