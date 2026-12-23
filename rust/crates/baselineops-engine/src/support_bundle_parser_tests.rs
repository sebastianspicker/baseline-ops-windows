use super::*;
use std::io::{Cursor, Write};
use zip::write::SimpleFileOptions;

// The shapes of SB_NewSummary, SB_NewRecord and SB_WriteKbStatus as ConvertTo-Json writes them.
const SUMMARY: &str = r#"{
    "Hostname": "PC01",
    "Time": "2026-05-01T10:00:00",
    "User": "operator",
    "Admin": true,
    "DaysBack": 7,
    "IncludeSec": false,
    "IncludeDef": true,
    "ConfigPath": "C:\\tools\\support-bundle.json",
    "ProofDir": "C:\\ProgramData\\BaselineOpsForWindows\\SupportBundles",
    "Reason": "",
    "ZipPath": null,
    "WorkDir": "C:\\ProgramData\\BaselineOpsForWindows\\SupportBundles\\support\\run",
    "ExpectedProofs": ["SysmonState.json", "FirewallAudit.json"],
    "Records": [
        {"Name": "CopyProof", "Ok": true, "ArtifactPath": "C:\\proofs", "Note": "Copied: SysmonState.json", "Error": "", "Time": "2026-05-01T10:00:01"},
        {"Name": "KBFeed", "Ok": true, "ArtifactPath": "C:\\KBStatus.json", "Note": "Missing Zero-Day KB(s): KB5000001", "Error": "", "Time": "2026-05-01T10:00:02", "MissingZeroDay": "Missing Zero-Day KB(s): KB5000001"}
    ]
}"#;
const KB_STATUS: &str = r#"{
    "CriticalFeedPath": "C:\\tools\\kb-feed.json",
    "Time": "2026-05-01T10:00:02",
    "InstalledHotFixIDs": ["KB5000000"],
    "MissingCritical": [],
    "MissingZeroDay": [{"KB": "KB5000001", "IsZeroDay": true, "Title": "Update"}],
    "Summary": "MissingCritical=0, ZeroDay=1",
    "MethodNote": "InstalledHotFixIDs from Get-HotFix; may not reflect full LCU/SSU state."
}"#;

fn files(members: &[(&str, &[u8])]) -> tempfile::TempDir {
    let source = tempfile::tempdir().expect("source");
    let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
    for (name, content) in members {
        zip.start_file(*name, SimpleFileOptions::default())
            .expect("member");
        zip.write_all(content).expect("content");
    }
    let bytes = zip.finish().expect("finish").into_inner();
    fs::write(source.path().join("SupportBundle-fixture.zip"), bytes).expect("write fixture");
    source
}

fn parse(root: &Path) -> Result<SupportBundleParserAudit, PlatformError> {
    parse_support_bundle(&SupportBundleParserParameters {
        support_dir: root.into(),
    })
}

fn codes(audit: &SupportBundleParserAudit) -> Vec<&'static str> {
    audit.findings.iter().map(|finding| finding.code).collect()
}

#[test]
fn parses_the_bundle_the_collector_writes_with_and_without_a_byte_order_mark() {
    for mark in ["", "\u{feff}"] {
        let summary = format!("{mark}{SUMMARY}");
        let kb = format!("{mark}{KB_STATUS}");
        let source = files(&[
            ("Summary.json", summary.as_bytes()),
            ("KBStatus.json", kb.as_bytes()),
            ("proofs\\SysmonState.json", b"{}"),
            ("eventlogs\\System.evtx", &vec![0; 1024 * 1024]),
        ]);
        let audit = parse(source.path()).expect("v2 bundle");
        let observation = &audit.observation;
        assert_eq!(observation.summary.hostname.as_deref(), Some("PC01"));
        let proofs = observation
            .proofs
            .iter()
            .map(|proof| (proof.file_name.as_str(), proof.present()))
            .collect::<Vec<_>>();
        assert_eq!(
            proofs,
            [("SysmonState.json", true), ("FirewallAudit.json", false)]
        );
        assert_eq!(observation.event_logs.len(), 1);
        assert_eq!(
            observation.kb_status.as_ref().expect("status").installed,
            ["KB5000000"]
        );
        assert_eq!(codes(&audit), ["SB-MissingProof", "SB-MissingZeroDayKB"]);
    }
    let source = files(&[("Summary.json", SUMMARY.as_bytes())]);
    let entries = fs::read_dir(source.path()).expect("list").count();
    parse(source.path()).expect("parse");
    assert_eq!(fs::read_dir(source.path()).expect("list").count(), entries);
}

#[test]
fn a_refused_kb_file_is_a_finding_and_not_a_failed_audit() {
    let large = format!("{{\"Summary\":\"{}\"}}", "x".repeat(2 * 1024 * 1024));
    for kb in [
        "not JSON",
        "[]",
        r#"{"MissingZeroDay":"KB1"}"#,
        large.as_str(),
    ] {
        let source = files(&[
            ("Summary.json", SUMMARY.as_bytes()),
            ("KBStatus.json", kb.as_bytes()),
        ]);
        let audit = parse(source.path()).expect("summary is usable");
        assert!(audit.observation.kb_status.is_none());
        assert!(codes(&audit).contains(&"SB-KbEvidenceRejected"));
    }
}

#[test]
fn rejects_adversarial_zip_members_and_summaries() {
    let summary = SUMMARY.as_bytes();
    for name in ["../Summary.json", "..\\Summary.json", "CON.json"] {
        let source = files(&[("Summary.json", summary), (name, b"{}")]);
        assert!(parse(source.path()).is_err(), "{name}");
    }

    // The writer drops file-type bits from permissions, so a link needs its own call.
    let source = tempfile::tempdir().expect("source");
    let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
    zip.start_file("Summary.json", SimpleFileOptions::default())
        .expect("member");
    zip.write_all(summary).expect("content");
    zip.add_symlink("link", "target", SimpleFileOptions::default())
        .expect("link");
    let bytes = zip.finish().expect("finish").into_inner();
    fs::write(source.path().join("SupportBundle-link.zip"), bytes).expect("write fixture");
    assert!(parse(source.path()).is_err());

    for content in [r#"{"Admin":"yes"}"#, "[]", "not JSON"] {
        let source = files(&[("Summary.json", content.as_bytes())]);
        assert!(parse(source.path()).is_err(), "{content}");
    }
}

#[test]
fn preflight_rejects_duplicates_conflicts_and_limits() {
    let summary = SUMMARY.as_bytes();
    let source = files(&[("Summary.json", summary), ("summary.JSON", summary)]);
    assert!(parse(source.path()).is_err());
    let source = files(&[("Summary.json", summary), ("a", b"1"), ("a/b", b"2")]);
    assert!(parse(source.path()).is_err());

    let bomb = vec![0; 11 * 1024 * 1024];
    let source = files(&[("Summary.json", summary), ("bomb.bin", &bomb)]);
    assert!(parse(source.path()).is_err());

    let source = tempfile::tempdir().expect("source");
    let path = source.path().join("SupportBundle-many.zip");
    let mut zip = zip::ZipWriter::new(File::create(&path).expect("archive"));
    for index in 0..=MAX_ARCHIVE_ENTRIES {
        zip.start_file(format!("proofs/{index}.json"), SimpleFileOptions::default())
            .expect("member");
        zip.write_all(b"{}").expect("content");
    }
    zip.finish().expect("finish");
    assert!(open_archive(&path).is_err());
}
