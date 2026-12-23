//! Shell-free, bounded support-bundle archive parser. Nothing is extracted: the two JSON files are
//! read into memory and every other member is taken from the central directory.

use baselineops_capabilities::{
    BundleArtifact, CapabilityDescriptor, CapabilityExecutor, CapabilityOutcome, CapabilityRequest,
    EXPECTED_PROOFS, KbStatus, MAX_JSON_BYTES, MAX_SUMMARY_ITEMS, Operation, ProofObservation,
    SupportBundleParserAudit, SupportBundleParserObservation, SupportBundleParserParameters,
    SupportBundleSummary, evaluate_support_bundle_parser,
};
use baselineops_windows::{
    ArchiveMember, ArchivePolicy, PathPolicy, PlatformError, inspect_zip_safely,
};
use std::{
    fs,
    fs::File,
    io::Read,
    path::{Path, PathBuf},
};
use zip::ZipArchive;

const MAX_ARCHIVE_BYTES: u64 = 256 * 1024 * 1024;
const MAX_ARCHIVE_ENTRIES: usize = 2_048;
const MAX_MEMBER_BYTES: u64 = 128 * 1024 * 1024;
const MAX_TOTAL_BYTES: u64 = 512 * 1024 * 1024;
const MAX_COMPRESSION_RATIO: u64 = 100;
const MAX_PATH_BYTES: usize = 4_096;
/// Smaller members may compress further: nearly empty event logs are mostly zero bytes.
const RATIO_CHECK_ABOVE_BYTES: u64 = 10 * 1024 * 1024;

/// Native executor for capability 10.
pub struct SupportBundleParserExecutor;

impl CapabilityExecutor for SupportBundleParserExecutor {
    fn execute(
        &self,
        descriptor: &'static CapabilityDescriptor,
        request: CapabilityRequest<'_>,
    ) -> CapabilityOutcome {
        if request.operation != Operation::Audit {
            return failed(descriptor, "support-bundle parser is read-only");
        }
        let result = (|| {
            let parameters: SupportBundleParserParameters =
                serde_json::from_value(request.parameters.clone()).map_err(|error| {
                    PlatformError::TrustFailure(format!(
                        "invalid support-bundle parameters: {error}"
                    ))
                })?;
            serde_json::to_value(parse_support_bundle(&parameters)?)
                .map_err(|error| PlatformError::TrustFailure(error.to_string()))
        })();
        match result {
            Ok(result) => CapabilityOutcome::Completed { result },
            Err(error) => failed(descriptor, &error.to_string()),
        }
    }
}

/// Parses the newest local bundle without writing anything.
///
/// No archive content is executed or extracted.
///
/// # Errors
///
/// Returns an error when a path, ZIP member, quota, or the summary is
/// untrusted, malformed, incomplete, or unavailable.
pub fn parse_support_bundle(
    parameters: &SupportBundleParserParameters,
) -> Result<SupportBundleParserAudit, PlatformError> {
    let support_dir = canonical_directory(&parameters.support_dir, "support directory")?;
    let bundle = newest_bundle(&support_dir, &PathPolicy::new(&support_dir)?)?;
    let mut opened = open_archive(&bundle)?;
    let observation = observe_bundle(&bundle, &mut opened)?;
    Ok(evaluate_support_bundle_parser(observation))
}

struct OpenedArchive {
    archive: ZipArchive<File>,
    archive_bytes: u64,
    members: Vec<ArchiveMember>,
}

fn open_archive(path: &Path) -> Result<OpenedArchive, PlatformError> {
    let file = File::open(path)?;
    let archive_bytes = file.metadata()?.len();
    check_archive_size(archive_bytes)?;
    let mut archive = ZipArchive::new(file).map_err(|error| rejected(error.to_string()))?;
    let members = checked_members(&mut archive)?;
    Ok(OpenedArchive {
        archive,
        archive_bytes,
        members,
    })
}

fn checked_members(archive: &mut ZipArchive<File>) -> Result<Vec<ArchiveMember>, PlatformError> {
    if archive.len() > MAX_ARCHIVE_ENTRIES {
        return Err(rejected("archive has too many entries"));
    }
    preflight_members(archive)?;
    let policy = ArchivePolicy {
        max_files: MAX_ARCHIVE_ENTRIES,
        max_file_bytes: MAX_MEMBER_BYTES,
        max_total_bytes: MAX_TOTAL_BYTES,
        max_depth: 16,
    };
    inspect_zip_safely(archive, policy)
}

fn observe_bundle(
    bundle: &Path,
    opened: &mut OpenedArchive,
) -> Result<SupportBundleParserObservation, PlatformError> {
    let summary = read_summary(opened)?;
    let (kb_status, kb_status_rejection) = match read_kb_status(opened) {
        Ok(status) => (status, None),
        Err(error) => (None, Some(error.to_string())),
    };
    let members = bundle_members(&opened.members);
    Ok(SupportBundleParserObservation {
        bundle_name: bundle_name(bundle)?,
        bundle_path: bundle.to_path_buf(),
        archive_bytes: opened.archive_bytes,
        proofs: observe_proofs(&summary, &members),
        event_logs: event_logs(&members),
        artifacts: artifacts(&members),
        kb_status,
        kb_status_rejection,
        summary,
    })
}

fn read_summary(opened: &mut OpenedArchive) -> Result<SupportBundleSummary, PlatformError> {
    let member = opened
        .members
        .iter()
        .find(|member| member.path.eq_ignore_ascii_case("Summary.json"))
        .ok_or_else(|| rejected("archive lacks a root Summary.json"))?;
    let summary = read_json(&mut opened.archive, member, "Summary.json")?;
    validate_summary(&summary)?;
    Ok(summary)
}

fn read_kb_status(opened: &mut OpenedArchive) -> Result<Option<KbStatus>, PlatformError> {
    opened
        .members
        .iter()
        .find(|member| leaf(&member.path).eq_ignore_ascii_case("KBStatus.json"))
        .map(|member| read_json(&mut opened.archive, member, "KBStatus.json"))
        .transpose()
}

fn read_json<T>(
    archive: &mut ZipArchive<File>,
    member: &ArchiveMember,
    label: &str,
) -> Result<T, PlatformError>
where
    T: for<'de> serde::Deserialize<'de>,
{
    read_member(archive, member)
        .and_then(|bytes| parse_object(&bytes))
        .map_err(|reason| rejected(format!("invalid {label}: {reason}")))
}

fn read_member(archive: &mut ZipArchive<File>, member: &ArchiveMember) -> Result<Vec<u8>, String> {
    if member.size_bytes > MAX_JSON_BYTES {
        return Err("it exceeds the byte limit".into());
    }
    let mut bytes = Vec::new();
    archive
        .by_index(member.index)
        .map_err(|error| error.to_string())?
        .take(MAX_JSON_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| error.to_string())?;
    if u64::try_from(bytes.len()).ok() != Some(member.size_bytes) {
        return Err("its size differs from the archive directory".into());
    }
    Ok(bytes)
}

fn parse_object<T>(bytes: &[u8]) -> Result<T, String>
where
    T: for<'de> serde::Deserialize<'de>,
{
    let text = std::str::from_utf8(bytes).map_err(|_| "it is not UTF-8")?;
    // Windows PowerShell 5.1 starts UTF-8 files with a byte-order mark.
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    // serde would also fill a structure from an array.
    if !text.trim_start().starts_with('{') {
        return Err("it is not a JSON object".into());
    }
    serde_json::from_str(text).map_err(|error| error.to_string())
}

fn rejected(reason: impl Into<String>) -> PlatformError {
    PlatformError::ArchiveRejected(reason.into())
}

fn canonical_directory(path: &Path, label: &str) -> Result<PathBuf, PlatformError> {
    if path.as_os_str().to_string_lossy().len() > MAX_PATH_BYTES {
        return Err(PlatformError::TrustFailure(format!(
            "{label} path is too long"
        )));
    }
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || has_windows_reparse_attribute(&metadata) {
        return Err(PlatformError::UntrustedPath {
            path: path.into(),
            reason: format!("{label} cannot be a reparse point or symbolic link"),
        });
    }
    let canonical = fs::canonicalize(path)?;
    if !canonical.is_dir() {
        return Err(PlatformError::UntrustedPath {
            path: canonical,
            reason: format!("{label} is not a directory"),
        });
    }
    Ok(canonical)
}

#[cfg(windows)]
fn has_windows_reparse_attribute(metadata: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    metadata.file_attributes() & 0x400 != 0
}

#[cfg(not(windows))]
const fn has_windows_reparse_attribute(_: &fs::Metadata) -> bool {
    false
}

fn newest_bundle(root: &Path, policy: &PathPolicy) -> Result<PathBuf, PlatformError> {
    let candidates = fs::read_dir(root)?
        .map(|entry| bundle_candidate(&entry?, policy))
        .collect::<Result<Vec<_>, _>>()?;
    candidates
        .into_iter()
        .flatten()
        .max_by_key(|(modified, _)| *modified)
        .map(|(_, path)| path)
        .ok_or_else(|| PlatformError::TrustFailure("no SupportBundle-*.zip was found".into()))
}

fn bundle_candidate(
    entry: &fs::DirEntry,
    policy: &PathPolicy,
) -> Result<Option<(std::time::SystemTime, PathBuf)>, PlatformError> {
    if !is_bundle_name(&entry.file_name().to_string_lossy()) {
        return Ok(None);
    }
    let file = policy.existing_file(entry.path())?;
    Ok(Some((fs::metadata(&file)?.modified()?, file)))
}

fn is_bundle_name(name: &str) -> bool {
    let folded = name.to_ascii_lowercase();
    folded.starts_with("supportbundle-")
        && Path::new(&folded)
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("zip"))
}

fn bundle_name(path: &Path) -> Result<String, PlatformError> {
    path.file_name()
        .and_then(|name| name.to_str())
        .map(str::to_owned)
        .ok_or_else(|| PlatformError::TrustFailure("selected bundle name is not Unicode".into()))
}

fn preflight_members<R: std::io::Read + std::io::Seek>(
    archive: &mut zip::ZipArchive<R>,
) -> Result<(), PlatformError> {
    let mut total = 0_u64;
    for index in 0..archive.len() {
        let entry = archive
            .by_index(index)
            .map_err(|error| PlatformError::ArchiveRejected(error.to_string()))?;
        total = preflight_member(&entry, total)?;
    }
    Ok(())
}

fn check_archive_size(archive_bytes: u64) -> Result<(), PlatformError> {
    if archive_bytes > MAX_ARCHIVE_BYTES {
        return Err(PlatformError::ArchiveRejected(
            "archive exceeds compressed-size quota".into(),
        ));
    }
    Ok(())
}

fn preflight_member<R: std::io::Read>(
    entry: &zip::read::ZipFile<'_, R>,
    total: u64,
) -> Result<u64, PlatformError> {
    check_member_size(entry.size())?;
    check_compression_ratio(entry.size(), entry.compressed_size())?;
    checked_total(total, entry.size())
}

fn check_member_size(size: u64) -> Result<(), PlatformError> {
    if size > MAX_MEMBER_BYTES {
        return Err(PlatformError::ArchiveRejected(
            "archive member exceeds byte quota".into(),
        ));
    }
    Ok(())
}

fn checked_total(total: u64, size: u64) -> Result<u64, PlatformError> {
    let total = total
        .checked_add(size)
        .ok_or_else(|| PlatformError::ArchiveRejected("archive size overflow".into()))?;
    if total > MAX_TOTAL_BYTES {
        return Err(PlatformError::ArchiveRejected(
            "archive exceeds total byte quota".into(),
        ));
    }
    Ok(total)
}

fn check_compression_ratio(size: u64, compressed_size: u64) -> Result<(), PlatformError> {
    if size <= RATIO_CHECK_ABOVE_BYTES {
        return Ok(());
    }
    if compressed_size == 0 || size / compressed_size > MAX_COMPRESSION_RATIO {
        return Err(PlatformError::ArchiveRejected(
            "archive member exceeds compression-ratio quota".into(),
        ));
    }
    Ok(())
}

fn validate_summary(summary: &SupportBundleSummary) -> Result<(), PlatformError> {
    let lists = [
        summary.errors.as_slice(),
        summary.notes.as_slice(),
        summary.outputs.as_slice(),
        summary.expected_proofs.as_deref().unwrap_or_default(),
    ];
    if lists.iter().any(|items| items.len() > MAX_SUMMARY_ITEMS)
        || summary.records.len() > MAX_SUMMARY_ITEMS
    {
        return Err(PlatformError::ArchiveRejected(
            "summary list exceeds item quota".into(),
        ));
    }
    if lists
        .iter()
        .flat_map(|items| items.iter())
        .any(|value| value.len() > 8_192)
    {
        return Err(PlatformError::ArchiveRejected(
            "summary string exceeds byte quota".into(),
        ));
    }
    Ok(())
}

fn bundle_members(members: &[ArchiveMember]) -> Vec<BundleArtifact> {
    members
        .iter()
        .map(|member| BundleArtifact {
            kind: "archive_member".into(),
            relative_path: member.path.clone(),
            size_bytes: member.size_bytes,
        })
        .collect()
}

/// A bundle's own list narrows the fixed proofs to those its collector was configured for.
fn expected_proofs(summary: &SupportBundleSummary) -> impl Iterator<Item = &'static str> {
    EXPECTED_PROOFS.into_iter().filter(|proof| {
        summary
            .expected_proofs
            .as_ref()
            .is_none_or(|listed| listed.iter().any(|name| name == proof))
    })
}

fn observe_proofs(
    summary: &SupportBundleSummary,
    members: &[BundleArtifact],
) -> Vec<ProofObservation> {
    expected_proofs(summary)
        .map(|expected| {
            let member = members
                .iter()
                .find(|member| leaf(&member.relative_path) == expected);
            ProofObservation {
                file_name: expected.into(),
                present_by_file: member.is_some(),
                present_by_output: summary
                    .outputs
                    .iter()
                    .any(|output| output.contains(expected)),
                relative_path: member.map(|member| member.relative_path.clone()),
            }
        })
        .collect()
}

fn event_logs(members: &[BundleArtifact]) -> Vec<BundleArtifact> {
    members
        .iter()
        .filter(|member| {
            member.relative_path.starts_with("eventlogs/")
                && member.relative_path.to_ascii_lowercase().ends_with(".evtx")
        })
        .map(|member| BundleArtifact {
            kind: "event_log".into(),
            relative_path: member.relative_path.clone(),
            size_bytes: member.size_bytes,
        })
        .collect()
}

fn artifacts(members: &[BundleArtifact]) -> Vec<BundleArtifact> {
    members
        .iter()
        .filter(|member| {
            member.relative_path == "Summary.json"
                || leaf(&member.relative_path) == "KBStatus.json"
                || EXPECTED_PROOFS.contains(&leaf(&member.relative_path))
                || (member.relative_path.starts_with("eventlogs/")
                    && member.relative_path.to_ascii_lowercase().ends_with(".evtx"))
        })
        .cloned()
        .collect()
}

fn leaf(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn failed(descriptor: &'static CapabilityDescriptor, message: &str) -> CapabilityOutcome {
    CapabilityOutcome::Failed {
        capability_id: descriptor.id.into(),
        message: message.into(),
    }
}

#[cfg(test)]
#[path = "support_bundle_parser_tests.rs"]
mod tests;
