//! Pure check that a Windows path taken from a profile stays on a local drive.

const DEVICE_NAMES: [&str; 22] = [
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

/// Whether `path` is `X:\...` without UNC, device, stream, wildcard, `.` or `..` parts.
pub(crate) fn is_local_absolute(path: &str) -> bool {
    let path = path.replace('/', r"\");
    let mut characters = path.chars();
    let drive = characters.next().is_some_and(|c| c.is_ascii_alphabetic());
    let Some(rest) = path.get(1..).and_then(|tail| tail.strip_prefix(r":\")) else {
        return false;
    };
    drive && plain_parts(rest)
}

/// A local absolute file path, also below the machine-fixed Windows folder variables.
pub(crate) fn is_local_log_file(path: &str) -> bool {
    if path.ends_with(['\\', '/']) {
        return false;
    }
    let lower = path.to_ascii_lowercase().replace('/', r"\");
    [r"%systemroot%\", r"%windir%\"]
        .iter()
        .find_map(|prefix| lower.strip_prefix(prefix))
        .map_or_else(|| is_local_absolute(path), plain_parts)
}

fn plain_parts(rest: &str) -> bool {
    !rest.contains(|c: char| c.is_control() || r#":<>"|?*%"#.contains(c))
        && rest.split('\\').all(plain_part)
}

fn plain_part(part: &str) -> bool {
    let stem = part.split('.').next().unwrap_or_default().trim_end();
    part != "."
        && part != ".."
        && !DEVICE_NAMES
            .iter()
            .any(|name| stem.eq_ignore_ascii_case(name))
}

/// Windows compares paths without case.
pub(crate) fn same_path(left: &str, right: &str) -> bool {
    left.to_lowercase() == right.to_lowercase()
}
