//! Parsers for the bounded `w32tm` and `wecutil` text.

use super::{Observation, WecutilQc};

/// Parse the leap indicator, the first line of `w32tm /query /status`.
///
/// The position and the `N(text)` shape are read, so the display language does not matter.
#[must_use]
pub fn parse_w32tm_leap_indicator(text: &str) -> Observation<u32> {
    text.lines()
        .find(|line| !line.trim().is_empty())
        .and_then(|line| line.split_once(':'))
        .and_then(|(_, value)| value.trim().split_once('('))
        .and_then(|(number, _)| number.trim().parse::<u32>().ok())
        .filter(|indicator| *indicator <= 3)
        .map_or(Observation::Unparsed, Observation::Present)
}

/// Parse the English "Last Sync Error" code; other languages remain unparsed.
#[must_use]
pub fn parse_w32tm_last_sync_error(text: &str) -> Observation<u32> {
    parse_label(text, &["last sync error"])
        .and_then(|value| value.split('(').next()?.trim().parse::<u32>().ok())
        .map_or(Observation::Unparsed, Observation::Present)
}

/// Parse bounded localized `w32tm /query /status /verbose` measurements.
#[must_use]
pub fn parse_w32tm_status(text: &str) -> (Observation<u32>, Observation<i32>) {
    let root = parse_seconds_ms(text, &["root dispersion", "stammdispersion"])
        .map_or(Observation::Unparsed, Observation::Present);
    let phase = parse_signed_seconds_ms(text, &["phase offset", "phasenoffset"])
        .map_or(Observation::Unparsed, Observation::Present);
    (root, phase)
}

/// Parse the indicator-only `wecutil qc /q` output without claiming readiness.
#[must_use]
pub fn parse_wecutil_qc(text: &str) -> WecutilQc {
    let lower = text.to_ascii_lowercase();
    WecutilQc {
        has_output: !text.trim().is_empty(),
        explicit_failure_marker: ["error", "failed", "fehler", "fehlgeschlagen"]
            .iter()
            .any(|marker| lower.contains(marker)),
    }
}

fn parse_label(text: &str, labels: &[&str]) -> Option<String> {
    text.lines().find_map(|line| {
        let (label, value) = line.split_once(':')?;
        labels
            .iter()
            .any(|expected| label.trim().eq_ignore_ascii_case(expected))
            .then(|| value.trim())
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
    })
}

#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn parse_seconds_ms(text: &str, labels: &[&str]) -> Option<u32> {
    parse_label(text, labels)?
        .trim_end_matches(['s', 'S'])
        .trim()
        .parse::<f64>()
        .ok()
        .filter(|value| value.is_finite() && *value >= 0.0 && *value <= 86_400.0)
        .map(|value| (value * 1_000.0).round() as u32)
}

#[allow(clippy::cast_possible_truncation)]
fn parse_signed_seconds_ms(text: &str, labels: &[&str]) -> Option<i32> {
    parse_label(text, labels)?
        .trim_end_matches(['s', 'S'])
        .trim()
        .parse::<f64>()
        .ok()
        .filter(|value| value.is_finite() && value.abs() <= 86_400.0)
        .map(|value| (value * 1_000.0).round() as i32)
}
