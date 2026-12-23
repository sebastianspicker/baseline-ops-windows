//! What the findings of one native observation say, for the applications' exit and status.

use serde_json::Value;

use crate::{FindingStatus, Severity};

/// Findings that say something is wrong or was not checked.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativeFindings {
    /// Number of findings that need attention.
    pub adverse: usize,
    /// Status and severity of the worst of them.
    pub worst: Option<(FindingStatus, Severity)>,
}

impl NativeFindings {
    /// Reads the `findings` array of a native result; `None` when the result has none.
    #[must_use]
    pub fn of(result: &Value) -> Option<Self> {
        let adverse = result
            .get("findings")?
            .as_array()?
            .iter()
            .filter_map(adverse_finding)
            .collect::<Vec<_>>();
        let status = adverse
            .iter()
            .map(|(status, _)| *status)
            .max_by_key(|status| rank(*status));
        let severity = adverse.iter().map(|(_, severity)| *severity).max();
        Some(Self {
            adverse: adverse.len(),
            worst: status.zip(severity),
        })
    }
}

fn rank(status: FindingStatus) -> u8 {
    match status {
        FindingStatus::Fail => 2,
        FindingStatus::Error => 1,
        _ => 0,
    }
}

/// `pass` and `info` are statements about a good state, unless the finding says that
/// something was not established. A finding that cannot be read counts.
fn adverse_finding(finding: &Value) -> Option<(FindingStatus, Severity)> {
    let status = member(finding, "status").unwrap_or(FindingStatus::Warning);
    let severity = member(finding, "severity").unwrap_or(Severity::Medium);
    let good = matches!(status, FindingStatus::Pass | FindingStatus::Info)
        || (severity == Severity::Info
            && !matches!(status, FindingStatus::Error | FindingStatus::Skipped));
    if good && !says_not_established(finding) {
        return None;
    }
    let status = match status {
        FindingStatus::Fail | FindingStatus::Error => status,
        _ => FindingStatus::Warning,
    };
    Some((status, severity.max(Severity::Low)))
}

fn says_not_established(finding: &Value) -> bool {
    let text = |name| {
        finding
            .get(name)
            .and_then(Value::as_str)
            .unwrap_or_default()
    };
    let code = text("code");
    ["NotEvaluated", "Unknown", "Incomplete"]
        .iter()
        .any(|marker| code.contains(marker))
        || text("message")
            .to_ascii_lowercase()
            .contains("not evaluated")
}

fn member<T: serde::de::DeserializeOwned>(finding: &Value, name: &str) -> Option<T> {
    serde_json::from_value(finding.get(name)?.clone()).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn of(findings: &Value) -> NativeFindings {
        NativeFindings::of(&json!({ "findings": findings })).expect("findings array")
    }

    #[test]
    fn pass_and_info_findings_are_not_adverse() {
        let summary = of(&json!([
            {"code": "A-Compliant", "status": "pass", "severity": "low", "message": "ok"},
            {"code": "A-Evidence", "status": "info", "severity": "info", "message": "seen"},
            {"code": "A-Note", "status": "warning", "severity": "info", "message": "seen"},
        ]));
        assert_eq!(summary.adverse, 0);
        assert_eq!(summary.worst, None);
    }

    #[test]
    fn the_worst_finding_decides() {
        let summary = of(&json!([
            {"code": "A", "status": "warning", "severity": "medium", "message": "drift"},
            {"code": "B", "status": "fail", "severity": "high", "message": "drift"},
        ]));
        assert_eq!(summary.adverse, 2);
        assert_eq!(summary.worst, Some((FindingStatus::Fail, Severity::High)));
    }

    #[test]
    fn a_check_that_established_nothing_is_at_least_a_warning() {
        for finding in [
            json!({"code": "A-NotEvaluated", "status": "info", "severity": "info", "message": ""}),
            json!({"code": "A", "status": "info", "severity": "info", "message": "X was not evaluated."}),
            json!({"code": "A", "status": "skipped", "severity": "info", "message": ""}),
            json!({"code": "A"}),
        ] {
            let summary = of(&json!([finding]));
            assert_eq!(summary.adverse, 1, "{finding}");
            assert!(
                summary
                    .worst
                    .is_some_and(|(_, severity)| severity >= Severity::Low)
            );
        }
    }

    #[test]
    fn a_result_without_findings_is_not_judged() {
        assert_eq!(NativeFindings::of(&json!({"healthy": true})), None);
        assert_eq!(NativeFindings::of(&json!({"findings": "none"})), None);
    }
}
