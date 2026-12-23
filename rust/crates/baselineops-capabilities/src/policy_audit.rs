//! Common audit result of the capabilities whose planners read the raw observation.

use crate::PolicyFinding;
use baselineops_domain::{FindingStatus, JsonMap, Severity};
use serde::Serialize;
use serde_json::json;

/// Native evidence together with what it says about the desired state.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct PolicyAudit<O> {
    /// Native input evidence, unchanged; planners read it.
    pub observation: O,
    /// One finding per drifted or unreadable field; empty when compliant.
    pub findings: Vec<PolicyFinding>,
}

/// One setting that was read and differs from its desired value.
pub(crate) fn drift(
    code: &'static str,
    field: impl Serialize,
    observed: impl Serialize,
    desired: impl Serialize,
) -> PolicyFinding {
    let field = json!(field);
    PolicyFinding {
        code,
        status: FindingStatus::Fail,
        severity: Severity::High,
        message: format!("{} differs from its desired value.", label(&field)),
        evidence: JsonMap::from([
            ("field".into(), field),
            ("observed".into(), json!(observed)),
            ("desired".into(), json!(desired)),
        ]),
    }
}

/// One setting that could not be read; it is never counted as compliant.
pub(crate) fn unreadable(
    code: &'static str,
    field: impl Serialize,
    observed: impl Serialize,
) -> PolicyFinding {
    let field = json!(field);
    PolicyFinding {
        code,
        status: FindingStatus::Error,
        severity: Severity::High,
        message: format!("{} could not be checked.", label(&field)),
        evidence: JsonMap::from([
            ("field".into(), field),
            ("observed".into(), json!(observed)),
        ]),
    }
}

fn label(field: &serde_json::Value) -> String {
    field
        .as_str()
        .map_or_else(|| field.to_string(), str::to_owned)
}
