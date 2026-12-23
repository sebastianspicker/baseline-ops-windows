//! Keeps a native result that exceeds the domain's typed-value limits usable.
//!
//! The plan facts and the audit result then carry a digest of the full value, which still binds
//! the plan to the same data, together with a bounded summary.

use baselineops_capabilities::{SemanticPlan, plan_observed};
use baselineops_domain::{
    CapabilityId, FindingId, FindingStatus, FindingV3, JsonMap, Severity, canonical_json_digest,
};
use serde_json::{Map, Value, json};

const MARKER: &str = "oversized_observation";
const MAX_COUNTS: usize = 64;
const MAX_FINDINGS: usize = 200;
/// Leaves room below the 4096-node limit for the documents that wrap a summary.
const MAX_FINDING_NODES: usize = 2_048;

/// Whether the domain accepts the value two levels inside a typed map.
fn fits(value: &Value) -> bool {
    let Ok(capability) = CapabilityId::new("v3.engine.bounds") else {
        return false;
    };
    FindingV3 {
        id: FindingId::new(),
        capability,
        action_id: None,
        code: "bounds".into(),
        status: FindingStatus::Info,
        severity: Severity::Info,
        message: "bounds".into(),
        observed_at: chrono::Utc::now(),
        evidence: JsonMap::from([("outer".into(), json!({ "inner": value }))]),
    }
    .validate()
    .is_ok()
}

/// The value itself when it fits, otherwise its digest and summary.
pub(crate) fn bounded(value: Value) -> Result<Value, String> {
    if fits(&value) {
        return Ok(value);
    }
    let digest = canonical_json_digest(&value).map_err(|error| error.to_string())?;
    let mut counts = Map::new();
    count_arrays(&value, "", &mut counts);
    let judged = value.get("findings").and_then(Value::as_array);
    let all = judged.map(Vec::as_slice).unwrap_or_default();
    let kept = kept_findings(all);
    // Left-out records were judged in full; left-out findings, or a result without any, were not reported.
    let complete = judged.is_some() && kept.len() == all.len();
    let findings = std::iter::once(summary_notice(complete))
        .chain(kept)
        .collect::<Vec<_>>();
    Ok(json!({
        MARKER: true,
        "full_result_digest": digest,
        "counts": counts,
        "findings_total": all.len(),
        "findings": findings,
    }))
}

fn count_arrays(value: &Value, path: &str, counts: &mut Map<String, Value>) {
    match value {
        Value::Array(items) if counts.len() < MAX_COUNTS => {
            counts.insert(path.chars().take(200).collect(), json!(items.len()));
        }
        Value::Object(members) => {
            for (key, member) in members {
                let separator = if path.is_empty() { "" } else { "." };
                count_arrays(member, &format!("{path}{separator}{key}"), counts);
            }
        }
        _ => {}
    }
}

/// States that records were left out: plain information as long as every finding is kept.
fn summary_notice(complete: bool) -> Value {
    let (status, severity, message) = if complete {
        (
            "info",
            "info",
            "The result exceeds the size limit; its digest, counts, and all findings are kept.",
        )
    } else {
        (
            "warning",
            "low",
            "The result exceeds the size limit; its digest and counts are kept, but not every finding.",
        )
    };
    json!({
        "code": "ENG-ResultSummarized",
        "status": status,
        "severity": severity,
        "message": message,
        "evidence": {},
    })
}

/// The worst findings that fit.
fn kept_findings(all: &[Value]) -> Vec<Value> {
    let mut ordered = all.iter().collect::<Vec<_>>();
    ordered.sort_by_key(|finding| finding_order(finding));
    let mut kept = Vec::new();
    let mut nodes = 0;
    for finding in ordered {
        nodes += node_count(finding);
        if kept.len() >= MAX_FINDINGS || nodes > MAX_FINDING_NODES || !fits(finding) {
            break;
        }
        kept.push(finding.clone());
    }
    kept
}

fn finding_order(finding: &Value) -> u8 {
    match finding.get("status").and_then(Value::as_str) {
        Some("fail") => 0,
        Some("error") => 1,
        Some("warning") => 2,
        _ => 3,
    }
}

fn node_count(value: &Value) -> usize {
    1 + match value {
        Value::Array(items) => items.iter().map(node_count).sum(),
        Value::Object(members) => members.values().map(node_count).sum(),
        _ => 0,
    }
}

/// The proposal for a captured observation. A summarized one, or a proposal that would itself
/// exceed the limits, proposes no change and says so.
pub(crate) fn semantic_plan(
    capability: &str,
    parameters: &Value,
    native: &Value,
) -> Result<SemanticPlan, String> {
    if native.get(MARKER).is_some() {
        return Ok(unplanned(native.clone()));
    }
    let plan = plan_observed(capability, parameters, native)?;
    let serialized = serde_json::to_value(&plan).map_err(|error| error.to_string())?;
    if fits(&serialized) {
        return Ok(plan);
    }
    bounded(serialized).map(unplanned)
}

fn unplanned(result: Value) -> SemanticPlan {
    SemanticPlan::Observation {
        result,
        reason: "The observation exceeds the size limit; it was not planned and no change is proposed.",
    }
}

#[cfg(test)]
#[path = "result_bounds_tests.rs"]
mod tests;
