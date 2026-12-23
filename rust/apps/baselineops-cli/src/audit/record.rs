//! Turns each target's outcome into its action, finding and the run's status.

use anyhow::Result;
use baselineops_capabilities::{CapabilityDescriptor, CapabilityOutcome};
use baselineops_domain::{
    ActionId, ActionResultV3, ActionStatus, CapabilityId, FindingId, FindingStatus, FindingV3,
    NativeFindings, ProfileStepV3, ResultStatus, Severity,
};
use baselineops_engine::worse_status;
use chrono::{DateTime, Utc};
use std::collections::BTreeMap;

/// One target while it runs; a profile step keeps its step ID.
pub(super) struct Action {
    id: ActionId,
    capability: CapabilityId,
    started_at: DateTime<Utc>,
}

impl Action {
    pub(super) fn start(descriptor: &CapabilityDescriptor, step: Option<&ProfileStepV3>) -> Self {
        Self {
            id: step.map_or_else(ActionId::new, |step| step.step_id),
            capability: CapabilityId::try_from(descriptor.id).expect("catalog IDs are valid"),
            started_at: Utc::now(),
        }
    }
}

pub(super) struct AuditAccumulator {
    pub(super) status: ResultStatus,
    pub(super) findings: Vec<FindingV3>,
    pub(super) actions: Vec<ActionResultV3>,
}

/// How one action is recorded.
struct Record<'a> {
    action_status: ActionStatus,
    result_status: ResultStatus,
    finding: (FindingStatus, Severity),
    message: &'a str,
    evidence: serde_json::Value,
    native_result: serde_json::Value,
}

impl AuditAccumulator {
    pub(super) fn new(capacity: usize) -> Self {
        Self {
            actions: Vec::with_capacity(capacity),
            findings: Vec::with_capacity(capacity),
            status: ResultStatus::Completed,
        }
    }

    pub(super) fn outcome(
        &mut self,
        action: &Action,
        outcome: CapabilityOutcome,
    ) -> Result<ActionStatus> {
        Ok(match outcome {
            CapabilityOutcome::Completed { result } => self.completed(action, result),
            CapabilityOutcome::Unsupported { reason } => self.push(
                action,
                Record {
                    action_status: ActionStatus::Blocked,
                    result_status: ResultStatus::Unsupported,
                    finding: (FindingStatus::Skipped, Severity::Info),
                    message: "native audit is unavailable",
                    evidence: serde_json::to_value(reason)?,
                    native_result: serde_json::json!({}),
                },
            ),
            CapabilityOutcome::Failed { message, .. } => self.failed(action, &message),
        })
    }

    pub(super) fn skipped(&mut self, action: &Action, reason: &str) -> ActionStatus {
        self.push(
            action,
            Record {
                action_status: ActionStatus::Skipped,
                result_status: ResultStatus::Warnings,
                finding: (FindingStatus::Skipped, Severity::Low),
                message: "native audit was skipped",
                evidence: serde_json::json!({ "reason": reason }),
                native_result: serde_json::json!({ "reason": reason }),
            },
        )
    }

    /// The action takes the status and severity of its worst finding.
    fn completed(&mut self, action: &Action, result: serde_json::Value) -> ActionStatus {
        let Some(findings) = NativeFindings::of(&result) else {
            return self.failed(action, "the capability returned a result without findings");
        };
        let (action_status, result_status, finding, message) = match findings.worst {
            Some(worst) => (
                ActionStatus::Findings,
                ResultStatus::Warnings,
                worst,
                "audit completed with incomplete or adverse evidence",
            ),
            None => (
                ActionStatus::Succeeded,
                ResultStatus::Completed,
                (FindingStatus::Info, Severity::Info),
                "audit observation collected",
            ),
        };
        self.push(
            action,
            Record {
                action_status,
                result_status,
                finding,
                message,
                evidence: result.clone(),
                native_result: result,
            },
        )
    }

    fn failed(&mut self, action: &Action, error: &str) -> ActionStatus {
        self.push(
            action,
            Record {
                action_status: ActionStatus::Failed,
                result_status: ResultStatus::ExecutionFailed,
                finding: (FindingStatus::Error, Severity::High),
                message: "native audit failed",
                evidence: serde_json::json!({ "error": error }),
                native_result: serde_json::json!({}),
            },
        )
    }

    fn push(&mut self, action: &Action, record: Record<'_>) -> ActionStatus {
        self.status = worse_status(self.status, record.result_status);
        let (status, severity) = record.finding;
        self.findings.push(FindingV3 {
            id: FindingId::new(),
            capability: action.capability.clone(),
            action_id: Some(action.id),
            code: format!("{}.observation", action.capability),
            status,
            severity,
            message: record.message.into(),
            observed_at: Utc::now(),
            evidence: BTreeMap::from([("result".into(), record.evidence)]),
        });
        self.actions.push(ActionResultV3 {
            action_id: action.id,
            capability: action.capability.clone(),
            status: record.action_status,
            started_at: action.started_at,
            completed_at: Utc::now(),
            metadata: BTreeMap::from([("native_result".into(), record.native_result)]),
        });
        record.action_status
    }
}
