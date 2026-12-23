use baselineops_domain::{ActionStatus, ResultStatus, ResultV3};
use serde::Serialize;

/// Cross-run report summary.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct AggregateReport {
    /// Number of valid results.
    pub result_count: usize,
    /// Overall status using worst-outcome aggregation.
    pub status: ResultStatus,
    /// Total action outcomes.
    pub action_count: usize,
    /// Total findings.
    pub finding_count: usize,
    /// Total retained artifacts.
    pub artifact_count: usize,
}

/// Aggregate already validated v3 results without discarding duplicates or finding order.
///
/// # Errors
///
/// Returns an error when no results are supplied or any result fails domain validation.
pub fn aggregate(results: &[ResultV3]) -> Result<AggregateReport, ReportError> {
    if results.is_empty() {
        return Err(ReportError::EmptyInput);
    }
    for result in results {
        result.validate()?;
    }
    let status = results
        .iter()
        .map(effective_status)
        .reduce(worse_status)
        .ok_or(ReportError::EmptyInput)?;
    Ok(AggregateReport {
        result_count: results.len(),
        status,
        action_count: results.iter().map(|result| result.actions.len()).sum(),
        finding_count: results.iter().map(|result| result.findings.len()).sum(),
        artifact_count: results.iter().map(|result| result.artifacts.len()).sum(),
    })
}

fn status_rank(status: ResultStatus) -> u8 {
    match status {
        ResultStatus::Completed => 0,
        ResultStatus::Warnings => 1,
        ResultStatus::Unsupported => 2,
        ResultStatus::Rejected => 3,
        ResultStatus::Cancelled => 4,
        ResultStatus::ExecutionFailed => 5,
    }
}

/// The worse of two outcomes, ranked the same way in reports and in the command line.
#[must_use]
pub fn worse_status(left: ResultStatus, right: ResultStatus) -> ResultStatus {
    if status_rank(left) >= status_rank(right) {
        left
    } else {
        right
    }
}

/// A result that claims less than its actions show is raised to what they show.
fn effective_status(result: &ResultV3) -> ResultStatus {
    result
        .actions
        .iter()
        .map(|action| match action.status {
            ActionStatus::Succeeded => ResultStatus::Completed,
            ActionStatus::Findings | ActionStatus::Blocked | ActionStatus::Skipped => {
                ResultStatus::Warnings
            }
            ActionStatus::Failed => ResultStatus::ExecutionFailed,
        })
        .fold(result.status, worse_status)
}

/// Reporting and aggregation failures.
#[derive(Debug, thiserror::Error)]
pub enum ReportError {
    /// At least one result is required.
    #[error("at least one result is required")]
    EmptyInput,
    /// Result-domain validation failed.
    #[error(transparent)]
    Domain(#[from] baselineops_domain::DomainError),
}

#[cfg(test)]
mod tests {
    use super::*;
    use baselineops_domain::{
        ActionId, ActionResultV3, CapabilityId, JsonMap, Operation, PlanId, ProfileId, ResultId,
        RunId, SchemaVersion,
    };
    use chrono::Utc;

    fn result(status: ResultStatus, actions: &[ActionStatus]) -> ResultV3 {
        let now = Utc::now();
        ResultV3 {
            schema_version: SchemaVersion::V3,
            id: ResultId::new(),
            run_id: RunId::new(),
            plan_id: PlanId::new(),
            profile_id: ProfileId::new(),
            capability_id: None,
            operation: Operation::Audit,
            host: crate::test_support::host("10.0"),
            status,
            started_at: now,
            completed_at: now,
            actions: actions
                .iter()
                .map(|status| ActionResultV3 {
                    action_id: ActionId::new(),
                    capability: CapabilityId::new("v3.test.capability").expect("capability"),
                    status: *status,
                    started_at: now,
                    completed_at: now,
                    metadata: JsonMap::new(),
                })
                .collect(),
            findings: Vec::new(),
            summary: "completed".into(),
            artifacts: Vec::new(),
            metadata: JsonMap::new(),
        }
    }

    #[test]
    fn aggregation_reports_the_worst_outcome_of_any_pair() {
        use ResultStatus::{
            Cancelled, Completed, ExecutionFailed, Rejected, Unsupported, Warnings,
        };
        let ascending = [
            Completed,
            Warnings,
            Unsupported,
            Rejected,
            Cancelled,
            ExecutionFailed,
        ];
        for (low, left) in ascending.iter().enumerate() {
            for right in &ascending[low..] {
                for pair in [[*left, *right], [*right, *left]] {
                    let results = pair.map(|status| result(status, &[]));
                    assert_eq!(aggregate(&results).expect("report").status, *right);
                }
            }
        }
    }

    #[test]
    fn a_status_that_contradicts_its_actions_is_raised() {
        for (actions, expected) in [
            (ActionStatus::Succeeded, ResultStatus::Completed),
            (ActionStatus::Findings, ResultStatus::Warnings),
            (ActionStatus::Skipped, ResultStatus::Warnings),
            (ActionStatus::Failed, ResultStatus::ExecutionFailed),
        ] {
            let report = aggregate(&[result(ResultStatus::Completed, &[actions])]).expect("report");
            assert_eq!(report.status, expected, "{actions:?}");
        }
    }
}
