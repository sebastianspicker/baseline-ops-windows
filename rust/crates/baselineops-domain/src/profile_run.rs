//! Dependency and continuation rules of a profile audit, shared by both applications.

use std::collections::BTreeSet;

use crate::{ActionId, ActionStatus, ProfileStepV3, ProfileV3};

/// Decides for each step, taken in dependency order, whether it may run.
#[derive(Debug)]
pub struct ProfileRun {
    continue_by_default: bool,
    completed: BTreeSet<ActionId>,
    stopped_by: Option<ActionId>,
}

impl ProfileRun {
    /// Starts a run with the profile's defaults.
    #[must_use]
    pub const fn new(profile: &ProfileV3) -> Self {
        Self {
            continue_by_default: profile.defaults.continue_on_error,
            completed: BTreeSet::new(),
            stopped_by: None,
        }
    }

    /// Why the step must be skipped, if it must.
    #[must_use]
    pub fn skip_reason(&self, step: &ProfileStepV3) -> Option<String> {
        if let Some(failed) = self.stopped_by {
            return Some(format!(
                "step {failed} failed and does not allow the profile to continue"
            ));
        }
        step.depends_on
            .iter()
            .find(|dependency| !self.completed.contains(dependency))
            .map(|dependency| format!("dependency {dependency} did not complete"))
    }

    /// Records how a step ended. A step with findings has completed.
    pub fn record(&mut self, step: &ProfileStepV3, status: ActionStatus) {
        match status {
            ActionStatus::Succeeded | ActionStatus::Findings => {
                self.completed.insert(step.step_id);
            }
            ActionStatus::Failed if !(step.continue_on_error || self.continue_by_default) => {
                self.stopped_by = Some(step.step_id);
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile(continue_on_error: bool) -> ProfileV3 {
        let uuid = |id: u8| format!("00000000-0000-4000-8000-0000000000{id:02}");
        let step = |id: u8, depends_on: &[u8]| {
            serde_json::json!({
                "step_id": uuid(id),
                "capability_id": "v3.software.inventory",
                "depends_on": depends_on.iter().map(|other| uuid(*other)).collect::<Vec<_>>(),
            })
        };
        serde_json::from_value(serde_json::json!({
            "schema_version": "3.0",
            "profile_id": "11111111-1111-4111-8111-111111111111",
            "name": "run",
            "version": "1",
            "created_at": "2026-01-01T00:00:00Z",
            "defaults": {"continue_on_error": continue_on_error},
            "steps": [step(1, &[]), step(2, &[1]), step(3, &[])],
        }))
        .expect("profile")
    }

    #[test]
    fn a_failed_step_stops_the_profile_unless_it_may_continue() {
        for (continue_on_error, independent_runs) in [(false, false), (true, true)] {
            let profile = profile(continue_on_error);
            let mut run = ProfileRun::new(&profile);
            assert_eq!(run.skip_reason(&profile.steps[0]), None);
            run.record(&profile.steps[0], ActionStatus::Failed);
            assert!(run.skip_reason(&profile.steps[1]).is_some());
            assert_eq!(
                run.skip_reason(&profile.steps[2]).is_none(),
                independent_runs
            );
        }
    }

    #[test]
    fn a_step_with_findings_satisfies_its_dependents() {
        let profile = profile(false);
        let mut run = ProfileRun::new(&profile);
        run.record(&profile.steps[0], ActionStatus::Findings);
        assert_eq!(run.skip_reason(&profile.steps[1]), None);
    }
}
