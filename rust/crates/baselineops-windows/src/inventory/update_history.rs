//! Pure reduction of Windows Update history entries to installed KB identities.

use baselineops_capabilities::{MAX_INSTALLED_KBS, Observation, canonical_kb};
use std::collections::BTreeMap;

const INSTALLATION: i32 = 1;
const UNINSTALLATION: i32 = 2;
const SUCCEEDED: i32 = 2;
const SUCCEEDED_WITH_ERRORS: i32 = 3;

/// One history entry with the raw `UpdateOperation` and `OperationResultCode` values.
pub(super) struct HistoryEntry {
    pub(super) title: String,
    pub(super) operation: i32,
    pub(super) result: i32,
    pub(super) date: f64,
}

/// How much of the history must be queried; `QueryHistory` rejects an empty range.
#[derive(Debug, PartialEq)]
pub(super) enum HistoryWindow {
    Done(Observation<Vec<String>>),
    Query { count: i32, complete: bool },
}

pub(super) fn history_window(total: i32) -> HistoryWindow {
    match usize::try_from(total) {
        Err(_) => HistoryWindow::Done(Observation::Unparsed),
        Ok(0) => HistoryWindow::Done(Observation::Present(Vec::new())),
        Ok(total) => HistoryWindow::Query {
            count: i32::try_from(total.min(MAX_INSTALLED_KBS)).expect("KB bound fits i32"),
            complete: total <= MAX_INSTALLED_KBS,
        },
    }
}

/// The newest successful operation per KB decides; titles without exactly one KB are skipped.
pub(super) fn installed_kbs(entries: impl IntoIterator<Item = HistoryEntry>) -> Vec<String> {
    let mut latest = BTreeMap::<String, (f64, bool)>::new();
    for entry in entries {
        let (Some(installed), Some(kb)) = (state_change(&entry), kb_from_title(&entry.title))
        else {
            continue;
        };
        let state = latest.entry(kb).or_insert((entry.date, installed));
        if entry.date > state.0 {
            *state = (entry.date, installed);
        }
    }
    latest
        .into_iter()
        .filter_map(|(kb, (_, installed))| installed.then_some(kb))
        .collect()
}

/// A partial install proves nothing, while a partial removal no longer proves presence.
fn state_change(entry: &HistoryEntry) -> Option<bool> {
    match (entry.operation, entry.result) {
        (INSTALLATION, SUCCEEDED) => Some(true),
        (UNINSTALLATION, SUCCEEDED | SUCCEEDED_WITH_ERRORS) => Some(false),
        _ => None,
    }
}

fn kb_from_title(title: &str) -> Option<String> {
    let mut identities = title
        .split(|character: char| !character.is_ascii_alphanumeric())
        .filter_map(canonical_kb);
    let kb = identities.next()?;
    identities.next().is_none().then_some(kb)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(title: &str, operation: i32, result: i32, date: f64) -> HistoryEntry {
        HistoryEntry {
            title: title.into(),
            operation,
            result,
            date,
        }
    }

    #[test]
    fn only_the_newest_successful_operation_per_kb_counts() {
        let kbs = installed_kbs([
            entry("Failed (KB5000001)", INSTALLATION, 4, 9.0),
            entry("Aborted (KB5000002)", INSTALLATION, 5, 9.0),
            entry("Partial (KB5000003)", INSTALLATION, 3, 9.0),
            entry("Removed (KB5000004)", UNINSTALLATION, SUCCEEDED, 8.0),
            entry("Removed (KB5000004)", INSTALLATION, SUCCEEDED, 7.0),
            entry("Back (KB5000005)", UNINSTALLATION, SUCCEEDED, 6.0),
            entry("Back (KB5000005)", INSTALLATION, SUCCEEDED, 7.0),
            entry("Kept (KB5000006)", UNINSTALLATION, 4, 8.0),
            entry("Kept (KB5000006)", INSTALLATION, SUCCEEDED, 7.0),
            entry("Example driver update 1.2", INSTALLATION, SUCCEEDED, 5.0),
        ]);
        assert_eq!(kbs, ["KB5000005", "KB5000006"]);
    }

    #[test]
    fn empty_history_is_an_empty_list_and_is_not_queried() {
        assert_eq!(
            history_window(0),
            HistoryWindow::Done(Observation::Present(Vec::new()))
        );
        assert_eq!(
            history_window(-1),
            HistoryWindow::Done(Observation::Unparsed)
        );
        assert_eq!(
            history_window(3),
            HistoryWindow::Query {
                count: 3,
                complete: true
            }
        );
        let bound = i32::try_from(MAX_INSTALLED_KBS).expect("bound");
        assert_eq!(
            history_window(bound + 1),
            HistoryWindow::Query {
                count: bound,
                complete: false
            }
        );
    }
}
