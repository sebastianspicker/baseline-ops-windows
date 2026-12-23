//! Fixed read-only Windows LAPS registry and Operational-event acquisition.

use crate::PlatformError;
#[cfg(windows)]
use crate::{audit_event_log, policy_registry};
#[cfg(any(windows, test))]
use baselineops_capabilities::EventLogObservation;
#[cfg(windows)]
use baselineops_capabilities::EventLogQueryParameters;
use baselineops_capabilities::LapsHygieneObservation;
#[cfg(any(windows, test))]
use baselineops_capabilities::{
    LapsOperationalEvent, LapsPolicyEvidence, LapsPolicySource, Observation, PolicyValueSnapshot,
};

#[cfg(any(windows, test))]
const CSP: &str = r"SOFTWARE\Microsoft\Policies\LAPS";
#[cfg(any(windows, test))]
const GPO: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS";
#[cfg(any(windows, test))]
const LOCAL: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\LAPS\Config";
#[cfg(any(windows, test))]
const LEGACY: &str = r"SOFTWARE\Policies\Microsoft Services\AdmPwd";

/// Acquires fixed LAPS configuration and Operational metadata without mutation.
///
/// # Errors
///
/// Returns [`PlatformError::UnsupportedPlatform`] outside Windows; absence,
/// denial, and incomplete observations remain typed in the returned evidence.
pub fn audit_laps_hygiene() -> Result<LapsHygieneObservation, PlatformError> {
    #[cfg(windows)]
    {
        let (operational_events, operational_events_complete) = operational_events();
        Ok(LapsHygieneObservation {
            policy: select_policy(policy_registry::read_dword),
            operational_events,
            operational_events_complete,
        })
    }
    #[cfg(not(windows))]
    {
        Err(PlatformError::UnsupportedPlatform)
    }
}

#[cfg(any(windows, test))]
type DwordRead = Result<PolicyValueSnapshot, PlatformError>;

#[cfg(any(windows, test))]
fn select_policy(
    read: impl Fn(&'static str, &'static str) -> DwordRead,
) -> Observation<LapsPolicyEvidence> {
    let mut incomplete = None;
    for (source, path) in [
        (LapsPolicySource::WindowsCsp, CSP),
        (LapsPolicySource::WindowsGpo, GPO),
        (LapsPolicySource::WindowsLocal, LOCAL),
        (LapsPolicySource::LegacyGpo, LEGACY),
    ] {
        let evidence = if source == LapsPolicySource::LegacyGpo {
            legacy_policy(&|name| read(path, name))
        } else {
            windows_policy(source, &|name| read(path, name))
        };
        if has_present_value(&evidence) {
            return Observation::Present(evidence);
        }
        if let Some(state) = incomplete_policy_state(&evidence) {
            incomplete.get_or_insert(state);
        }
    }
    incomplete.unwrap_or(Observation::Missing)
}

#[cfg(any(windows, test))]
fn windows_policy(
    source: LapsPolicySource,
    read: &impl Fn(&'static str) -> DwordRead,
) -> LapsPolicyEvidence {
    LapsPolicyEvidence {
        source,
        backup_directory: dword(read("BackupDirectory")),
        password_age_days: password_age(read("PasswordAgeDays")),
        password_complexity: dword(read("PasswordComplexity")),
    }
}

/// Legacy `AdmPwd` manages the password only with `AdmPwdEnabled = 1`, for 30 days by default.
#[cfg(any(windows, test))]
fn legacy_policy(read: &impl Fn(&'static str) -> DwordRead) -> LapsPolicyEvidence {
    let (password_age_days, password_complexity) = match dword(read("AdmPwdEnabled")) {
        Observation::Present(1) => (
            match password_age(read("PasswordAgeDays")) {
                Observation::Missing => Observation::Present(30),
                age => age,
            },
            dword(read("PasswordComplexity")),
        ),
        Observation::Present(_) | Observation::Missing => {
            (Observation::Missing, Observation::Missing)
        }
        Observation::AccessDenied => (Observation::AccessDenied, Observation::AccessDenied),
        _ => (Observation::Unparsed, Observation::Unparsed),
    };
    LapsPolicyEvidence {
        source: LapsPolicySource::LegacyGpo,
        backup_directory: Observation::NotRun,
        password_age_days,
        password_complexity,
    }
}

#[cfg(any(windows, test))]
fn has_present_value(evidence: &LapsPolicyEvidence) -> bool {
    matches!(
        (
            &evidence.backup_directory,
            &evidence.password_age_days,
            &evidence.password_complexity,
        ),
        (Observation::Present(_), _, _)
            | (_, Observation::Present(_), _)
            | (_, _, Observation::Present(_))
    )
}

#[cfg(any(windows, test))]
fn incomplete_policy_state(
    evidence: &LapsPolicyEvidence,
) -> Option<Observation<LapsPolicyEvidence>> {
    [
        state(&evidence.backup_directory),
        state(&evidence.password_age_days),
        state(&evidence.password_complexity),
    ]
    .into_iter()
    .flatten()
    .next()
}

#[cfg(any(windows, test))]
fn state<T>(value: &Observation<T>) -> Option<Observation<LapsPolicyEvidence>> {
    match value {
        Observation::AccessDenied => Some(Observation::AccessDenied),
        Observation::TimedOut => Some(Observation::TimedOut),
        Observation::Truncated => Some(Observation::Truncated),
        Observation::Failed { exit_code } => Some(Observation::Failed {
            exit_code: *exit_code,
        }),
        Observation::NotRun | Observation::Present(_) | Observation::Missing => None,
        Observation::Unparsed => Some(Observation::Unparsed),
    }
}

#[cfg(any(windows, test))]
fn dword(result: Result<PolicyValueSnapshot, PlatformError>) -> Observation<u32> {
    match result {
        Ok(PolicyValueSnapshot::Dword(value)) => Observation::Present(value),
        Ok(PolicyValueSnapshot::Missing) => Observation::Missing,
        Ok(PolicyValueSnapshot::String(_)) | Err(PlatformError::TrustFailure(_)) => {
            Observation::Unparsed
        }
        Err(PlatformError::Io(error)) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            Observation::AccessDenied
        }
        Err(_) => Observation::Unparsed,
    }
}

#[cfg(any(windows, test))]
fn password_age(result: Result<PolicyValueSnapshot, PlatformError>) -> Observation<u16> {
    match dword(result) {
        Observation::Present(value @ 1..=365) => {
            u16::try_from(value).map_or(Observation::Unparsed, Observation::Present)
        }
        Observation::Present(_) | Observation::Unparsed => Observation::Unparsed,
        Observation::Missing => Observation::Missing,
        Observation::AccessDenied => Observation::AccessDenied,
        Observation::TimedOut => Observation::TimedOut,
        Observation::Truncated => Observation::Truncated,
        Observation::Failed { exit_code } => Observation::Failed { exit_code },
        Observation::NotRun => Observation::NotRun,
    }
}

#[cfg(windows)]
fn operational_events() -> (Observation<Vec<LapsOperationalEvent>>, bool) {
    map_events(fixed_operational_event_query())
}

#[cfg(windows)]
fn fixed_operational_event_query() -> Result<EventLogObservation, PlatformError> {
    audit_event_log(&EventLogQueryParameters {
        channel: "Microsoft-Windows-LAPS/Operational".into(),
        xpath: "*".into(),
        max_records: baselineops_capabilities::MAX_LAPS_OPERATIONAL_EVENTS,
        timeout_ms: 3_000,
        max_xml_bytes: 16 * 1024,
        max_message_bytes: 0,
    })
}

/// Keep the newest records when the query bound is reached; the flag reports the bound.
#[cfg(any(windows, test))]
fn map_events(
    result: Result<EventLogObservation, PlatformError>,
) -> (Observation<Vec<LapsOperationalEvent>>, bool) {
    let observation = match result {
        Ok(value) => value,
        Err(PlatformError::UnsupportedPlatform) => return (Observation::NotRun, false),
        Err(_) => return (Observation::Unparsed, false),
    };
    let complete = observation.enumeration_complete;
    let mut events = Vec::with_capacity(observation.records.len());
    for value in observation.records {
        match value {
            Observation::Present(record) => events.push(LapsOperationalEvent {
                event_id: record.event_id,
                time_created: record.time_created,
                record_id: record.record_id,
            }),
            Observation::Missing => return (Observation::Missing, complete),
            Observation::AccessDenied => return (Observation::AccessDenied, complete),
            Observation::TimedOut => return (Observation::TimedOut, complete),
            Observation::Truncated => return (Observation::Truncated, complete),
            Observation::Failed { exit_code } => {
                return (Observation::Failed { exit_code }, complete);
            }
            Observation::NotRun => return (Observation::NotRun, complete),
            Observation::Unparsed => return (Observation::Unparsed, complete),
        }
    }
    (Observation::Present(events), complete)
}

#[cfg(test)]
mod tests {
    use super::{
        DwordRead, LapsPolicySource, Observation, PlatformError, PolicyValueSnapshot, map_events,
        select_policy,
    };

    fn legacy(values: &[(&str, u32)]) -> impl Fn(&'static str, &'static str) -> DwordRead {
        move |path, name| {
            Ok(values
                .iter()
                .find(|(value_name, _)| path == super::LEGACY && *value_name == name)
                .map_or(PolicyValueSnapshot::Missing, |(_, value)| {
                    PolicyValueSnapshot::Dword(*value)
                }))
        }
    }

    #[test]
    fn legacy_age_is_read_in_days_and_defaults_to_thirty() {
        for (values, days) in [
            (&[("AdmPwdEnabled", 1), ("PasswordAgeDays", 45)][..], 45),
            (&[("AdmPwdEnabled", 1)][..], 30),
        ] {
            let Observation::Present(evidence) = select_policy(legacy(values)) else {
                panic!("legacy policy expected");
            };
            assert_eq!(evidence.source, LapsPolicySource::LegacyGpo);
            assert_eq!(evidence.password_age_days, Observation::Present(days));
        }
        assert_eq!(
            select_policy(legacy(&[("PasswordAgeDays", 30)])),
            Observation::Missing
        );
        assert_eq!(
            select_policy(|_, _| Err(PlatformError::UnsupportedPlatform)),
            Observation::Unparsed
        );
    }

    #[test]
    fn a_full_event_query_keeps_its_records() {
        let record = baselineops_capabilities::EventLogRecord {
            provider: "Microsoft-Windows-LAPS".into(),
            event_id: 10_004,
            level: 4,
            time_created: "2026-01-01T00:00:00Z".into(),
            record_id: 1,
            xml: Observation::NotRun,
            message: None,
        };
        let (events, complete) = map_events(Ok(baselineops_capabilities::EventLogObservation {
            records: vec![Observation::Present(record); 32],
            enumeration_complete: false,
        }));
        assert!(!complete);
        assert!(matches!(events, Observation::Present(events) if events.len() == 32));
    }

    #[test]
    fn non_windows_acquisition_is_explicitly_unsupported() {
        #[cfg(not(windows))]
        assert!(matches!(
            super::audit_laps_hygiene(),
            Err(super::PlatformError::UnsupportedPlatform)
        ));
    }
}
