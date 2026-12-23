use crate::{JsonLoadLimits, ProfileV3, load_json};
use chrono::{TimeZone as _, Utc};

fn profile(parameters: &str, expires: &str) -> String {
    format!(
        r#"{{"schema_version":"3.0","profile_id":"11111111-1111-4111-8111-111111111111",
        "name":"p","version":"1","created_at":"2026-01-01T00:00:00Z"{expires},
        "steps":[{{"step_id":"22222222-2222-4222-8222-222222222222",
        "capability_id":"v3.support-bundle.parse","parameters":{parameters}}}]}}"#
    )
}

fn load(text: &str) -> crate::DomainResult<ProfileV3> {
    crate::load_profile_json(text.as_bytes(), JsonLoadLimits::default())
}

#[test]
fn duplicate_keys_are_refused_at_every_level() {
    for text in [
        r#"{"a":1,"a":2}"#,
        r#"{"a":[{"b":{"c":1,"c":1}}]}"#,
        r#"{"a":1,"\u0061":2}"#,
    ] {
        let error = load_json::<serde_json::Value>(text.as_bytes(), JsonLoadLimits::default())
            .expect_err(text);
        assert!(
            error.to_string().contains("duplicate object key"),
            "{error}"
        );
    }
    let repeated = r#"{"a":[{"b":1},{"b":-1.5}],"b":null}"#;
    load_json::<serde_json::Value>(repeated.as_bytes(), JsonLoadLimits::default())
        .expect("equal keys in different objects");
}

#[test]
fn a_profile_cannot_choose_the_support_directory() {
    load(&profile("{}", "")).expect("no path");
    let error = load(&profile(r#"{"support_dir":"\\\\host\\share"}"#, "")).expect_err("path");
    assert!(error.to_string().contains("support_dir"), "{error}");
}

#[test]
fn an_expired_profile_is_refused_from_its_expiry_on() {
    let profile = load(&profile("{}", r#","expires_at":"2026-02-01T00:00:00Z""#)).expect("valid");
    let at = |day| Utc.with_ymd_and_hms(2026, day, 1, 0, 0, 0).unwrap();
    profile.ensure_current(at(1)).expect("before expiry");
    assert!(profile.ensure_current(at(2)).is_err());
}
