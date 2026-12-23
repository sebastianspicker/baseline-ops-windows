//! Field-by-field precedence of explicit parameters over configuration values.

use serde::de::DeserializeOwned;
use serde_json::Value;

/// The explicit object with every field it does not name taken from the configured one.
///
/// Returns `None` without an explicit value, so the caller's config fallback applies.
pub(crate) fn merged<T: DeserializeOwned>(
    configured: Option<&Value>,
    explicit: Option<&Value>,
) -> Result<Option<T>, serde_json::Error> {
    explicit
        .map(|explicit| {
            let mut result = configured.cloned().unwrap_or_default();
            overlay(&mut result, explicit);
            serde_json::from_value(result)
        })
        .transpose()
}

fn overlay(base: &mut Value, top: &Value) {
    match (base, top) {
        (Value::Object(base), Value::Object(top)) => {
            for (key, value) in top {
                overlay(base.entry(key.clone()).or_insert(Value::Null), value);
            }
        }
        (base, top) => base.clone_from(top),
    }
}
