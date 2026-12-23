//! Pure extraction of the `System` fields from `EvtRender` event XML.
//!
//! `EvtRender` quotes attributes with `'`, and classic providers put attributes
//! on `EventID`, so neither quoting nor bare tags can be assumed.

use baselineops_capabilities::{EventLogRecord, Observation};

pub(super) fn parse_record(xml: String) -> Option<EventLogRecord> {
    let system = element(&xml, "System")?.1;
    let (provider, time_created) = text_fields(system)?;
    let (event_id, level, record_id) = numeric_fields(system)?;
    Some(EventLogRecord {
        provider,
        event_id,
        level,
        time_created,
        record_id,
        xml: Observation::Present(xml),
        message: None,
    })
}

fn text_fields(system: &str) -> Option<(String, String)> {
    Some((
        attribute(system, "Provider", "Name")?,
        attribute(system, "TimeCreated", "SystemTime")?,
    ))
}

fn numeric_fields(system: &str) -> Option<(u32, u8, u64)> {
    Some((
        element(system, "EventID")?.1.parse().ok()?,
        element(system, "Level")?.1.parse().ok()?,
        element(system, "EventRecordID")?.1.parse().ok()?,
    ))
}

/// The attribute text and content of the first element with exactly this name.
fn element<'a>(xml: &'a str, name: &str) -> Option<(&'a str, &'a str)> {
    let open = format!("<{name}");
    let after_name = xml.match_indices(&open).find_map(|(start, _)| {
        let rest = &xml[start + open.len()..];
        rest.starts_with(|next: char| next == '>' || next == '/' || next.is_whitespace())
            .then_some(rest)
    })?;
    let (attributes, body) = after_name.split_once('>')?;
    if let Some(attributes) = attributes.strip_suffix('/') {
        return Some((attributes, ""));
    }
    let (content, _) = body.split_once(&format!("</{name}>"))?;
    Some((attributes, content))
}

fn attribute(xml: &str, element_name: &str, attribute_name: &str) -> Option<String> {
    let attributes = element(xml, element_name)?.0;
    let marker = format!("{attribute_name}=");
    let quoted = attributes.match_indices(&marker).find_map(|(start, _)| {
        attributes[..start]
            .ends_with(char::is_whitespace)
            .then(|| &attributes[start + marker.len()..])
    })?;
    let quote = quoted.chars().next().filter(|c| matches!(c, '\'' | '"'))?;
    Some(quoted[1..].split_once(quote)?.0.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    const RENDERED: &str = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Service Control Manager' Guid='{555908d1-a6d7-4695-8e1e-26931d2012f4}' EventSourceName='Service Control Manager'/><EventID Qualifiers='16384'>7036</EventID><Version>0</Version><Level>4</Level><Task>0</Task><TimeCreated SystemTime='2026-01-02T03:04:05.1234567Z'/><EventRecordID>98765</EventRecordID><Channel>System</Channel></System><EventData><Data Name='param1'>Example</Data></EventData></Event>";

    #[test]
    fn rendered_event_with_single_quotes_and_qualifiers_parses() {
        let record = parse_record(RENDERED.into()).expect("record");
        assert_eq!(record.provider, "Service Control Manager");
        assert_eq!(record.event_id, 7036);
        assert_eq!(record.level, 4);
        assert_eq!(record.time_created, "2026-01-02T03:04:05.1234567Z");
        assert_eq!(record.record_id, 98765);
    }

    #[test]
    fn double_quoted_attributes_parse_and_missing_fields_do_not() {
        let double = RENDERED.replace('\'', "\"");
        assert!(parse_record(double).is_some());
        assert!(parse_record(RENDERED.replace("<Level>4</Level>", "")).is_none());
        assert!(parse_record(RENDERED.replace("Name='Service", "Other='Service")).is_none());
    }
}
