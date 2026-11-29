//! The id and occurrence time of one integration event.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

/// Fixed when an event is created and carried by it, so every destination and
/// every retry of that event sends the same `event_id` and `occurred_at`. The
/// default, which events created before this stamp existed read as, is empty
/// and serialises to nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventStamp {
    /// A random UUID: unguessable, and derived from nothing the caller sent.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub event_id: String,
    /// RFC 3339, the appliance's clock when the event happened.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub occurred_at: String,
}

impl EventStamp {
    /// A stamp for an event happening now.
    pub fn now() -> Self {
        Self::at(chrono::Utc::now().to_rfc3339())
    }

    /// A stamp for an event that happened at `occurred_at` (RFC 3339).
    pub fn at(occurred_at: String) -> Self {
        Self {
            event_id: uuid::Uuid::new_v4().to_string(),
            occurred_at,
        }
    }

    /// `EVENT_ID`, `OCCURRED_AT` and its deprecated alias `TIMESTAMP`, each
    /// when set.
    pub fn insert_into(
        &self,
        values: &mut HashMap<String, String>,
    ) {
        for (name, value) in VARIABLES
            .into_iter()
            .zip([&self.event_id, &self.occurred_at])
            .chain([(TIMESTAMP_ALIAS, &self.occurred_at)])
        {
            if !value.is_empty() {
                values.insert(name.to_string(), value.clone());
            }
        }
    }

    /// Whether `name` is a value a stamp sets. Only the appliance sets it, so
    /// a consumer can rely on it; configured variables never replace it.
    pub fn sets_variable(name: &str) -> bool {
        VARIABLES.contains(&name) || name == TIMESTAMP_ALIAS
    }
}

/// `values` as the values of one event created now: a new stamp replaces any
/// `EVENT_ID`, `OCCURRED_AT` or `TIMESTAMP` they held.
pub fn stamped(mut values: HashMap<String, String>) -> HashMap<String, String> {
    EventStamp::now().insert_into(&mut values);
    values
}

/// The values a stamp sets, in the order of its fields.
const VARIABLES: [&str; 2] = ["EVENT_ID", "OCCURRED_AT"];

/// The deprecated name of `OCCURRED_AT`, rendering the same value.
pub const TIMESTAMP_ALIAS: &str = "TIMESTAMP";

/// The body of one webhook or stream delivery as it is sent: `event_id` and
/// `occurred_at` at its top level from the event's `EVENT_ID` and
/// `OCCURRED_AT` in `values`, whatever the template wrote there, and no
/// top-level `timestamp`. An event without a stamp sends neither. Nested
/// values, a signed record among them, are sent as they are.
pub fn delivered(
    mut body: serde_json::Value,
    values: &HashMap<String, String>,
) -> serde_json::Value {
    if let serde_json::Value::Object(fields) = &mut body {
        fields.remove("timestamp");
        for (field, name) in FIELDS
            .into_iter()
            .zip(VARIABLES)
        {
            match values
                .get(name)
                .filter(|value| !value.is_empty())
            {
                Some(value) => fields.insert(field.to_string(), serde_json::Value::String(value.clone())),
                None => fields.remove(field),
            };
        }
    }
    body
}

/// The top-level fields of a delivery that carry a stamp, in the order of
/// [`VARIABLES`].
const FIELDS: [&str; 2] = ["event_id", "occurred_at"];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_event_gets_its_own_random_id_and_its_creation_time() {
        let before = chrono::Utc::now();
        let first = EventStamp::now();
        let second = EventStamp::now();
        let after = chrono::Utc::now();

        for stamp in [&first, &second] {
            let id = uuid::Uuid::parse_str(&stamp.event_id).unwrap_or_else(|_| panic!("a UUID: {stamp:?}"));
            assert_eq!(id.get_version(), Some(uuid::Version::Random), "{stamp:?}");
            let occurred = chrono::DateTime::parse_from_rfc3339(&stamp.occurred_at)
                .unwrap_or_else(|_| panic!("RFC 3339: {stamp:?}"));
            assert!(before <= occurred && occurred <= after, "{stamp:?} between {before} and {after}");
        }
        assert_ne!(first.event_id, second.event_id);

        let recorded = EventStamp::at("2026-08-07T00:00:00Z".to_string());
        assert_eq!(recorded.occurred_at, "2026-08-07T00:00:00Z");
        assert_ne!(recorded.event_id, first.event_id);
        assert!(uuid::Uuid::parse_str(&recorded.event_id).is_ok(), "{recorded:?}");
    }

    #[test]
    fn a_stamp_sets_its_values_and_an_empty_one_sets_none() {
        let stamp = EventStamp {
            event_id: "0b7d1c4e-6a52-4f0e-9a43-2f1b9b8c1d2e".to_string(),
            occurred_at: "2026-08-07T00:00:00Z".to_string(),
        };
        let mut values = HashMap::from([("TIMESTAMP".to_string(), "2026-08-07T00:00:05Z".to_string())]);
        stamp.insert_into(&mut values);
        assert_eq!(
            values,
            HashMap::from([
                ("EVENT_ID".to_string(), stamp.event_id.clone()),
                ("OCCURRED_AT".to_string(), stamp.occurred_at.clone()),
                ("TIMESTAMP".to_string(), stamp.occurred_at.clone()),
            ]),
            "TIMESTAMP is the occurrence time"
        );
        assert_eq!(
            crate::integrations::runtime_variables::substitute_variables("${TIMESTAMP} $TIMESTAMP", None, &values),
            "2026-08-07T00:00:00Z 2026-08-07T00:00:00Z"
        );
        assert!(EventStamp::sets_variable("TIMESTAMP"), "no configured variable replaces the alias");
        assert_eq!(
            serde_json::to_value(&stamp).unwrap(),
            serde_json::json!({
                "event_id": "0b7d1c4e-6a52-4f0e-9a43-2f1b9b8c1d2e",
                "occurred_at": "2026-08-07T00:00:00Z"
            })
        );

        let mut none = HashMap::new();
        EventStamp::default().insert_into(&mut none);
        assert!(none.is_empty());
        assert_eq!(serde_json::to_value(EventStamp::default()).unwrap(), serde_json::json!({}));
    }

    #[test]
    fn an_events_values_get_a_new_stamp_over_any_they_held() {
        let before = chrono::Utc::now();
        let values = stamped(HashMap::from([
            ("EVENT_ID".to_string(), "replayed-id".to_string()),
            ("OCCURRED_AT".to_string(), "2000-01-01T00:00:00Z".to_string()),
            ("TIMESTAMP".to_string(), "1999-01-01T00:00:00Z".to_string()),
            ("USER_ID".to_string(), "u-1".to_string()),
        ]));
        let after = chrono::Utc::now();

        let id = uuid::Uuid::parse_str(&values["EVENT_ID"]).unwrap_or_else(|_| panic!("a UUID: {values:?}"));
        assert_eq!(id.get_version(), Some(uuid::Version::Random));
        let occurred = chrono::DateTime::parse_from_rfc3339(&values["OCCURRED_AT"])
            .unwrap_or_else(|_| panic!("RFC 3339: {values:?}"));
        assert!(before <= occurred && occurred <= after, "{values:?} between {before} and {after}");
        assert_eq!(values["TIMESTAMP"], values["OCCURRED_AT"]);
        assert_eq!(values["USER_ID"], "u-1");
        assert_eq!(values.len(), 4);
    }

    const EVENT_ID: &str = "0f9c4d2e-6b1a-4c55-9d0e-7a2b8c1d3e44";
    const OCCURRED_AT: &str = "2026-11-24T09:00:00.123456+00:00";

    fn stamped_values() -> HashMap<String, String> {
        let mut values = HashMap::from([("TIMESTAMP".to_string(), "2026-11-24T09:40:00+00:00".to_string())]);
        EventStamp {
            event_id: EVENT_ID.to_string(),
            occurred_at: OCCURRED_AT.to_string(),
        }
        .insert_into(&mut values);
        values
    }

    #[test]
    fn a_delivery_carries_the_events_stamp_at_its_top_level_whatever_the_template_wrote() {
        let body = serde_json::json!({
            "event_type": "pipe.error",
            "event_id": "replayed-id",
            "occurred_at": "yesterday",
            "timestamp": "2026-11-24T09:40:00+00:00",
            "state": { "timestamp": "kept", "event_id": "kept", "occurred_at": "kept" }
        });

        assert_eq!(
            delivered(body, &stamped_values()),
            serde_json::json!({
                "event_type": "pipe.error",
                "event_id": EVENT_ID,
                "occurred_at": OCCURRED_AT,
                "state": { "timestamp": "kept", "event_id": "kept", "occurred_at": "kept" }
            })
        );
    }

    #[test]
    fn a_delivery_without_a_stamp_carries_no_event_id_occurrence_time_or_timestamp() {
        let body = serde_json::json!({
            "subject": "s",
            "event_id": "${EVENT_ID}",
            "occurred_at": "2026-11-24T09:00:00Z",
            "timestamp": "2026-11-24T09:40:00Z"
        });

        assert_eq!(delivered(body, &HashMap::new()), serde_json::json!({ "subject": "s" }));
        assert_eq!(delivered(serde_json::json!("text"), &stamped_values()), serde_json::json!("text"));
    }

    #[test]
    fn a_signed_record_in_a_delivery_is_sent_byte_for_byte() {
        let credential = serde_json::to_string(&serde_json::json!({
            "type": ["VerifiableCredential"],
            "credentialSubject": { "record_id": "rec-1", "timestamp": "2026-08-12T00:00:00Z" },
            "proof": { "type": "DataIntegrityProof", "proofValue": "z3abc" }
        }))
        .unwrap();
        let mut values = stamped_values();
        values.insert("CREDENTIAL".to_string(), credential.clone());
        let body = crate::integrations::runtime_variables::substitute_variables_in_json(
            &serde_json::json!({ "vc": "${CREDENTIAL}", "timestamp": "${TIMESTAMP}" }),
            None,
            &values,
        );

        let sent = delivered(body, &values);

        assert_eq!(sent["vc"].as_str(), Some(credential.as_str()), "{sent}");
    }
}
