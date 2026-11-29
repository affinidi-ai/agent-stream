//! Trace context of an inbound request: the trace id in its written form, as
//! Agent Gateway, Agent Stream and Agent Watch all write it, the W3C
//! `traceparent` header, and which received trace a request continues.
//!
//! Every input here arrives before authentication, from anyone. Validation
//! reads a bounded prefix of a value, never panics, and keeps no part of a
//! value that is not valid.

use axum::http::HeaderMap;

/// Header carrying the trace id of the request that Agent Gateway forwarded.
pub const TRACE_ID_HEADER: &str = "x-gateway-trace-id";

/// W3C Trace Context header naming the trace and the caller's span.
pub const TRACEPARENT_HEADER: &str = "traceparent";

const TRACE_ID_LEN: usize = 32;
const HYPHENATED_TRACE_ID_LEN: usize = 36;
const HYPHEN_POSITIONS: [usize; 4] = [8, 13, 18, 23];
const SPAN_ID_LEN: usize = 16;
const TRACEPARENT_LEN: usize = 55;

/// A trace id in its written form: 32 lowercase hexadecimal digits, not all
/// zero. Accepts 32 hexadecimal digits or the hyphenated 8-4-4-4-12 form, in
/// any case; any other value is `None`.
pub fn normalize_trace_id(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    let hyphenated = match bytes.len() {
        TRACE_ID_LEN => false,
        HYPHENATED_TRACE_ID_LEN => true,
        _ => return None,
    };
    let mut id = String::with_capacity(TRACE_ID_LEN);
    for (position, byte) in bytes.iter().enumerate() {
        if hyphenated && HYPHEN_POSITIONS.contains(&position) {
            if *byte != b'-' {
                return None;
            }
        } else if byte.is_ascii_hexdigit() {
            id.push(char::from(byte.to_ascii_lowercase()));
        } else {
            return None;
        }
    }
    id.bytes()
        .any(|digit| digit != b'0')
        .then_some(id)
}

/// A new trace id in its written form.
pub fn mint_trace_id() -> String {
    uuid::Uuid::new_v4()
        .simple()
        .to_string()
}

/// A new span id: 16 lowercase hexadecimal digits, not all zero.
pub fn mint_span_id() -> String {
    let id = std::num::NonZeroU64::new(rand::random()).unwrap_or(std::num::NonZeroU64::MIN);
    format!("{id:016x}")
}

/// `value` when it is a span id: 16 lowercase hexadecimal digits, not all zero.
pub fn valid_span_id(value: &str) -> Option<&str> {
    let bytes = value.as_bytes();
    (bytes.len() == SPAN_ID_LEN && is_non_zero_lower_hex(bytes)).then_some(value)
}

fn is_lower_hex(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_non_zero_lower_hex(bytes: &[u8]) -> bool {
    is_lower_hex(bytes)
        && bytes
            .iter()
            .any(|byte| *byte != b'0')
}

/// A received `traceparent` header that passed validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Traceparent {
    pub trace_id: String,
    pub parent_span_id: String,
    pub flags: u8,
}

impl Traceparent {
    /// Read a `traceparent` as W3C Trace Context defines it. Version `00` is
    /// exactly `00-<trace id>-<parent span id>-<flags>`; versions `01` to `fe`
    /// carry the same fields first and anything after the flags is not read;
    /// version `ff`, upper-case digits and an all-zero id are invalid. An
    /// invalid header is `None`.
    pub fn parse(value: &str) -> Option<Self> {
        let bytes = value.as_bytes();
        let fields = bytes.get(..TRACEPARENT_LEN)?;
        let version = &fields[..2];
        if !is_lower_hex(version) || version == b"ff" {
            return None;
        }
        let ends_after_flags = match bytes.get(TRACEPARENT_LEN) {
            None => true,
            Some(next) => version != b"00" && *next == b'-',
        };
        let (trace_id, parent_span_id, flags) = (&fields[3..35], &fields[36..52], &fields[53..]);
        let valid = ends_after_flags
            && [2, 35, 52]
                .iter()
                .all(|hyphen| fields[*hyphen] == b'-')
            && is_non_zero_lower_hex(trace_id)
            && is_lower_hex(flags);
        if !valid {
            return None;
        }
        let parent_span_id = valid_span_id(std::str::from_utf8(parent_span_id).ok()?)?;
        Some(Self {
            trace_id: std::str::from_utf8(trace_id)
                .ok()?
                .to_string(),
            parent_span_id: parent_span_id.to_string(),
            flags: u8::from_str_radix(std::str::from_utf8(flags).ok()?, 16).ok()?,
        })
    }
}

/// The sampled flag of a `traceparent`'s flags: their lowest bit. The other
/// bits are unknown and are not used.
pub fn is_sampled(flags: u8) -> bool {
    flags & 1 == 1
}

/// Where a request's trace id came from, written as `header` or `minted`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TraceSource {
    /// A received `traceparent` or `X-Gateway-Trace-Id`.
    Header,
    /// Agent Stream started the trace.
    #[default]
    Minted,
}

impl TraceSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Header => "header",
            Self::Minted => "minted",
        }
    }
}

/// The trace an inbound request belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboundTrace {
    pub trace_id: String,
    /// The span the request named as its parent.
    pub parent_span_id: Option<String>,
    pub source: TraceSource,
    /// The flags of the `traceparent` whose trace is continued.
    pub continued_flags: Option<u8>,
    /// Set when both headers were valid and named different traces.
    pub disagreement: Option<TraceDisagreement>,
}

/// The two validated trace ids of a request whose `traceparent` and
/// `X-Gateway-Trace-Id` named different traces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceDisagreement {
    pub traceparent_trace_id: String,
    pub gateway_trace_id: String,
}

impl InboundTrace {
    fn minted() -> Self {
        Self {
            trace_id: mint_trace_id(),
            parent_span_id: None,
            source: TraceSource::Minted,
            continued_flags: None,
            disagreement: None,
        }
    }

    fn named_by_gateway(trace_id: String) -> Self {
        Self {
            trace_id,
            parent_span_id: None,
            source: TraceSource::Header,
            continued_flags: None,
            disagreement: None,
        }
    }

    fn continuing(traceparent: Traceparent) -> Self {
        Self {
            trace_id: traceparent.trace_id,
            parent_span_id: Some(traceparent.parent_span_id),
            source: TraceSource::Header,
            continued_flags: Some(traceparent.flags),
            disagreement: None,
        }
    }
}

/// The trace a request continues, from the `traceparent` and
/// `X-Gateway-Trace-Id` headers it sent, or a new trace when it sent neither.
/// An invalid value is treated as absent, and so is a header that arrived more
/// than once: none of its values is used. When both are valid and name
/// different traces, `X-Gateway-Trace-Id` wins and the `traceparent`'s span is
/// not the parent.
pub fn inbound_trace(headers: &HeaderMap) -> InboundTrace {
    let traceparent = single_value(headers, TRACEPARENT_HEADER).and_then(Traceparent::parse);
    let gateway_trace_id = single_value(headers, TRACE_ID_HEADER).and_then(normalize_trace_id);
    match (gateway_trace_id, traceparent) {
        (None, None) => InboundTrace::minted(),
        (Some(trace_id), None) => InboundTrace::named_by_gateway(trace_id),
        (None, Some(traceparent)) => InboundTrace::continuing(traceparent),
        (Some(trace_id), Some(traceparent)) if trace_id == traceparent.trace_id => {
            InboundTrace::continuing(traceparent)
        }
        (Some(trace_id), Some(traceparent)) => InboundTrace {
            disagreement: Some(TraceDisagreement {
                traceparent_trace_id: traceparent.trace_id,
                gateway_trace_id: trace_id.clone(),
            }),
            ..InboundTrace::named_by_gateway(trace_id)
        },
    }
}

/// The value of a header that arrived exactly once, as text.
fn single_value<'a>(
    headers: &'a HeaderMap,
    name: &str,
) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    value.to_str().ok()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use axum::http::HeaderValue;
    use serde_json::{Value, json};
    use std::collections::BTreeSet;

    /// The vector groups Agent Stream runs; `caller_identity_verified` runs in
    /// `teams::caller_identity`, the two delivery groups in
    /// `integrations::publishers`.
    const GROUPS_RUN: [&str; 8] = [
        "trace_id",
        "span_id",
        "traceparent_parse",
        "incoming_headers",
        "trace_source",
        "caller_identity_verified",
        "delivery_event_id",
        "delivery_occurred_at",
    ];

    /// The vector groups whose rules ask nothing of Agent Stream: what an
    /// appliance sends onward, Agent Gateway's records and Transit Points, and
    /// what Agent Watch derives from records.
    const GROUPS_NOT_FOR_STREAM: [&str; 9] = [
        "traceparent_compose",
        "mcp_meta",
        "transit_point",
        "tracestate_and_flags",
        "trace_termination",
        "link",
        "caller_key",
        "request_forwarded",
        "transit_request_forwarded",
    ];

    /// The expected fields of an `incoming_headers` case that Agent Stream
    /// checks, and the ones it skips because it composes no outgoing trace
    /// header.
    const INCOMING_HEADERS_CHECKED: [&str; 4] = ["trace_id", "parent_span_id", "trace_source", "warning"];
    const INCOMING_HEADERS_SKIPPED: [&str; 2] = ["continued_flags", "tracestate"];

    /// The trace context test vectors shared with Agent Gateway and Agent
    /// Watch. The fixture is a copy of agent-watch
    /// `docs/appliance-requirements/trace-context-vectors.json`, version 7.
    fn vectors() -> Value {
        serde_json::from_str(include_str!("../../tests/fixtures/trace-context-vectors.json"))
            .expect("the trace context vectors are JSON")
    }

    /// The cases of one group of the trace context test vectors.
    pub(crate) fn vector_cases(group: &str) -> Vec<Value> {
        let cases = vectors()["groups"][group]["cases"]
            .as_array()
            .unwrap_or_else(|| panic!("the vectors have a {group} group"))
            .clone();
        for accepted in [true, false] {
            assert!(
                cases
                    .iter()
                    .any(|case| case["accepted"] == accepted),
                "{group} has a case with accepted = {accepted}"
            );
        }
        cases
    }

    pub(crate) fn is_written_trace_id(id: &str) -> bool {
        id.len() == 32
            && id
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            && id.bytes().any(|b| b != b'0')
    }

    #[test]
    fn trace_id_vectors_from_the_contract() {
        for case in vector_cases("trace_id") {
            let name = case["name"].as_str().unwrap();
            let input = case["input"]
                .as_str()
                .unwrap();
            let expected = case["expected"]["trace_id"].as_str();
            assert_eq!(normalize_trace_id(input).as_deref(), expected, "{name}");
            assert_eq!(case["accepted"], expected.is_some(), "{name}");
        }
    }

    #[test]
    fn a_minted_span_id_is_valid_and_its_own() {
        let ids: std::collections::HashSet<String> = (0..1000)
            .map(|_| mint_span_id())
            .collect();
        assert_eq!(ids.len(), 1000, "minted span ids do not repeat");
        for id in &ids {
            assert_eq!(valid_span_id(id), Some(id.as_str()));
        }
    }

    #[test]
    fn span_id_vectors_from_the_contract() {
        for case in vector_cases("span_id") {
            let name = case["name"].as_str().unwrap();
            let input = case["input"]
                .as_str()
                .unwrap();
            let expected = case["expected"]["span_id"].as_str();
            assert_eq!(valid_span_id(input), expected, "{name}");
            assert_eq!(case["accepted"], expected.is_some(), "{name}");
        }
    }

    #[test]
    fn traceparent_vectors_from_the_contract() {
        for case in vector_cases("traceparent_parse") {
            let name = case["name"].as_str().unwrap();
            let input = case["input"]
                .as_str()
                .unwrap();
            let expected = &case["expected"];
            let parsed = Traceparent::parse(input);
            assert_eq!(
                parsed
                    .as_ref()
                    .map(|p| p.trace_id.as_str()),
                expected["trace_id"].as_str(),
                "{name}"
            );
            assert_eq!(
                parsed
                    .as_ref()
                    .map(|p| p.parent_span_id.as_str()),
                expected["parent_span_id"].as_str(),
                "{name}"
            );
            assert_eq!(
                parsed
                    .as_ref()
                    .map(|p| format!("{:02x}", p.flags))
                    .as_deref(),
                expected["flags"].as_str(),
                "{name}"
            );
            assert_eq!(
                parsed
                    .as_ref()
                    .map(|p| is_sampled(p.flags)),
                expected["sampled"].as_bool(),
                "{name}"
            );
            assert_eq!(case["accepted"], parsed.is_some(), "{name}");
        }
    }

    #[test]
    fn the_vectors_are_version_7_and_every_group_is_run_or_named() {
        let vectors = vectors();
        assert_eq!(vectors["version"], 7);
        let all_groups = vectors["groups"]
            .as_object()
            .expect("the vectors have groups");
        let cases: usize = all_groups
            .values()
            .map(|group| {
                group["cases"]
                    .as_array()
                    .map_or(0, Vec::len)
            })
            .sum();
        assert_eq!((all_groups.len(), cases), (17, 195));
        let groups: BTreeSet<&str> = all_groups
            .keys()
            .map(String::as_str)
            .collect();
        let named: BTreeSet<&str> = GROUPS_RUN
            .iter()
            .chain(&GROUPS_NOT_FOR_STREAM)
            .copied()
            .collect();
        assert_eq!(groups, named);
    }

    /// The request headers of an `incoming_headers` case: a header given as a
    /// list arrived as several header fields, in that order.
    fn request_headers(input: &Value) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (field, name) in [("traceparent", TRACEPARENT_HEADER), ("x_gateway_trace_id", TRACE_ID_HEADER)] {
            let values = match &input[field] {
                Value::Null => Vec::new(),
                Value::Array(values) => values.clone(),
                value => vec![value.clone()],
            };
            for value in values {
                let value = value
                    .as_str()
                    .expect("a header value is a string");
                headers.append(name, HeaderValue::from_str(value).expect("a valid header value"));
            }
        }
        headers
    }

    #[test]
    fn incoming_headers_vectors_from_the_contract() {
        let mut failures = Vec::new();
        for case in vector_cases("incoming_headers") {
            let name = case["name"].as_str().unwrap();
            let expected = &case["expected"];
            for field in expected
                .as_object()
                .expect("an expected object")
                .keys()
            {
                assert!(
                    INCOMING_HEADERS_CHECKED.contains(&field.as_str())
                        || INCOMING_HEADERS_SKIPPED.contains(&field.as_str()),
                    "{name}: {field} is neither checked nor named as skipped"
                );
            }

            let trace = inbound_trace(&request_headers(&case["input"]));
            let continued = trace.source == TraceSource::Header;
            let actual = json!({
                "trace_id": continued.then_some(&trace.trace_id),
                "parent_span_id": trace.parent_span_id,
                "trace_source": trace.source.as_str(),
                "warning": trace.disagreement.as_ref().map(|d| json!({
                    "traceparent_trace_id": d.traceparent_trace_id,
                    "x_gateway_trace_id": d.gateway_trace_id,
                })),
            });
            let checked: serde_json::Map<String, Value> = INCOMING_HEADERS_CHECKED
                .iter()
                .map(|field| (field.to_string(), expected[*field].clone()))
                .collect();
            if actual != Value::Object(checked.clone()) || case["accepted"] != continued {
                failures.push(format!("{name}: expected {}, got {actual}", Value::Object(checked)));
            }
            assert!(is_written_trace_id(&trace.trace_id), "{name}: {}", trace.trace_id);
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }

    #[test]
    fn trace_source_vectors_from_the_contract_for_agent_stream() {
        let written = [TraceSource::Header, TraceSource::Minted].map(TraceSource::as_str);
        let stream_cases: Vec<Value> = vector_cases("trace_source")
            .into_iter()
            .filter(|case| case["input"]["appliance"] == "agent_stream")
            .collect();
        assert_eq!(stream_cases.len(), 4);
        for case in stream_cases {
            let value = case["input"]["trace_source"].as_str();
            assert_eq!(case["accepted"], value.is_some_and(|value| written.contains(&value)), "{}", case["name"]);
        }
    }

    #[test]
    fn nothing_after_the_flags_of_a_higher_version_is_kept() {
        let parsed =
            Traceparent::parse("cc-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-what-the-future-will-be-like")
                .expect("a higher version is read");
        assert!(!format!("{parsed:?}").contains("future"), "{parsed:?}");
    }

    #[test]
    fn a_traceparent_of_any_length_or_content_never_panics() {
        let valid = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        let long = format!("cc-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01.{}", "x".repeat(1 << 20));
        let multibyte = "é".repeat(40);
        let split_at_55 = "cc-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-0é";
        let multibyte_version = format!("é-{}", &valid[3..]);
        for input in [long.as_str(), multibyte.as_str(), split_at_55, multibyte_version.as_str(), "\u{0}", "-"] {
            assert_eq!(Traceparent::parse(input), None);
        }
        for end in 0..valid.len() {
            assert_eq!(Traceparent::parse(&valid[..end]), None, "{end} characters");
        }
        assert!(Traceparent::parse(valid).is_some());
    }

    #[test]
    fn a_trace_id_of_any_length_or_content_never_panics() {
        let long = "4bf92f3577b34da6a3ce929d0e0e4736".repeat(4096);
        for input in [long.as_str(), "é".repeat(16).as_str(), "4bf92f35é7b34da6a3ce929d0e0e473", "\u{0}", "-"] {
            assert_eq!(normalize_trace_id(input), None, "{input:?}");
        }
    }

    #[test]
    fn a_minted_trace_id_is_in_the_written_form() {
        let a = mint_trace_id();
        let b = mint_trace_id();
        assert!(is_written_trace_id(&a), "{a}");
        assert_ne!(a, b);
        assert_eq!(normalize_trace_id(&a), Some(a));
    }
}
