use super::support::*;
use crate::world::SurfaceWorld;
use cucumber::{given, then};

#[given(expr = "LLM Surface {string} reports its events to an integration")]
async fn llm_surface_reports_its_events_to_an_integration(
    world: &mut SurfaceWorld,
    surface_name: String,
) {
    report_surface_events_to_integration(world, &surface_name).await;
}

#[then(expr = "the integration receives a surface error from the Prompt Guard")]
async fn integration_receives_a_surface_error_from_the_prompt_guard(world: &mut SurfaceWorld) {
    let event = delivered_event(world, "pipe.error").await;
    assert_eq!(event["stage"], "regex_request", "expected a Prompt Guard refusal, got {event}");
}

#[then(expr = "the surface error names its caller by API key")]
async fn surface_error_names_its_caller_by_api_key(world: &mut SurfaceWorld) {
    let event = delivered_event(world, "pipe.error").await;
    assert_eq!(event["caller_identity_kind"], "api_key", "{event}");
    assert_eq!(event["caller_auth_method"], "api_key", "{event}");
    assert!(
        event["caller_identity_hash"]
            .as_str()
            .is_some_and(|hash| !hash.is_empty()),
        "expected a caller identity hash, got {event}"
    );
}

#[then(expr = "the surface error marks its caller as verified")]
async fn surface_error_marks_its_caller_as_verified(world: &mut SurfaceWorld) {
    let event = delivered_event(world, "pipe.error").await;
    assert_eq!(event["caller_identity_verified"], true, "{event}");
}

#[then(expr = "the surface error does not carry the caller's API key")]
async fn surface_error_does_not_carry_the_callers_api_key(world: &mut SurfaceWorld) {
    delivered_event(world, "pipe.error").await;
    assert!(
        !world
            .caller_api_keys
            .is_empty(),
        "the scenario should have stored a caller API key"
    );
    for entry in delivered_entries(world) {
        let received = std::iter::once(entry.stream.as_str()).chain(
            entry
                .fields
                .iter()
                .flat_map(|(field, value)| [field.as_str(), value.as_str()]),
        );
        for text in received {
            for (name, key) in &world.caller_api_keys {
                assert!(!text.contains(key.as_str()), "the delivery carries the caller's API key: {entry:?}");
                assert!(!text.contains(name.as_str()), "the delivery carries the API key's name {name:?}: {entry:?}");
            }
        }
    }
}

#[then(expr = "the integration receives a surface execution")]
async fn integration_receives_a_surface_execution(world: &mut SurfaceWorld) {
    let event = delivered_event(world, "pipe.executed").await;
    assert_eq!(event["success"], true, "expected a completed execution, got {event}");
}

#[then(expr = "the surface execution continues the caller's trace")]
async fn surface_execution_continues_the_callers_trace(world: &mut SurfaceWorld) {
    let event = delivered_event(world, "pipe.executed").await;
    assert_eq!(event["trace_id"], caller_trace(world).trace_id, "{event}");
    assert_eq!(event["trace_source"], "header", "expected the trace from the caller's headers, got {event}");
}

#[then(expr = "the surface execution carries an event id")]
async fn surface_execution_carries_an_event_id(world: &mut SurfaceWorld) {
    let delivered = delivered_body(world, "pipe.executed").await;
    let event_id = delivered["event_id"]
        .as_str()
        .unwrap_or_else(|| panic!("expected an event id at the top level of the delivery, got {delivered}"));
    let parsed = uuid::Uuid::parse_str(event_id)
        .unwrap_or_else(|_| panic!("expected the event id {event_id:?} to be a UUID, got {delivered}"));
    assert_eq!(
        event_id,
        parsed
            .hyphenated()
            .to_string(),
        "expected a hyphenated lower-case UUID, got {delivered}"
    );
    assert!(!parsed.is_nil(), "expected a non-nil event id, got {delivered}");
}

#[then(expr = "the surface execution says when it occurred")]
async fn surface_execution_says_when_it_occurred(world: &mut SurfaceWorld) {
    let delivered = delivered_body(world, "pipe.executed").await;
    let occurred_at = delivered["occurred_at"]
        .as_str()
        .unwrap_or_else(|| panic!("expected an occurrence time at the top level of the delivery, got {delivered}"));
    assert!(
        chrono::DateTime::parse_from_rfc3339(occurred_at).is_ok(),
        "expected an RFC 3339 time with an offset, got {occurred_at:?} in {delivered}"
    );
}

#[then(expr = "the surface execution names the caller's span as its parent span")]
async fn surface_execution_names_the_callers_span_as_its_parent_span(world: &mut SurfaceWorld) {
    let event = delivered_event(world, "pipe.executed").await;
    let span_id = caller_trace(world)
        .span_id
        .as_deref()
        .expect("the caller's traceparent named a span");
    assert_eq!(event["parent_span_id"], span_id, "{event}");
}

#[then(expr = "the surface execution names a span of its own")]
async fn surface_execution_names_a_span_of_its_own(world: &mut SurfaceWorld) {
    let event = delivered_event(world, "pipe.executed").await;
    let span_id = event["span_id"]
        .as_str()
        .unwrap_or_else(|| panic!("expected a span id, got {event}"));
    let written = span_id.len() == 16
        && span_id
            .bytes()
            .all(|digit| matches!(digit, b'0'..=b'9' | b'a'..=b'f'))
        && span_id
            .bytes()
            .any(|digit| digit != b'0');
    assert!(written, "expected 16 lowercase hexadecimal digits, not all zero, got {span_id:?} in {event}");
    assert_ne!(
        Some(span_id),
        caller_trace(world)
            .span_id
            .as_deref(),
        "the execution names the caller's span as its own: {event}"
    );
}
