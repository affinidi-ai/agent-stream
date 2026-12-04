use std::time::Duration;

use serde_json::{Value, json};

use super::{surface_id, update_surface};
use crate::bdd_support::redis_stream::StreamEntry;
use crate::world::SurfaceWorld;

/// How long a scenario waits for an integration delivery, which runs off the
/// request path.
const DELIVERY_TIMEOUT: Duration = Duration::from_secs(15);

/// Store the scenario's Redis stream URL as a secret, create a stream
/// integration that delivers to it through that secret, and map the Surface's
/// `pipe.error` and `pipe.executed` events to it, as an operator would.
pub(crate) async fn report_surface_events_to_integration(
    world: &mut SurfaceWorld,
    surface_name: &str,
) {
    world.ensure_operator().await;
    let secret_id = format!("{}-events-stream", surface_id(surface_name));
    let stream_url = world
        .integration_stream()
        .url();
    let secret = world
        .admin_client()
        .create_secret(&secret_id, &secret_id, &stream_url)
        .await;
    assert_eq!(
        secret.status, 201,
        "expected the integration's stream secret to be stored, got {}: {}",
        secret.status, secret.text
    );
    let created = world
        .admin_client()
        .post_admin_json(
            "/v1/integrations",
            json!({
                "name": format!("{surface_name} events"),
                "description": "Surface events for the operator",
                "type": "stream",
                "configuration": {
                    "platform": "redis",
                    "topic": surface_id(surface_name),
                    "redis_url_secret_id": secret_id
                },
                "content": { "event_type": "${EVENT_TYPE}", "event": "${NEW_STATE}" },
                "status": "active"
            }),
        )
        .await;
    assert_eq!(
        created.status, 201,
        "expected the stream integration to be created, got {}: {}",
        created.status, created.text
    );
    let integration_id = created.body["id"]
        .as_str()
        .unwrap_or_else(|| panic!("the created integration should have an id: {}", created.text))
        .to_string();
    update_surface(
        world,
        surface_name,
        |pipe| {
            pipe["integrations"] = json!([{
                "integration_id": integration_id,
                "event_types": ["pipe.error", "pipe.executed"],
                "variables": {}
            }]);
        },
        "integration",
    )
    .await;
}

/// The state of the one event of `event_type` the integration delivered,
/// waiting for it; fails with every entry the stream received.
pub(crate) async fn delivered_event(
    world: &SurfaceWorld,
    event_type: &str,
) -> Value {
    let delivered = delivered_body(world, event_type).await;
    let event = &delivered["event"];
    event
        .as_str()
        .and_then(|text| serde_json::from_str(text).ok())
        .unwrap_or_else(|| panic!("expected the {event_type} event's state as JSON, got {event}"))
}

/// The whole body of the one delivery of `event_type`, waiting for it; fails
/// with every entry the stream received.
pub(crate) async fn delivered_body(
    world: &SurfaceWorld,
    event_type: &str,
) -> Value {
    let stream = world.integration_stream();
    let is_event = |entry: &StreamEntry| delivery(entry)["event_type"] == event_type;
    let arrived = stream
        .wait_for(DELIVERY_TIMEOUT, is_event)
        .await
        .is_some();
    let entries = stream.entries();
    assert!(arrived, "expected the integration to receive a {event_type} event, it received {entries:?}");
    let matching: Vec<&StreamEntry> = entries
        .iter()
        .filter(|entry| is_event(entry))
        .collect();
    assert_eq!(matching.len(), 1, "expected one {event_type} event, the integration received {entries:?}");
    delivery(matching[0])
}

/// Every entry the integration delivered, with each field as received.
pub(crate) fn delivered_entries(world: &SurfaceWorld) -> Vec<StreamEntry> {
    world
        .integration_stream()
        .entries()
}

fn delivery(entry: &StreamEntry) -> Value {
    entry
        .field("data")
        .and_then(|data| serde_json::from_str(data).ok())
        .unwrap_or(Value::Null)
}
