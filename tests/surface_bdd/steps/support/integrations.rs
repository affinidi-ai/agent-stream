use serde_json::{Value, json};

use crate::bdd_support::admin_client::{AdminClient, RecordedResponse};
use crate::world::SurfaceWorld;

/// Create a Kafka stream integration named `name` with `configuration` merged
/// over its topic and platform, as an operator would.
pub(crate) async fn save_kafka_integration(
    client: &AdminClient,
    name: &str,
    configuration: Value,
) -> RecordedResponse {
    let mut settings = json!({ "platform": "kafka", "topic": "events" });
    if let (Some(settings), Some(extra)) = (settings.as_object_mut(), configuration.as_object()) {
        settings.extend(extra.clone());
    }
    client
        .post_admin_json(
            "/v1/integrations",
            json!({
                "name": name,
                "description": "Surface events for the operator",
                "type": "stream",
                "configuration": settings,
                "content": { "event_type": "${EVENT_TYPE}", "event": "${NEW_STATE}" },
                "status": "active"
            }),
        )
        .await
}

/// The saved integration named `name`, as the operator lists it.
pub(crate) async fn saved_integration(
    world: &SurfaceWorld,
    name: &str,
) -> Option<Value> {
    let listed = world
        .admin_client()
        .get_admin_json("/v1/integrations")
        .await;
    assert_eq!(listed.status, 200, "expected the integrations to be listed, got {}: {}", listed.status, listed.text);
    listed
        .body
        .as_array()
        .unwrap_or_else(|| panic!("expected a list of integrations, got {}", listed.text))
        .iter()
        .find(|integration| integration["name"] == name)
        .cloned()
}

/// Send the saved integration named `name` back through `client` with
/// `change` applied to its configuration, as an edit form would.
pub(crate) async fn edit_integration(
    world: &SurfaceWorld,
    client: &AdminClient,
    name: &str,
    change: impl FnOnce(&mut Value),
) -> RecordedResponse {
    let saved = saved_integration(world, name)
        .await
        .unwrap_or_else(|| panic!("expected integration {name:?} to be saved"));
    let mut configuration = saved["configuration"].clone();
    change(&mut configuration);
    let id = saved["id"]
        .as_str()
        .unwrap_or_else(|| panic!("expected integration {name:?} to have an id: {saved}"));
    client
        .put_admin_json(
            &format!("/v1/integrations/{id}"),
            json!({
                "name": saved["name"],
                "description": saved["description"],
                "type": saved["type"],
                "configuration": configuration,
                "content": saved["content"],
                "status": saved["status"]
            }),
        )
        .await
}

/// A SASL password for one scenario, never the same twice.
pub(crate) fn scenario_password() -> String {
    format!(
        "kafka-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system time before UNIX_EPOCH")
            .as_nanos()
    )
}

/// The response to the scenario's integration change.
pub(crate) fn integration_change(world: &SurfaceWorld) -> &RecordedResponse {
    world
        .caller_response
        .as_ref()
        .expect("the integration change response should be recorded")
}
