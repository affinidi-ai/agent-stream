use super::support::*;
use crate::world::SurfaceWorld;
use cucumber::{given, then, when};
use serde_json::json;

#[given(expr = "the deployment operator has allowed Kafka broker {string} on a private address")]
fn deployment_operator_allowed_kafka_broker(
    world: &mut SurfaceWorld,
    broker: String,
) {
    assert!(world.infra.is_none(), "the Kafka broker allowlist must be set before the appliance starts");
    world.kafka_private_brokers = Some(broker);
}

#[when(expr = "the operator saves Kafka integration {string} delivering to broker {string}")]
async fn operator_saves_kafka_integration(
    world: &mut SurfaceWorld,
    name: String,
    broker: String,
) {
    world.ensure_operator().await;
    let response = save_kafka_integration(
        world.admin_client(),
        &name,
        json!({ "brokers": broker, "security_protocol": "plaintext" }),
    )
    .await;
    world.caller_response = Some(response);
}

#[then("the integration change is refused because its destination is not public")]
fn integration_change_is_refused_as_not_public(world: &mut SurfaceWorld) {
    let response = integration_change(world);
    assert_eq!(
        response.status, 400,
        "expected the integration change to be refused, got {}: {}",
        response.status, response.text
    );
    assert!(
        response
            .text
            .contains("must resolve to a public address"),
        "expected the refusal to say the destination is not public, got: {}",
        response.text
    );
}

#[then("the integration change is saved")]
fn integration_change_is_saved(world: &mut SurfaceWorld) {
    let response = integration_change(world);
    assert!(
        matches!(response.status, 200 | 201),
        "expected the integration change to be saved, got {}: {}",
        response.status,
        response.text
    );
}

#[then(expr = "integration {string} is not saved")]
async fn integration_is_not_saved(
    world: &mut SurfaceWorld,
    name: String,
) {
    let saved = saved_integration(world, &name).await;
    assert!(saved.is_none(), "expected no integration named {name:?}, found {saved:?}");
}

#[then(expr = "integration {string} delivers to broker {string}")]
async fn integration_delivers_to_broker(
    world: &mut SurfaceWorld,
    name: String,
    broker: String,
) {
    let saved = saved_integration(world, &name)
        .await
        .unwrap_or_else(|| panic!("expected integration {name:?} to be saved"));
    assert_eq!(saved["configuration"]["brokers"], broker, "expected its brokers, got {saved}");
}
