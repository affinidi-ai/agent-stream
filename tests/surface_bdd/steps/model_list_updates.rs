use cucumber::{given, then, when};
use serde_json::{Value, json};
use std::time::Duration;

use super::support::{ADMINISTRATOR_ROLE, BASE_USER_ROLE, latest_client, login_human_user};
use crate::bdd_support::admin_client::AdminClient;
use crate::world::SurfaceWorld;

const NOTIFICATION_WAIT: Duration = Duration::from_secs(10);

/// `client`'s model list update notifications.
async fn model_list_notifications(client: &AdminClient) -> Vec<Value> {
    let response = client
        .get_admin_json("/v1/notifications")
        .await;
    assert_eq!(response.status, 200, "notifications should be listed: {}", response.text);
    response
        .body
        .as_array()
        .expect("notifications should be a list")
        .iter()
        .filter(|n| n["metadata"]["action"] == "llm_catalog_update")
        .cloned()
        .collect()
}

async fn wait_for_model_list_notification(
    world: &SurfaceWorld,
    username: &str,
    version: &str,
) -> Value {
    let client = latest_client(world, username);
    let deadline = tokio::time::Instant::now() + NOTIFICATION_WAIT;
    loop {
        if let Some(notification) = model_list_notifications(&client)
            .await
            .into_iter()
            .find(|n| n["metadata"]["version"] == version)
        {
            return notification;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "{username:?} was not notified about model list {version:?} within {NOTIFICATION_WAIT:?}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn publish_model_list(
    world: &mut SurfaceWorld,
    version: &str,
    model: &str,
) {
    world.ensure_operator().await;
    world
        .affinidi_well
        .as_ref()
        .expect("Affinidi Well should be running")
        .publish_model_list(
            2,
            version,
            &json!({ "providers": [{
                "enum_value": "openai",
                "name": "OpenAI",
                "default_base_url": "https://api.openai.com/v1",
                "models": [
                    { "name": "gpt-4o", "value": "gpt-4o" },
                    { "name": model, "value": model }
                ]
            }] }),
        )
        .await;
}

#[given("Affinidi Well publishes model lists for the appliance")]
fn affinidi_well_publishes_model_lists(world: &mut SurfaceWorld) {
    world.model_list_source = true;
}

#[given(expr = "administrator {string} has signed in")]
async fn administrator_has_signed_in(
    world: &mut SurfaceWorld,
    username: String,
) {
    login_human_user(world, &username, ADMINISTRATOR_ROLE).await;
}

#[given(expr = "human user {string} has signed in without permission to manage the model list")]
async fn human_user_has_signed_in_without_model_list_permission(
    world: &mut SurfaceWorld,
    username: String,
) {
    login_human_user(world, &username, BASE_USER_ROLE).await;
}

#[given(expr = "Affinidi Well has published model list {string} adding model {string}")]
async fn affinidi_well_has_published_model_list(
    world: &mut SurfaceWorld,
    version: String,
    model: String,
) {
    publish_model_list(world, &version, &model).await;
}

#[given(expr = "administrator {string} has been notified that model list {string} is available")]
async fn administrator_has_been_notified(
    world: &mut SurfaceWorld,
    username: String,
    version: String,
) {
    wait_for_model_list_notification(world, &username, &version).await;
}

#[when(expr = "Affinidi Well publishes model list {string} adding model {string}")]
async fn affinidi_well_publishes_model_list(
    world: &mut SurfaceWorld,
    version: String,
    model: String,
) {
    publish_model_list(world, &version, &model).await;
}

#[when(expr = "administrator {string} installs the model list from the notification")]
async fn administrator_installs_model_list(
    world: &mut SurfaceWorld,
    username: String,
) {
    let client = latest_client(world, &username);
    world.admin_response = Some(
        client
            .post_api_json("/v1/llm-providers/refresh", Value::Null)
            .await,
    );
}

#[then(expr = "administrator {string} is notified that model list {string} is available")]
async fn administrator_is_notified(
    world: &mut SurfaceWorld,
    username: String,
    version: String,
) {
    let notification = wait_for_model_list_notification(world, &username, &version).await;
    assert_eq!(notification["status"], "new", "the notification should be unread: {notification}");
    assert_eq!(notification["title"], "New model list available");
}

#[then(expr = "human user {string} is not notified about the model list")]
async fn human_user_is_not_notified(
    world: &mut SurfaceWorld,
    username: String,
) {
    let client = latest_client(world, &username);
    let profile = client
        .get_admin_json("/v1/profile")
        .await;
    assert_eq!(profile.status, 200, "{username:?} should still be signed in: {}", profile.text);
    let notifications = model_list_notifications(&client).await;
    assert!(notifications.is_empty(), "{username:?} should have no model list notification: {notifications:?}");
}

#[then(expr = "model list {string} is installed with model {string}")]
async fn model_list_is_installed(
    world: &mut SurfaceWorld,
    version: String,
    model: String,
) {
    let response = world
        .admin_response
        .as_ref()
        .expect("install response should exist");
    assert_eq!(response.status, 200, "the model list should install: {}", response.text);
    assert_eq!(response.body["outcome"], "updated");
    assert_eq!(response.body["version"], version);

    let providers = world
        .admin_client()
        .get_api_json("/v1/llm-providers")
        .await;
    assert_eq!(providers.status, 200, "built-in models should be listed: {}", providers.text);
    let models: Vec<&str> = providers.body["providers"]
        .as_array()
        .expect("providers should be a list")
        .iter()
        .flat_map(|p| {
            p["models"]
                .as_array()
                .into_iter()
                .flatten()
        })
        .filter_map(|m| m["value"].as_str())
        .collect();
    assert!(models.contains(&model.as_str()), "built-in models should include {model:?}: {models:?}");
}

#[then(expr = "the model list notification of administrator {string} is read")]
async fn model_list_notification_is_read(
    world: &mut SurfaceWorld,
    username: String,
) {
    let notifications = model_list_notifications(&latest_client(world, &username)).await;
    assert!(!notifications.is_empty(), "{username:?} should keep the model list notification");
    for notification in notifications {
        assert_eq!(notification["status"], "read", "the notification should be read: {notification}");
    }
}
