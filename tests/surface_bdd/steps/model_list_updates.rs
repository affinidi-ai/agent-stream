use cucumber::{given, then, when};
use serde_json::Value;
use std::time::Duration;

use super::support::{ADMINISTRATOR_ROLE, BASE_USER_ROLE, POWER_USER_ROLE, latest_client, login_human_user};
use crate::bdd_support::admin_client::AdminClient;
use crate::bdd_support::mock_affinidi_well::MockAffinidiWell;
use crate::world::SurfaceWorld;

const MODEL_LIST_WAIT: Duration = Duration::from_secs(15);

/// The dashboard role a step names.
fn role(name: &str) -> &'static str {
    match name {
        "administrator" => ADMINISTRATOR_ROLE,
        "poweruser" => POWER_USER_ROLE,
        "user" => BASE_USER_ROLE,
        other => panic!("unknown role {other:?}"),
    }
}

/// `client`'s model list notifications.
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
    outcome: &str,
) -> Value {
    let client = latest_client(world, username);
    let deadline = tokio::time::Instant::now() + MODEL_LIST_WAIT;
    loop {
        if let Some(notification) = model_list_notifications(&client)
            .await
            .into_iter()
            .find(|n| n["metadata"]["version"] == version && n["metadata"]["outcome"] == outcome)
        {
            return notification;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "{username:?} was not notified that model list {version:?} was {outcome} within {MODEL_LIST_WAIT:?}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn installed_version(world: &SurfaceWorld) -> Value {
    let status = world
        .admin_client()
        .get_api_json("/v1/llm-providers/refresh")
        .await;
    assert_eq!(status.status, 200, "the refresh status should be readable: {}", status.text);
    status.body["installed_version"].clone()
}

async fn wait_until_installed(
    world: &SurfaceWorld,
    version: &str,
) {
    let deadline = tokio::time::Instant::now() + MODEL_LIST_WAIT;
    loop {
        let installed = installed_version(world).await;
        if installed == version {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "model list {version:?} was not installed within {MODEL_LIST_WAIT:?}; installed: {installed}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[given("Affinidi Well publishes model lists for the appliance")]
fn affinidi_well_publishes_model_lists(world: &mut SurfaceWorld) {
    world.model_list_source = true;
}

#[given(expr = "{word} {string} has signed in")]
async fn user_has_signed_in(
    world: &mut SurfaceWorld,
    role_name: String,
    username: String,
) {
    login_human_user(world, &username, role(&role_name)).await;
}

#[when(expr = "Affinidi Well publishes model list {string} adding model {string}")]
async fn affinidi_well_publishes_model_list(
    world: &mut SurfaceWorld,
    version: String,
    model: String,
) {
    world.ensure_operator().await;
    world
        .affinidi_well
        .as_ref()
        .expect("Affinidi Well should be running")
        .publish_model_list(&version, &MockAffinidiWell::model_list_catalogue(&[&model]))
        .await;
}

#[then(expr = "model list {string} is installed with model {string}")]
async fn model_list_is_installed(
    world: &mut SurfaceWorld,
    version: String,
    model: String,
) {
    wait_until_installed(world, &version).await;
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

#[then(expr = "{word} {string} is notified that model list {string} was installed")]
async fn user_is_notified_of_install(
    world: &mut SurfaceWorld,
    _role_name: String,
    username: String,
    version: String,
) {
    let notification = wait_for_model_list_notification(world, &username, &version, "installed").await;
    assert_eq!(notification["status"], "new", "the notification should be unread: {notification}");
}
