use cucumber::{given, then, when};
use serde_json::Value;
use std::time::Duration;

use super::support::{dashboard_role, latest_client};
use crate::bdd_support::admin_client::AdminClient;
use crate::bdd_support::mock_affinidi_well::MockAffinidiWell;
use crate::world::SurfaceWorld;

const MODEL_LIST_WAIT: Duration = Duration::from_secs(15);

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
            "the signed-in user was not notified that model list {version:?} was {outcome} within {MODEL_LIST_WAIT:?}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn refresh_status(world: &SurfaceWorld) -> Value {
    let status = world
        .admin_client()
        .get_api_json("/v1/llm-providers/refresh")
        .await;
    assert_eq!(status.status, 200, "the refresh status should be readable: {}", status.text);
    status.body
}

/// Wait until the refresh status field at `pointer` is `version`, and return
/// the status.
async fn wait_for_status(
    world: &SurfaceWorld,
    pointer: &str,
    version: &str,
) -> Value {
    let deadline = tokio::time::Instant::now() + MODEL_LIST_WAIT;
    loop {
        let status = refresh_status(world).await;
        if status.pointer(pointer) == Some(&Value::from(version)) {
            return status;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "model list {version:?} did not reach {pointer} within {MODEL_LIST_WAIT:?}; status: {status}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn builtin_models(world: &SurfaceWorld) -> Vec<String> {
    let providers = world
        .admin_client()
        .get_api_json("/v1/llm-providers")
        .await;
    assert_eq!(providers.status, 200, "built-in models should be listed: {}", providers.text);
    providers.body["providers"]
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
        .map(str::to_string)
        .collect()
}

async fn assert_notified(
    world: &SurfaceWorld,
    role_name: &str,
    username: &str,
    version: &str,
    outcome: &str,
) {
    let notification = wait_for_model_list_notification(world, username, version, outcome).await;
    assert_eq!(notification["status"], "new", "the notification should be unread");
    let profile = latest_client(world, username)
        .get_admin_json("/v1/profile")
        .await;
    assert_eq!(
        profile.body["role"],
        dashboard_role(role_name),
        "the signed-in user should hold the {role_name} role: {}",
        profile.body["role"]
    );
}

#[given("Affinidi Well publishes model lists for the appliance")]
fn affinidi_well_publishes_model_lists(world: &mut SurfaceWorld) {
    world.model_list_source = true;
}

async fn switch_model_list_updates_to_automatic(world: &mut SurfaceWorld) {
    world.ensure_operator().await;
    let response = world
        .admin_client()
        .put_api_json("/v1/llm-providers/refresh/mode", serde_json::json!({ "update_mode": "automatic" }))
        .await;
    assert_eq!(response.status, 200, "model list updates should switch to automatic: {}", response.text);
    assert_eq!(response.body["update_mode"], "automatic", "the refresh status should report automatic updates");
}

#[given("model list updates are automatic")]
async fn model_list_updates_are_automatic(world: &mut SurfaceWorld) {
    switch_model_list_updates_to_automatic(world).await;
}

#[when("model list updates are switched to automatic")]
async fn model_list_updates_are_switched_to_automatic(world: &mut SurfaceWorld) {
    switch_model_list_updates_to_automatic(world).await;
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
        .publish_model_list(version, &MockAffinidiWell::model_list_catalogue(&[model]))
        .await;
}

#[when(expr = "Affinidi Well publishes model list {string} adding model {string}")]
async fn affinidi_well_publishes_model_list(
    world: &mut SurfaceWorld,
    version: String,
    model: String,
) {
    publish_model_list(world, &version, &model).await;
}

#[when(
    expr = "Affinidi Well publishes model list {string} adding model {string} and new provider {string} at an internal address"
)]
async fn affinidi_well_publishes_model_list_with_internal_provider(
    world: &mut SurfaceWorld,
    version: String,
    model: String,
    provider: String,
) {
    world.ensure_operator().await;
    let mut catalogue = MockAffinidiWell::model_list_catalogue(&[&model]);
    catalogue["providers"]
        .as_array_mut()
        .expect("the model list catalogue should list providers")
        .push(serde_json::json!({
            "enum_value": provider,
            "name": provider,
            "default_base_url": "http://10.0.0.5:8000",
            "models": [{ "name": "Internal model", "value": "internal-model" }],
        }));
    world
        .affinidi_well
        .as_ref()
        .expect("Affinidi Well should be running")
        .publish_model_list(&version, &catalogue)
        .await;
}

#[given(expr = "model list {string} adding model {string} waits to be installed")]
async fn model_list_adding_model_waits(
    world: &mut SurfaceWorld,
    version: String,
    model: String,
) {
    publish_model_list(world, &version, &model).await;
    wait_for_status(world, "/pending/version", &version).await;
}

#[then(expr = "model list {string} is installed with model {string}")]
async fn model_list_is_installed(
    world: &mut SurfaceWorld,
    version: String,
    model: String,
) {
    wait_for_status(world, "/installed_version", &version).await;
    let models = builtin_models(world).await;
    assert!(models.contains(&model), "built-in models should include {model:?}: {models:?}");
}

#[then(expr = "model list {string} waits to be installed without model {string}")]
async fn model_list_waits_to_be_installed(
    world: &mut SurfaceWorld,
    version: String,
    model: String,
) {
    let status = wait_for_status(world, "/pending/version", &version).await;
    assert_eq!(status["update_mode"], "manual", "model list updates should be manual by default");
    assert_ne!(status["installed_version"], version.as_str(), "model list {version:?} should not be installed");
    let models = builtin_models(world).await;
    assert!(!models.contains(&model), "built-in models should not include {model:?}: {models:?}");
}

#[then(expr = "{word} {string} is notified that model list {string} was installed")]
async fn user_is_notified_of_install(
    world: &mut SurfaceWorld,
    role_name: String,
    username: String,
    version: String,
) {
    assert_notified(world, &role_name, &username, &version, "installed").await;
}

#[then(expr = "{word} {string} is notified that model list {string} is available")]
async fn user_is_notified_of_available_list(
    world: &mut SurfaceWorld,
    role_name: String,
    username: String,
    version: String,
) {
    assert_notified(world, &role_name, &username, &version, "available").await;
}

#[then(expr = "the appliance has no built-in provider {string}")]
async fn appliance_has_no_builtin_provider(
    world: &mut SurfaceWorld,
    provider: String,
) {
    let providers = world
        .admin_client()
        .get_api_json("/v1/llm-providers")
        .await;
    assert_eq!(providers.status, 200, "built-in providers should be listed: {}", providers.text);
    let ids: Vec<&str> = providers.body["providers"]
        .as_array()
        .expect("providers should be a list")
        .iter()
        .filter_map(|p| p["enum_value"].as_str())
        .collect();
    assert!(ids.contains(&"openai"), "the built-in providers should still include openai: {ids:?}");
    assert!(!ids.contains(&provider.as_str()), "the built-in providers should not include {provider:?}: {ids:?}");
}
