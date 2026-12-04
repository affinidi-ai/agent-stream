use super::support::*;
use crate::bdd_support::admin_client::RecordedResponse;
use crate::world::SurfaceWorld;
use cucumber::{given, then, when};
use serde_json::{Value, json};

const MEMBERS_USAGE_LIST: &str = "/v1/members/usage";
const TEAMS_USAGE_LIST: &str = "/v1/teams/usage";
const USAGE_HISTORY: &str = "/v1/telemetry/history";

/// The header a tenant-restricted management access token names its tenant in.
const TENANT_HEADER: &str = "x-external-account";
/// The administrator who issues tenant-restricted management access tokens.
const TOKEN_ISSUER: &str = "ada";

#[given(expr = "member {string} belongs to tenant {string}")]
async fn member_belongs_to_tenant(
    world: &mut SurfaceWorld,
    member_name: String,
    tenant: String,
) {
    let response = world
        .admin_client()
        .create_member(json!({
            "id": "server-assigned",
            "name": member_name,
            "status": "enabled",
            "test_fixture": true,
            "tenant_id": tenant,
            "identifiers": [{ "kind": "email", "email": format!("{member_name}@{tenant}.example.test") }]
        }))
        .await;
    assert_eq!(response.status, 200, "expected member creation to succeed: {}", response.text);
    let member_id = response.body["id"]
        .as_str()
        .expect("created member should have an id")
        .to_string();
    world
        .member_ids
        .insert(member_name, member_id);
}

#[given(expr = "team {string} of tenant {string} contains member {string}")]
async fn tenant_team_contains_member(
    world: &mut SurfaceWorld,
    team_name: String,
    tenant: String,
    member_name: String,
) {
    let member_id = id_of(&world.member_ids, "member", &member_name);
    let response = world
        .admin_client()
        .create_team(json!({
            "id": "server-assigned",
            "name": team_name,
            "status": "enabled",
            "test_fixture": true,
            "tenant_id": tenant,
            "members": [member_id]
        }))
        .await;
    assert_eq!(response.status, 200, "expected team creation to succeed: {}", response.text);
    let team_id = response.body["id"]
        .as_str()
        .expect("created team should have an id")
        .to_string();
    world
        .team_ids
        .insert(team_name, team_id);
}

#[given(expr = "management access token {string} for tenant {string} is limited to Member {string}")]
async fn tenant_token_limited_to_member(
    world: &mut SurfaceWorld,
    token_name: String,
    tenant: String,
    member_name: String,
) {
    let member_id = id_of(&world.member_ids, "member", &member_name);
    issue_tenant_token(world, &token_name, &tenant, "members.view", &format!("members:{member_id}")).await;
}

#[given(expr = "management access token {string} for tenant {string} is limited to Team {string}")]
async fn tenant_token_limited_to_team(
    world: &mut SurfaceWorld,
    token_name: String,
    tenant: String,
    team_name: String,
) {
    let team_id = id_of(&world.team_ids, "team", &team_name);
    issue_tenant_token(world, &token_name, &tenant, "teams.view", &format!("teams:{team_id}")).await;
}

#[when(expr = "human user {string} requests the Members usage list")]
async fn human_user_requests_members_usage_list(
    world: &mut SurfaceWorld,
    username: String,
) {
    human_user_requests(world, &username, MEMBERS_USAGE_LIST).await;
}

#[when(expr = "human user {string} requests the Teams usage list")]
async fn human_user_requests_teams_usage_list(
    world: &mut SurfaceWorld,
    username: String,
) {
    human_user_requests(world, &username, TEAMS_USAGE_LIST).await;
}

#[when(expr = "management access token {string} requests the usage history")]
async fn management_token_requests_usage_history(
    world: &mut SurfaceWorld,
    token_name: String,
) {
    let token = token_of(world, &token_name);
    let response = world
        .admin_client()
        .get_admin_json_with_bearer(USAGE_HISTORY, &token)
        .await;
    world.admin_response = Some(response);
}

#[when(expr = "management access token {string} requests the Members usage list for tenant {string}")]
async fn tenant_token_requests_members_usage_list(
    world: &mut SurfaceWorld,
    token_name: String,
    tenant: String,
) {
    tenant_token_requests(world, &token_name, &tenant, MEMBERS_USAGE_LIST).await;
}

#[when(expr = "management access token {string} requests the Teams usage list for tenant {string}")]
async fn tenant_token_requests_teams_usage_list(
    world: &mut SurfaceWorld,
    token_name: String,
    tenant: String,
) {
    tenant_token_requests(world, &token_name, &tenant, TEAMS_USAGE_LIST).await;
}

#[when("the operator requests the usage history")]
async fn operator_requests_usage_history(world: &mut SurfaceWorld) {
    let response = world
        .admin_client()
        .get_admin_json(USAGE_HISTORY)
        .await;
    world.admin_response = Some(response);
}

#[then("the usage request is forbidden")]
fn usage_request_is_forbidden(world: &mut SurfaceWorld) {
    let response = admin_response(world);
    assert_eq!(
        response.status, 403,
        "expected the usage request to be forbidden, got {}: {}",
        response.status, response.text
    );
    assert!(
        response
            .text
            .to_ascii_lowercase()
            .contains("permission"),
        "expected a missing permission to be the reason: {}",
        response.text
    );
}

#[then(expr = "the usage list names only member {string}")]
fn usage_list_names_only_member(
    world: &mut SurfaceWorld,
    member_name: String,
) {
    let member_id = id_of(&world.member_ids, "member", &member_name);
    assert_lists_only(admin_response(world), "member_id", &member_id);
}

#[then(expr = "the usage list names only team {string}")]
fn usage_list_names_only_team(
    world: &mut SurfaceWorld,
    team_name: String,
) {
    let team_id = id_of(&world.team_ids, "team", &team_name);
    assert_lists_only(admin_response(world), "team_id", &team_id);
}

#[then(expr = "the Members usage list shows member {string} with its spend, tokens and budget period")]
async fn members_usage_list_shows_member(
    world: &mut SurfaceWorld,
    member_name: String,
) {
    let member_id = id_of(&world.member_ids, "member", &member_name);
    let entry = list_entry(world, MEMBERS_USAGE_LIST, "member_id", &member_id).await;
    assert_eq!(entry["label"], member_name, "expected the entry to carry the Member's label: {entry}");
    assert_usage_figures(&entry);
    for field in ["period_start", "period_end"] {
        let at = entry[field]
            .as_str()
            .unwrap_or_else(|| panic!("expected {field} as a timestamp: {entry}"));
        chrono::DateTime::parse_from_rfc3339(at).unwrap_or_else(|e| panic!("expected {field} in RFC 3339: {e}"));
    }
}

#[then(expr = "the Teams usage list shows team {string} with its spend and tokens")]
async fn teams_usage_list_shows_team(
    world: &mut SurfaceWorld,
    team_name: String,
) {
    let team_id = id_of(&world.team_ids, "team", &team_name);
    let entry = list_entry(world, TEAMS_USAGE_LIST, "team_id", &team_id).await;
    assert_eq!(entry["name"], team_name, "expected the entry to carry the Team's name: {entry}");
    assert_usage_figures(&entry);
}

#[then("the usage history marks no period as counted twice")]
fn usage_history_marks_no_period(world: &mut SurfaceWorld) {
    let response = admin_response(world);
    assert_eq!(response.status, 200, "expected the usage history to be readable: {}", response.text);
    let history = response
        .body
        .as_object()
        .unwrap_or_else(|| panic!("expected the usage history as an object: {}", response.text));
    assert!(
        history
            .get("double_counted_before")
            .is_some_and(Value::is_null),
        "expected a fresh appliance to report no double-counted period: {}",
        response.text
    );
}

async fn issue_tenant_token(
    world: &mut SurfaceWorld,
    token_name: &str,
    tenant: &str,
    permission: &str,
    resource: &str,
) {
    let issuer = login_human_user(world, TOKEN_ISSUER, ADMINISTRATOR_ROLE).await;
    let response = issuer
        .post_admin_json(
            "/api/v1/access-tokens",
            json!({
                "name": token_name,
                "scopes": [permission],
                "resource_pattern": format!("TENANT:${{{TENANT_HEADER}}}:{resource}"),
                "required_headers": [{ "name": TENANT_HEADER, "pattern": tenant }],
            }),
        )
        .await;
    assert_eq!(response.status, 201, "tenant-restricted access token should be created: {}", response.text);
    let token = response.body["token"]
        .as_str()
        .expect("management access-token response should contain the raw token")
        .to_string();
    world
        .management_tokens
        .insert(token_name.to_string(), token);
}

async fn human_user_requests(
    world: &mut SurfaceWorld,
    username: &str,
    path: &str,
) {
    let client = latest_client(world, username);
    world.admin_response = Some(
        client
            .get_admin_json(path)
            .await,
    );
}

async fn tenant_token_requests(
    world: &mut SurfaceWorld,
    token_name: &str,
    tenant: &str,
    path: &str,
) {
    let token = token_of(world, token_name);
    let client = latest_client(world, TOKEN_ISSUER);
    world.admin_response = Some(
        client
            .get_admin_json_with_bearer_and_headers(path, &token, [(TENANT_HEADER, tenant)])
            .await,
    );
}

async fn list_entry(
    world: &SurfaceWorld,
    path: &str,
    id_field: &str,
    id: &str,
) -> Value {
    let response = world
        .admin_client()
        .get_admin_json(path)
        .await;
    assert_eq!(response.status, 200, "expected {path} to succeed: {}", response.text);
    response
        .body
        .as_array()
        .unwrap_or_else(|| panic!("expected {path} to return a list: {}", response.text))
        .iter()
        .find(|entry| entry[id_field] == id)
        .cloned()
        .unwrap_or_else(|| panic!("expected {path} to list {id}: {}", response.text))
}

fn assert_usage_figures(entry: &Value) {
    assert!(entry["total_cost"].is_number(), "expected the entry's spend: {entry}");
    assert!(entry["total_tokens"].is_u64(), "expected the entry's tokens: {entry}");
    for cap in ["monthly_budget_usd", "monthly_token_cap"] {
        assert!(entry.get(cap).is_some(), "expected the entry to carry {cap}: {entry}");
    }
}

fn assert_lists_only(
    response: &RecordedResponse,
    id_field: &str,
    id: &str,
) {
    assert_eq!(response.status, 200, "expected the usage list to be readable: {}", response.text);
    let ids: Vec<Option<&str>> = response
        .body
        .as_array()
        .unwrap_or_else(|| panic!("expected the usage list as an array: {}", response.text))
        .iter()
        .map(|entry| entry[id_field].as_str())
        .collect();
    assert_eq!(ids, [Some(id)], "expected the token to see only {id}: {}", response.text);
}

fn admin_response(world: &SurfaceWorld) -> &RecordedResponse {
    world
        .admin_response
        .as_ref()
        .expect("a usage request should have been made")
}

fn token_of(
    world: &SurfaceWorld,
    token_name: &str,
) -> String {
    world
        .management_tokens
        .get(token_name)
        .unwrap_or_else(|| panic!("management access token {token_name:?} should exist"))
        .clone()
}

fn id_of(
    ids: &std::collections::HashMap<String, String>,
    kind: &str,
    name: &str,
) -> String {
    ids.get(name)
        .unwrap_or_else(|| panic!("{kind} {name:?} should have an id"))
        .clone()
}
