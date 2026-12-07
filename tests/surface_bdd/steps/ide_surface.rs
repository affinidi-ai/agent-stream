use super::support::*;
use crate::world::SurfaceWorld;
use cucumber::{given, then, when};
use serde_json::json;

#[given(expr = "the operator has published IDE Surface {string} for route {string}")]
async fn operator_has_published_ide_surface(
    world: &mut SurfaceWorld,
    surface_name: String,
    route: String,
) {
    world.ensure_operator().await;
    publish_ide_surface(world, None, surface_name, route).await;
}

#[given(expr = "IDE Surface {string} publishes LLM Surface {string} as model {string}")]
async fn ide_surface_publishes_llm_surface_as_model(
    world: &mut SurfaceWorld,
    ide_surface_name: String,
    llm_surface_name: String,
    model: String,
) {
    update_surface(
        world,
        &ide_surface_name,
        |pipe| {
            pipe["pipe_type"]["config"]["members"]
                .as_array_mut()
                .expect("IDE Surface members should be an array")
                .push(json!({
                    "pipe_id": surface_id(&llm_surface_name),
                    "mnemonic": model,
                    "expose": true
                }));
        },
        "member",
    )
    .await;
}

#[given(expr = "IDE Surface {string} passes Anthropic Messages requests through")]
async fn ide_surface_passes_anthropic_messages_through(
    world: &mut SurfaceWorld,
    surface_name: String,
) {
    update_surface(
        world,
        &surface_name,
        |pipe| pipe["pipe_type"]["config"]["anthropic_passthrough"] = json!({ "enabled": true }),
        "Anthropic pass-through",
    )
    .await;
}

#[given(expr = "IDE Surface {string} forwards the caller's own Anthropic credential")]
async fn ide_surface_forwards_callers_own_anthropic_credential(
    world: &mut SurfaceWorld,
    surface_name: String,
) {
    update_surface(
        world,
        &surface_name,
        |pipe| pipe["pipe_type"]["config"]["anthropic_passthrough"]["forward_caller_credential"] = json!(true),
        "caller credential forwarding",
    )
    .await;
}

#[when(
    expr = "the caller sends an Anthropic Messages request for model {string} to IDE Surface {string} with their own Anthropic key and header {string} value {string}"
)]
async fn caller_sends_anthropic_message_with_own_key(
    world: &mut SurfaceWorld,
    model: String,
    surface_name: String,
    header: String,
    value: String,
) {
    let own_key = Some(("x-api-key", OWN_ANTHROPIC_KEY));
    send_anthropic_message_with_front_door_header(world, &surface_name, &model, &header, &value, own_key).await;
}

#[when(
    expr = "the caller sends an Anthropic Messages request for model {string} to IDE Surface {string} with their own Anthropic sign-in and header {string} value {string}"
)]
async fn caller_sends_anthropic_message_with_own_sign_in(
    world: &mut SurfaceWorld,
    model: String,
    surface_name: String,
    header: String,
    value: String,
) {
    let own_sign_in = Some(("authorization", OWN_ANTHROPIC_SIGN_IN));
    send_anthropic_message_with_front_door_header(world, &surface_name, &model, &header, &value, own_sign_in).await;
}

#[when(
    expr = "the caller sends an Anthropic Messages request for model {string} to IDE Surface {string} with header {string} value {string} and no Anthropic credential"
)]
async fn caller_sends_anthropic_message_without_own_key(
    world: &mut SurfaceWorld,
    model: String,
    surface_name: String,
    header: String,
    value: String,
) {
    send_anthropic_message_with_front_door_header(world, &surface_name, &model, &header, &value, None).await;
}

#[then(expr = "the caller is told in the Anthropic error format to send their own Anthropic credential")]
async fn caller_is_told_to_send_own_anthropic_credential(world: &mut SurfaceWorld) {
    let response = world
        .caller_response
        .as_ref()
        .expect("caller response should be recorded");
    assert_eq!(response.status, 401, "expected the request to be refused, got {}: {}", response.status, response.text);
    assert_eq!(response.body["type"], "error", "expected an Anthropic error, got {}", response.text);
    assert_eq!(response.body["error"]["type"], "authentication_error", "got {}", response.text);
    assert!(
        response.body["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("your own Anthropic credential")),
        "expected the refusal to ask for the caller's own credential, got {}",
        response.text
    );
}

#[when(
    expr = "the caller sends a chat completion request for model {string} to IDE Surface {string} with header {string} value {string}"
)]
async fn caller_sends_chat_completion_with_front_door_header(
    world: &mut SurfaceWorld,
    model: String,
    surface_name: String,
    header: String,
    value: String,
) {
    let route = route_for_surface(world, &surface_name);
    let path = format!("{}/v1/chat/completions", route.trim_end_matches('/'));
    let body = json!({
        "model": model,
        "messages": [{ "role": "user", "content": DEFAULT_CALLER_PROMPT }]
    });
    let response = world
        .admin_client()
        .post_caller_json_with_header(&path, body, &header, &value)
        .await;
    world.last_caller_prompt = Some(DEFAULT_CALLER_PROMPT.to_string());
    world.caller_response = Some(response);
}

#[then(expr = "the caller is told the IDE Surface does not accept that API format")]
async fn caller_is_told_the_api_format_is_not_accepted(world: &mut SurfaceWorld) {
    let response = world
        .caller_response
        .as_ref()
        .expect("caller response should be recorded");
    assert_eq!(response.status, 404, "expected the request to be refused, got {}: {}", response.status, response.text);
    assert_eq!(response.body["error"]["code"], "ingress_format_not_accepted", "got {}", response.text);
}

#[when(expr = "the caller sends an Anthropic Messages request for model {string} to IDE Surface {string}")]
async fn caller_sends_anthropic_message_to_ide_surface(
    world: &mut SurfaceWorld,
    model: String,
    surface_name: String,
) {
    send_anthropic_message(world, &surface_name, &model, false, None, None).await;
}

#[given(
    expr = "the caller has sent an Anthropic Messages request for model {string} to IDE Surface {string} with caller API key {string}"
)]
async fn caller_has_sent_anthropic_message_with_api_key(
    world: &mut SurfaceWorld,
    model: String,
    surface_name: String,
    api_key: String,
) {
    send_anthropic_message(world, &surface_name, &model, false, None, Some(&api_key)).await;
    let response = caller_response(world);
    assert_eq!(response.status, 200, "expected the message to be served, got {}: {}", response.status, response.text);
}

#[when(
    expr = "the caller counts the tokens of an Anthropic Messages request for model {string} on IDE Surface {string}"
)]
async fn caller_counts_anthropic_tokens(
    world: &mut SurfaceWorld,
    model: String,
    surface_name: String,
) {
    count_anthropic_tokens(world, &surface_name, &model, None).await;
}

#[when(
    expr = "the caller counts the tokens of an Anthropic Messages request for model {string} on IDE Surface {string} with caller API key {string}"
)]
async fn caller_counts_anthropic_tokens_with_api_key(
    world: &mut SurfaceWorld,
    model: String,
    surface_name: String,
    api_key: String,
) {
    count_anthropic_tokens(world, &surface_name, &model, Some(&api_key)).await;
}

#[then(expr = "the caller receives the token count from provider {string} unchanged")]
async fn caller_receives_token_count_unchanged(
    world: &mut SurfaceWorld,
    provider_name: String,
) {
    let response = caller_response(world);
    assert_eq!(response.status, 200, "expected a token count, got {}: {}", response.status, response.text);
    assert_eq!(
        response.body,
        json!({ "input_tokens": 11 }),
        "expected provider {provider_name:?}'s own count, got {}",
        response.text
    );
}

#[then(expr = "the caller is rejected by source authentication in the Anthropic error format")]
async fn caller_is_rejected_by_source_authentication_as_anthropic(world: &mut SurfaceWorld) {
    let response = caller_response(world);
    assert_eq!(
        response.status, 401,
        "expected a source authentication rejection, got {}: {}",
        response.status, response.text
    );
    assert_eq!(response.body["type"], "error", "expected an Anthropic error, got {}", response.text);
    assert_eq!(response.body["error"]["type"], "authentication_error", "got {}", response.text);
    assert_eq!(
        response
            .headers
            .get("x-agent-stream-ingress-skin")
            .map(String::as_str),
        Some("anthropic_messages"),
        "expected the Anthropic Messages skin"
    );
}

#[when(
    expr = "the caller sends an Anthropic Messages request with body field {string} value {string} for model {string} to IDE Surface {string}"
)]
async fn caller_sends_anthropic_message_with_body_field_to_ide_surface(
    world: &mut SurfaceWorld,
    field: String,
    value: String,
    model: String,
    surface_name: String,
) {
    send_anthropic_message(world, &surface_name, &model, false, Some((field.as_str(), value.as_str())), None).await;
}

#[when(expr = "the caller sends a streamed Anthropic Messages request for model {string} to IDE Surface {string}")]
async fn caller_sends_streamed_anthropic_message_to_ide_surface(
    world: &mut SurfaceWorld,
    model: String,
    surface_name: String,
) {
    send_anthropic_message(world, &surface_name, &model, true, None, None).await;
}

#[then(expr = "the caller is told the model cannot be served as an Anthropic pass-through")]
async fn caller_is_told_model_cannot_be_passed_through(world: &mut SurfaceWorld) {
    let response = world
        .caller_response
        .as_ref()
        .expect("caller response should be recorded");
    assert_eq!(response.status, 400, "expected a pass-through refusal, got {}: {}", response.status, response.text);
    assert_eq!(response.body["type"], "error", "expected an Anthropic error, got {}", response.text);
    assert_eq!(response.body["error"]["type"], "invalid_request_error", "got {}", response.text);
    assert!(
        response.body["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("cannot be served as an Anthropic pass-through")),
        "expected the pass-through refusal, got {}",
        response.text
    );
}

#[then(expr = "the caller receives the Anthropic message from provider {string} unchanged")]
async fn caller_receives_anthropic_message_unchanged(
    world: &mut SurfaceWorld,
    provider_name: String,
) {
    let response = world
        .caller_response
        .as_ref()
        .expect("caller response should be recorded");
    assert_eq!(response.status, 200, "expected an Anthropic message, got {}: {}", response.status, response.text);
    assert_eq!(response.body["id"], "msg_bdd", "expected the provider's own message, not a converted one");
    assert_eq!(response.body["content"][0]["text"], format!("hello from {provider_name}"));
    assert_eq!(response.body["usage"]["output_tokens"], 7);
}

#[then(expr = "the caller receives an Anthropic message from provider {string}")]
async fn caller_receives_anthropic_message(
    world: &mut SurfaceWorld,
    provider_name: String,
) {
    let response = world
        .caller_response
        .as_ref()
        .expect("caller response should be recorded");
    assert_eq!(response.status, 200, "expected an Anthropic message, got {}: {}", response.status, response.text);
    assert_eq!(response.body["type"], "message");
    assert_eq!(response.body["content"][0]["text"], format!("hello from {provider_name}"));
}

#[then(expr = "the caller receives the Anthropic event stream from provider {string} unchanged")]
async fn caller_receives_anthropic_event_stream_unchanged(
    world: &mut SurfaceWorld,
    provider_name: String,
) {
    let response = world
        .caller_response
        .as_ref()
        .expect("caller response should be recorded");
    assert_eq!(response.status, 200, "expected an event stream, got {}: {}", response.status, response.text);
    assert!(
        response
            .headers
            .get("content-type")
            .is_some_and(|value| value.starts_with("text/event-stream")),
        "expected an event stream, got {:?}",
        response.headers
    );
    for expected in [
        "\"id\":\"msg_bdd\"".to_string(),
        format!("\"text\":\"hello from {provider_name}\""),
        "event: message_stop".to_string(),
    ] {
        assert!(
            response
                .text
                .contains(&expected),
            "expected {expected} in the stream, got {}",
            response.text
        );
    }
}

#[when(expr = "member {string} discovers models from IDE Surface {string}")]
async fn member_discovers_models_from_ide_surface(
    world: &mut SurfaceWorld,
    member_name: String,
    surface_name: String,
) {
    let route = route_for_surface(world, &surface_name);
    let path = format!("{}/v1/models", route.trim_end_matches('/'));
    let (header, value) = member_identity_header(world, &member_name);
    world.caller_response = Some(
        world
            .admin_client()
            .get_caller_json_with_header(&path, &header, &value)
            .await,
    );
}

#[when(expr = "the caller asks IDE Surface {string} for a VP challenge")]
async fn caller_asks_ide_surface_for_vp_challenge(
    world: &mut SurfaceWorld,
    surface_name: String,
) {
    request_vp_challenge(world, &surface_name).await;
}

#[when(expr = "the caller discovers models from IDE Surface {string}")]
async fn caller_discovers_models_from_ide_surface(
    world: &mut SurfaceWorld,
    surface_name: String,
) {
    let route = route_for_surface(world, &surface_name);
    let path = format!("{}/v1/models", route.trim_end_matches('/'));
    world.caller_response = Some(
        world
            .admin_client()
            .get_caller_json(&path)
            .await,
    );
}

#[when(expr = "the caller discovers models from IDE Surface {string} with caller API key {string}")]
async fn caller_discovers_ide_models_with_api_key(
    world: &mut SurfaceWorld,
    surface_name: String,
    api_key: String,
) {
    let route = route_for_surface(world, &surface_name);
    let path = format!("{}/v1/models", route.trim_end_matches('/'));
    world.caller_response = Some(
        world
            .admin_client()
            .get_caller_json_with_api_key(&path, &api_key)
            .await,
    );
}

#[when(expr = "the caller discovers models from IDE Surface {string} with access tier {string}")]
async fn caller_discovers_ide_models_with_access_tier(
    world: &mut SurfaceWorld,
    surface_name: String,
    access_tier: String,
) {
    let route = route_for_surface(world, &surface_name);
    let path = format!("{}/v1/models", route.trim_end_matches('/'));
    world.caller_response = Some(
        world
            .admin_client()
            .get_caller_json_with_access_tier(&path, &access_tier)
            .await,
    );
}

#[when(expr = "the caller invokes model {string} through IDE Surface {string}")]
async fn caller_invokes_model_through_ide_surface(
    world: &mut SurfaceWorld,
    model: String,
    surface_name: String,
) {
    invoke_ide_model(world, &surface_name, &model, None).await;
}

#[when(expr = "the caller invokes model {string} through IDE Surface {string} with access tier {string}")]
async fn caller_invokes_model_through_ide_surface_with_access_tier(
    world: &mut SurfaceWorld,
    model: String,
    surface_name: String,
    access_tier: String,
) {
    invoke_ide_model(world, &surface_name, &model, Some(("X-Access-Tier", access_tier.as_str()))).await;
}

#[when(expr = "member {string} invokes model {string} through IDE Surface {string}")]
async fn member_invokes_model_through_ide_surface(
    world: &mut SurfaceWorld,
    member_name: String,
    model: String,
    surface_name: String,
) {
    let route = route_for_surface(world, &surface_name);
    let path = format!("{}/v1/chat/completions", route.trim_end_matches('/'));
    let (header, value) = member_identity_header(world, &member_name);
    let response = world
        .admin_client()
        .post_caller_json_with_header(
            &path,
            json!({
                "model": model,
                "messages": [
                    { "role": "user", "content": DEFAULT_CALLER_PROMPT }
                ]
            }),
            &header,
            &value,
        )
        .await;
    world.last_caller_prompt = Some(DEFAULT_CALLER_PROMPT.to_string());
    world.caller_response = Some(response);
}

#[given(expr = "IDE Surface {string} attributes usage to the project each request names")]
async fn ide_surface_attributes_usage_to_projects(
    world: &mut SurfaceWorld,
    surface_name: String,
) {
    configure_project_attribution(world, &surface_name, false).await;
}

#[given(expr = "IDE Surface {string} requires every request to name a project")]
async fn ide_surface_requires_a_project(
    world: &mut SurfaceWorld,
    surface_name: String,
) {
    configure_project_attribution(world, &surface_name, true).await;
}

async fn configure_project_attribution(
    world: &mut SurfaceWorld,
    surface_name: &str,
    required: bool,
) {
    update_surface(
        world,
        surface_name,
        |pipe| {
            pipe["pipe_type"]["config"]["project_attribution"] = json!({ "enabled": true, "required": required });
        },
        "project attribution",
    )
    .await;
}

#[when(expr = "member {string} invokes model {string} through IDE Surface {string} for project {string}")]
async fn member_invokes_model_through_ide_surface_for_project(
    world: &mut SurfaceWorld,
    member_name: String,
    model: String,
    surface_name: String,
    project: String,
) {
    invoke_through_ide_surface_for_project(world, &member_name, &model, &surface_name, &project, false).await;
}

#[when(expr = "member {string} streams model {string} through IDE Surface {string} for project {string}")]
async fn member_streams_model_through_ide_surface_for_project(
    world: &mut SurfaceWorld,
    member_name: String,
    model: String,
    surface_name: String,
    project: String,
) {
    invoke_through_ide_surface_for_project(world, &member_name, &model, &surface_name, &project, true).await;
}

async fn invoke_through_ide_surface_for_project(
    world: &mut SurfaceWorld,
    member_name: &str,
    model: &str,
    surface_name: &str,
    project: &str,
    stream: bool,
) {
    let route = route_for_surface(world, surface_name);
    let path = format!("{}/v1/chat/completions", route.trim_end_matches('/'));
    let (header, value) = member_identity_header(world, member_name);
    let response = world
        .admin_client()
        .post_caller_json_with_headers(
            &path,
            json!({
                "model": model,
                "stream": stream,
                "messages": [{ "role": "user", "content": DEFAULT_CALLER_PROMPT }]
            }),
            [(header.as_str(), value.as_str()), ("X-Agent-Stream-Project", project)],
        )
        .await;
    world.last_caller_prompt = Some(DEFAULT_CALLER_PROMPT.to_string());
    world.caller_response = Some(response);
}

#[then(expr = "the caller is refused because project {string} is not one of their Teams")]
async fn caller_is_refused_for_project(
    world: &mut SurfaceWorld,
    project: String,
) {
    let response = world
        .caller_response
        .as_ref()
        .expect("caller response should be recorded");
    assert_eq!(response.status, 403, "expected the project to be refused, got {}: {}", response.status, response.text);
    assert_eq!(response.body["error"]["code"], "project_not_permitted", "unexpected refusal: {}", response.text);
    assert!(
        response.body["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains(&project)),
        "expected the refusal to name project {project:?}: {}",
        response.text
    );
}

#[then(expr = "the caller is told to name a project")]
async fn caller_is_told_to_name_a_project(world: &mut SurfaceWorld) {
    let response = world
        .caller_response
        .as_ref()
        .expect("caller response should be recorded");
    assert_eq!(response.status, 400, "expected the request to be refused, got {}: {}", response.status, response.text);
    assert_eq!(response.body["error"]["code"], "project_required", "unexpected refusal: {}", response.text);
}

#[given(expr = "the caller has cached a chat completion for model {string} through IDE Surface {string}")]
async fn caller_has_cached_chat_completion_through_ide_surface(
    world: &mut SurfaceWorld,
    model: String,
    surface_name: String,
) {
    send_chat_completion_to_ide_surface(world, &model, &surface_name).await;
    let response = world
        .caller_response
        .as_ref()
        .expect("cache-populating response should be recorded");
    assert_eq!(
        response.status, 200,
        "expected cache-populating request to succeed, got {}: {}",
        response.status, response.text
    );
    assert_eq!(
        response
            .headers
            .get("x-agent-stream-cache")
            .map(String::as_str),
        Some("miss"),
        "expected cache-populating request to report a miss"
    );
}

#[when(expr = "the caller sends a chat completion request for model {string} to IDE Surface {string}")]
async fn caller_sends_chat_completion_for_model_to_ide_surface(
    world: &mut SurfaceWorld,
    model: String,
    surface_name: String,
) {
    send_chat_completion_to_ide_surface(world, &model, &surface_name).await;
}

async fn send_chat_completion_to_ide_surface(
    world: &mut SurfaceWorld,
    model: &str,
    surface_name: &str,
) {
    let route = route_for_surface(world, surface_name);
    let path = format!("{}/v1/chat/completions", route.trim_end_matches('/'));
    let response = world
        .admin_client()
        .post_caller_json(
            &path,
            json!({
                "model": model,
                "messages": [
                    { "role": "user", "content": DEFAULT_CALLER_PROMPT }
                ]
            }),
        )
        .await;
    world.last_caller_prompt = Some(DEFAULT_CALLER_PROMPT.to_string());
    world.caller_response = Some(response);
}

#[when(
    expr = "the caller sends a chat completion request for model {string} to IDE Surface {string} with a provider identity token"
)]
async fn caller_sends_chat_completion_for_model_to_ide_surface_with_upstream_identity(
    world: &mut SurfaceWorld,
    model: String,
    surface_name: String,
) {
    let route = route_for_surface(world, &surface_name);
    let path = format!("{}/v1/chat/completions", route.trim_end_matches('/'));
    let response = world
        .admin_client()
        .post_caller_json_with_headers(
            &path,
            json!({
                "model": model,
                "messages": [
                    { "role": "user", "content": DEFAULT_CALLER_PROMPT }
                ]
            }),
            [(UPSTREAM_AUTHORIZATION, UPSTREAM_IDENTITY_TOKEN)],
        )
        .await;
    world.last_caller_prompt = Some(DEFAULT_CALLER_PROMPT.to_string());
    world.caller_response = Some(response);
}

#[then(expr = "model {string} is available to the caller")]
async fn model_is_available_to_caller(
    world: &mut SurfaceWorld,
    model: String,
) {
    assert_model_discovery_response(world);
    assert!(model_is_listed(world, &model), "expected model {model:?} to be available");
}

#[then(expr = "model {string} is not available to the caller")]
async fn model_is_not_available_to_caller(
    world: &mut SurfaceWorld,
    model: String,
) {
    assert_model_discovery_response(world);
    assert!(
        !model_is_listed(world, &model),
        "expected model {model:?} not to be available, got {}",
        caller_response(world).text
    );
}

#[then(expr = "the caller is told the IDE model was not found")]
async fn caller_is_told_ide_model_was_not_found(world: &mut SurfaceWorld) {
    assert_ide_model_error(world, "model_not_found");
}

#[then(expr = "the caller is told the IDE model is unavailable")]
async fn caller_is_told_ide_model_is_unavailable(world: &mut SurfaceWorld) {
    assert_ide_model_error(world, "model_not_available");
}

fn assert_model_discovery_response(world: &SurfaceWorld) {
    let response = world
        .caller_response
        .as_ref()
        .expect("caller response should be recorded");
    assert_eq!(response.status, 200, "expected successful model discovery, got {}: {}", response.status, response.text);
    assert!(response.body["data"].is_array(), "expected model discovery data array, got {}", response.text);
}

fn model_is_listed(
    world: &SurfaceWorld,
    expected_model: &str,
) -> bool {
    world
        .caller_response
        .as_ref()
        .and_then(|response| response.body["data"].as_array())
        .is_some_and(|models| {
            models
                .iter()
                .any(|model| model["id"] == expected_model)
        })
}

fn assert_ide_model_error(
    world: &SurfaceWorld,
    expected_code: &str,
) {
    let response = world
        .caller_response
        .as_ref()
        .expect("caller response should be recorded");
    assert_eq!(response.status, 404, "expected IDE model rejection, got {}: {}", response.status, response.text);
    assert_eq!(
        response.body["error"]["type"], "invalid_request_error",
        "expected IDE model error type, got {}",
        response.text
    );
    assert_eq!(
        response.body["error"]["code"], expected_code,
        "expected IDE model error code {expected_code:?}, got {}",
        response.text
    );
}

const SIGN_IN_ISSUER: &str = "https://login.example.test/developers/v2.0";
const SIGN_IN_AUDIENCE: &str = "api://agent-stream";
const PERSONAL_KEY_HEADER: &str = "X-Agent-Stream-Key";

#[given(expr = "member {string} is identified by their sign-in {string}")]
async fn member_is_identified_by_their_sign_in(
    world: &mut SurfaceWorld,
    member_name: String,
    email: String,
) {
    create_member(world, &member_name, "X-Caller-Email", &email, MemberLimits::default()).await;
}

#[given(expr = "LLM Surface {string} counts usage against the member each caller's key names")]
async fn llm_surface_counts_usage_against_key_member(
    world: &mut SurfaceWorld,
    surface_name: String,
) {
    update_surface(
        world,
        &surface_name,
        |pipe| {
            pipe["team_attribution"] = json!({
                "enabled": true,
                "caller_identity_sources": [{ "type": "api_key" }],
                "enforce": true,
                "allow_individual_overage": false,
                "allowed_teams": []
            });
        },
        "usage attribution by caller key",
    )
    .await;
}

#[given(expr = "IDE Surface {string} issues personal keys to developers who sign in")]
async fn ide_surface_issues_personal_keys(
    world: &mut SurfaceWorld,
    surface_name: String,
) {
    world.ensure_operator().await;
    let response = world
        .admin_client()
        .create_jwt_verification_strategy(json!({
            "name": format!("{surface_name} developer sign-in"),
            "expected_issuer": SIGN_IN_ISSUER,
            "jwks_source": crate::bdd_support::jwt::static_jwks_source()
        }))
        .await;
    assert_eq!(
        response.status, 201,
        "expected JWT strategy creation to succeed, got {}: {}",
        response.status, response.text
    );
    let strategy_id = response.body["id"]
        .as_str()
        .expect("JWT strategy response should include id")
        .to_string();
    update_surface(
        world,
        &surface_name,
        |pipe| {
            pipe["source_auth"] = json!({
                "type": "api_key_provider",
                "extraction": { "source": "http_header", "field": PERSONAL_KEY_HEADER },
                "agent_id": pipe["id"].clone()
            });
            let config = &mut pipe["pipe_type"]["config"];
            config["client_auth"] = json!({
                "provider": "entra",
                "tenant_id": "developers",
                "client_id": "agent-stream-ide",
                "scopes": [format!("{SIGN_IN_AUDIENCE}/access_as_user")]
            });
            config["personal_keys"] = json!({
                "enabled": true,
                "sign_in": {
                    "jwt_verification_strategy_id": strategy_id,
                    "audiences": [SIGN_IN_AUDIENCE]
                },
                "identity_claim": "email",
                "lifetime_days": 30
            });
        },
        "personal keys",
    )
    .await;
}

#[given(expr = "the operator has stopped IDE Surface {string} issuing personal keys")]
async fn ide_surface_stops_issuing_personal_keys(
    world: &mut SurfaceWorld,
    surface_name: String,
) {
    update_surface(
        world,
        &surface_name,
        |pipe| {
            pipe["pipe_type"]["config"]["personal_keys"]["enabled"] = json!(false);
        },
        "personal keys switched off",
    )
    .await;
}

#[given(expr = "the operator has disabled member {string}")]
async fn operator_has_disabled_member(
    world: &mut SurfaceWorld,
    member_name: String,
) {
    let member_id = world
        .member_ids
        .get(&member_name)
        .cloned()
        .unwrap_or_else(|| panic!("member {member_name:?} should exist"));
    let path = format!("/v1/members/{member_id}");
    let mut member = world
        .admin_client()
        .get_admin_json(&path)
        .await
        .body;
    member["status"] = json!("disabled");
    let response = world
        .admin_client()
        .put_admin_json(&path, member)
        .await;
    assert_eq!(response.status, 200, "expected the member to be disabled, got {}: {}", response.status, response.text);
}

async fn ask_for_personal_key(
    world: &mut SurfaceWorld,
    surface_name: &str,
    sign_in_token: &str,
) {
    let route = route_for_surface(world, surface_name);
    let path = format!("{}/v1/personal-key", route.trim_end_matches('/'));
    let authorization = format!("Bearer {sign_in_token}");
    let response = world
        .admin_client()
        .post_caller_json_with_header(&path, json!({}), "Authorization", &authorization)
        .await;
    world.personal_key = response.body["key"]
        .as_str()
        .zip(response.body["header"].as_str())
        .map(|(key, header)| (header.to_string(), key.to_string()));
    world.caller_response = Some(response);
}

#[when(expr = "{string} signs in to IDE Surface {string} for a personal key")]
async fn developer_signs_in_for_personal_key(
    world: &mut SurfaceWorld,
    email: String,
    surface_name: String,
) {
    let token = crate::bdd_support::jwt::signed_token_naming(SIGN_IN_ISSUER, SIGN_IN_AUDIENCE, &email);
    ask_for_personal_key(world, &surface_name, &token).await;
}

#[given(expr = "{string} has signed in to IDE Surface {string} for a personal key")]
async fn developer_has_signed_in_for_personal_key(
    world: &mut SurfaceWorld,
    email: String,
    surface_name: String,
) {
    developer_signs_in_for_personal_key(world, email, surface_name).await;
    let response = world
        .caller_response
        .as_ref()
        .expect("caller response should be recorded");
    assert_eq!(response.status, 200, "expected a personal key, got {}: {}", response.status, response.text);
}

#[when(expr = "the caller asks IDE Surface {string} for a personal key with a sign-in that does not verify")]
async fn caller_asks_for_personal_key_with_bad_sign_in(
    world: &mut SurfaceWorld,
    surface_name: String,
) {
    let token = crate::bdd_support::jwt::invalid_token(SIGN_IN_ISSUER, SIGN_IN_AUDIENCE);
    ask_for_personal_key(world, &surface_name, &token).await;
}

#[then(expr = "the developer receives a personal key for {string} that can name project {string}")]
async fn developer_receives_personal_key(
    world: &mut SurfaceWorld,
    email: String,
    project: String,
) {
    let response = world
        .caller_response
        .as_ref()
        .expect("caller response should be recorded");
    assert_eq!(response.status, 200, "expected a personal key, got {}: {}", response.status, response.text);
    assert_eq!(response.body["identity"], email.as_str(), "unexpected identity: {}", response.text);
    assert_eq!(response.body["header"], PERSONAL_KEY_HEADER, "unexpected key header: {}", response.text);
    assert!(
        response.body["key"]
            .as_str()
            .is_some_and(|key| !key.is_empty()),
        "expected the key itself: {}",
        response.text
    );
    assert!(
        response.body["projects"]
            .as_array()
            .is_some_and(|projects| projects
                .iter()
                .any(|choice| choice["name"] == project.as_str()
                    && choice["id"]
                        .as_str()
                        .is_some_and(|id| !id.is_empty()))),
        "expected project {project:?} among the developer's projects: {}",
        response.text
    );
}

#[then(expr = "the caller is told to sign in again")]
async fn caller_is_told_to_sign_in_again(world: &mut SurfaceWorld) {
    assert_no_personal_key(world, 401, "sign_in_failed");
}

fn assert_no_personal_key(
    world: &SurfaceWorld,
    status: u16,
    code: &str,
) {
    let response = world
        .caller_response
        .as_ref()
        .expect("caller response should be recorded");
    assert_eq!(
        response.status, status,
        "expected the request to be refused, got {}: {}",
        response.status, response.text
    );
    assert_eq!(response.body["error"]["code"], code, "unexpected refusal: {}", response.text);
    assert!(
        response
            .body
            .get("key")
            .is_none(),
        "no key may be issued: {}",
        response.text
    );
}

#[then(expr = "the developer is told their access is disabled")]
async fn developer_is_told_access_is_disabled(world: &mut SurfaceWorld) {
    assert_no_personal_key(world, 403, "sign_in_refused");
}

#[then(expr = "the caller is told the IDE Surface issues no personal keys")]
async fn caller_is_told_no_personal_keys(world: &mut SurfaceWorld) {
    assert_no_personal_key(world, 404, "not_found");
}

async fn check_personal_key(
    world: &mut SurfaceWorld,
    surface_name: &str,
    header: &str,
    key: &str,
) {
    let route = route_for_surface(world, surface_name);
    let path = format!("{}/v1/personal-key", route.trim_end_matches('/'));
    let response = world
        .admin_client()
        .get_caller_json_with_header(&path, header, key)
        .await;
    world.caller_response = Some(response);
}

#[when(expr = "the developer checks their personal key with IDE Surface {string}")]
async fn developer_checks_personal_key(
    world: &mut SurfaceWorld,
    surface_name: String,
) {
    let (header, key) = world
        .personal_key
        .clone()
        .expect("the developer should hold a personal key");
    check_personal_key(world, &surface_name, &header, &key).await;
}

#[when(expr = "the caller checks a personal key that IDE Surface {string} did not issue")]
async fn caller_checks_unknown_personal_key(
    world: &mut SurfaceWorld,
    surface_name: String,
) {
    check_personal_key(world, &surface_name, PERSONAL_KEY_HEADER, "assec_not-issued-by-this-surface").await;
}

#[then(expr = "the personal key is confirmed for {string} and can name project {string}")]
async fn personal_key_is_confirmed(
    world: &mut SurfaceWorld,
    email: String,
    project: String,
) {
    let response = world
        .caller_response
        .as_ref()
        .expect("caller response should be recorded");
    assert_eq!(response.status, 200, "expected the key to be confirmed, got {}: {}", response.status, response.text);
    assert_eq!(response.body["identity"], email.as_str(), "unexpected identity: {}", response.text);
    assert!(
        response
            .body
            .get("key")
            .is_none(),
        "the check never returns a key: {}",
        response.text
    );
    assert!(
        response.body["projects"]
            .as_array()
            .is_some_and(|projects| projects
                .iter()
                .any(|choice| choice["name"] == project.as_str())),
        "expected project {project:?} among the developer's projects: {}",
        response.text
    );
}

#[then(expr = "the caller is told the personal key is not accepted")]
async fn caller_is_told_key_not_accepted(world: &mut SurfaceWorld) {
    assert_no_personal_key(world, 401, "key_not_accepted");
}

#[when(
    expr = "the developer invokes model {string} through IDE Surface {string} with their personal key for project {string}"
)]
async fn developer_invokes_model_with_personal_key(
    world: &mut SurfaceWorld,
    model: String,
    surface_name: String,
    project: String,
) {
    let route = route_for_surface(world, &surface_name);
    let path = format!("{}/v1/chat/completions", route.trim_end_matches('/'));
    let (header, key) = world
        .personal_key
        .clone()
        .expect("the developer should hold a personal key");
    let response = world
        .admin_client()
        .post_caller_json_with_headers(
            &path,
            json!({
                "model": model,
                "messages": [{ "role": "user", "content": DEFAULT_CALLER_PROMPT }]
            }),
            [(header.as_str(), key.as_str()), ("X-Agent-Stream-Project", project.as_str())],
        )
        .await;
    world.last_caller_prompt = Some(DEFAULT_CALLER_PROMPT.to_string());
    world.caller_response = Some(response);
}
