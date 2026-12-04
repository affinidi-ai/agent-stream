use super::support::*;
use crate::world::SurfaceWorld;
use cucumber::then;

#[then(expr = "the response reports {int} input tokens, {int} output tokens, and {int} total tokens")]
async fn response_reports_token_usage(
    world: &mut SurfaceWorld,
    input_tokens: u64,
    output_tokens: u64,
    total_tokens: u64,
) {
    let response = caller_response(world);
    assert_eq!(
        response
            .headers
            .get("x-agent-stream-input-tokens")
            .map(String::as_str),
        Some(
            input_tokens
                .to_string()
                .as_str()
        )
    );
    assert_eq!(
        response
            .headers
            .get("x-agent-stream-output-tokens")
            .map(String::as_str),
        Some(
            output_tokens
                .to_string()
                .as_str()
        )
    );
    assert_eq!(
        response
            .headers
            .get("x-agent-stream-total-tokens")
            .map(String::as_str),
        Some(
            total_tokens
                .to_string()
                .as_str()
        )
    );
}

#[then(expr = "the response reports the caller's trace id without hyphens")]
async fn response_reports_the_callers_trace_id_without_hyphens(world: &mut SurfaceWorld) {
    let response = caller_response(world);
    let trace_id = &caller_trace(world).trace_id;
    assert_eq!(
        response
            .headers
            .get("x-agent-stream-trace-id"),
        Some(trace_id),
        "expected the response to report trace id {trace_id:?}, got headers {:?}",
        response.headers
    );
}

#[then(expr = "the response reports a cost of {float} dollars")]
async fn response_reports_cost(
    world: &mut SurfaceWorld,
    expected_cost: f64,
) {
    let response = caller_response(world);
    let actual = response
        .headers
        .get("x-agent-stream-cost-usd")
        .expect("response should report cost")
        .parse::<f64>()
        .expect("reported cost should be numeric");
    assert!((actual - expected_cost).abs() < 1e-9, "expected cost {expected_cost}, got {actual}");
}

#[then(expr = "LLM Surface {string} telemetry attributes {int} tokens to the {word} stage")]
async fn telemetry_attributes_tokens_to_stage(
    world: &mut SurfaceWorld,
    surface_name: String,
    expected_tokens: u64,
    stage: String,
) {
    let stats = pipe_stats(world, &surface_name, expected_tokens).await;
    let stage_key = stage.to_ascii_lowercase();
    let stage_stats = &stats["stage_usage"][stage_key];
    let actual = stage_stats["total_input_tokens"]
        .as_u64()
        .unwrap_or(0)
        + stage_stats["total_output_tokens"]
            .as_u64()
            .unwrap_or(0);
    assert_eq!(actual, expected_tokens, "expected {stage} stage token attribution, got {stats}");
}

#[then(expr = "LLM Surface {string} telemetry reports {int} total tokens")]
async fn telemetry_reports_total_tokens(
    world: &mut SurfaceWorld,
    surface_name: String,
    expected_tokens: u64,
) {
    assert_surface_total_tokens(world, &surface_name, expected_tokens).await;
}

#[then(expr = "IDE Surface {string} telemetry reports {int} total tokens")]
async fn ide_surface_telemetry_reports_total_tokens(
    world: &mut SurfaceWorld,
    surface_name: String,
    expected_tokens: u64,
) {
    assert_surface_total_tokens(world, &surface_name, expected_tokens).await;
}

async fn assert_surface_total_tokens(
    world: &SurfaceWorld,
    surface_name: &str,
    expected_tokens: u64,
) {
    let stats = pipe_stats(world, surface_name, expected_tokens).await;
    assert_eq!(stats_tokens(&stats), expected_tokens, "expected total token accounting, got {stats}");
}

#[then(expr = "LLM Surface {string} telemetry reports {int} input tokens")]
async fn telemetry_reports_input_tokens(
    world: &mut SurfaceWorld,
    surface_name: String,
    expected_tokens: u64,
) {
    let input_tokens = |stats: &serde_json::Value| {
        stats["total_input_tokens"]
            .as_u64()
            .unwrap_or(0)
    };
    let stats = settled_pipe_stats(world, &surface_name, |stats| input_tokens(stats) >= expected_tokens).await;
    assert_eq!(input_tokens(&stats), expected_tokens, "expected input token accounting, got {stats}");
}

#[then(expr = "the answer's usage reports {int} prompt tokens and {int} completion tokens")]
async fn answers_usage_reports_tokens(
    world: &mut SurfaceWorld,
    prompt_tokens: u64,
    completion_tokens: u64,
) {
    let response = caller_response(world);
    assert_eq!(response.status, 200, "expected a successful answer, got {}: {}", response.status, response.text);
    let usage = &response.body["usage"];
    assert_eq!(usage["prompt_tokens"], prompt_tokens, "unexpected prompt tokens in the answer's usage: {usage}");
    assert_eq!(
        usage["completion_tokens"], completion_tokens,
        "unexpected completion tokens in the answer's usage: {usage}"
    );
}

#[then(expr = "the answer's usage reports {int} prompt-cache write and {int} prompt-cache read tokens")]
async fn answers_usage_reports_prompt_cache_tokens(
    world: &mut SurfaceWorld,
    written: u64,
    read: u64,
) {
    let response = caller_response(world);
    assert_eq!(response.status, 200, "expected a successful answer, got {}: {}", response.status, response.text);
    let usage = &response.body["usage"];
    assert_eq!(
        usage["cache_creation_input_tokens"], written,
        "unexpected prompt-cache writes in the answer's usage: {usage}"
    );
    assert_eq!(usage["cache_read_input_tokens"], read, "unexpected prompt-cache reads in the answer's usage: {usage}");
}

#[then(expr = "team {string} accounting reports {int} total tokens")]
async fn team_accounting_reports_total_tokens(
    world: &mut SurfaceWorld,
    team_name: String,
    expected_tokens: u64,
) {
    let report = team_usage_report(world, &team_name).await;
    assert_eq!(report["total_tokens"], expected_tokens, "expected team token accounting, got {report}");
}

#[then(expr = "the spend report attributes {int} tokens to team {string}")]
async fn spend_report_attributes_tokens_to_team(
    world: &mut SurfaceWorld,
    expected_tokens: u64,
    team_name: String,
) {
    let team_id = entity_id(&world.team_ids, "team", &team_name);
    let settled = settled_spend_report_tokens(
        world,
        expected_tokens,
        |report| {
            report["rows"]
                .as_array()
                .and_then(|rows| {
                    rows.iter()
                        .find(|row| row["id"] == *team_id)
                })
                .and_then(|row| row["tokens"].as_u64())
                .unwrap_or(0)
        },
        "team",
    )
    .await;
    assert_eq!(
        settled, expected_tokens,
        "expected the spend report to attribute {expected_tokens} tokens to team {team_name:?}"
    );
}

#[then(expr = "the spend report counts {int} tokens across every Surface")]
async fn spend_report_counts_tokens_across_surfaces(
    world: &mut SurfaceWorld,
    expected_tokens: u64,
) {
    let settled = settled_spend_report_tokens(
        world,
        expected_tokens,
        |report| {
            report["total_tokens"]
                .as_u64()
                .unwrap_or(0)
        },
        "surface",
    )
    .await;
    assert_eq!(settled, expected_tokens, "expected the spend report's Surface total to count each call once");
}

#[then(expr = "member {string} accounting reports {int} total tokens for team {string}")]
async fn member_accounting_reports_total_tokens(
    world: &mut SurfaceWorld,
    member_name: String,
    expected_tokens: u64,
    team_name: String,
) {
    let report = team_usage_report(world, &team_name).await;
    let member_id = world
        .member_ids
        .get(&member_name)
        .expect("member should have an id");
    let member = report["members"]
        .as_array()
        .and_then(|members| {
            members
                .iter()
                .find(|member| member["member_id"] == *member_id)
        })
        .unwrap_or_else(|| panic!("member {member_name:?} should appear in team usage report: {report}"));
    assert_eq!(member["total_tokens"], expected_tokens, "expected member token accounting, got {member}");
}

#[then(expr = "the Members usage list reports {int} total tokens for member {string}")]
async fn members_usage_list_reports_total_tokens(
    world: &mut SurfaceWorld,
    expected_tokens: u64,
    member_name: String,
) {
    let member_id = entity_id(&world.member_ids, "member", &member_name);
    let tokens =
        settled_tokens(world, "/v1/members/usage", expected_tokens, |rows| tokens_of(rows, "member_id", &member_id))
            .await;
    assert_eq!(tokens, expected_tokens, "expected the Members usage list to report member {member_name:?}");
}

#[then(expr = "the Teams usage list reports {int} total tokens for team {string}")]
async fn teams_usage_list_reports_total_tokens(
    world: &mut SurfaceWorld,
    expected_tokens: u64,
    team_name: String,
) {
    let team_id = entity_id(&world.team_ids, "team", &team_name);
    let tokens =
        settled_tokens(world, "/v1/teams/usage", expected_tokens, |rows| tokens_of(rows, "team_id", &team_id)).await;
    assert_eq!(tokens, expected_tokens, "expected the Teams usage list to report team {team_name:?}");
}

#[then(expr = "team {string} telemetry attributes {int} tokens to member {string}")]
async fn team_telemetry_attributes_tokens_to_member(
    world: &mut SurfaceWorld,
    team_name: String,
    expected_tokens: u64,
    member_name: String,
) {
    let team_id = entity_id(&world.team_ids, "team", &team_name);
    let member_id = entity_id(&world.member_ids, "member", &member_name);
    let now = chrono::Utc::now().timestamp();
    let path =
        format!("/v1/telemetry/series?keys=team:{team_id}:member:{member_id}&from={}&to={}", now - 3600, now + 3600);
    let tokens = settled_tokens(world, &path, expected_tokens, |series| {
        series[0]["points"]
            .as_array()
            .map(|points| {
                points
                    .iter()
                    .filter_map(|p| p["tokens"].as_u64())
                    .sum()
            })
            .unwrap_or(0)
    })
    .await;
    assert_eq!(tokens, expected_tokens, "expected team {team_name:?} to attribute its usage to member {member_name:?}");
}

#[then(expr = "cache accounting reports {int} hit, {int} saved tokens, and {float} saved dollars")]
async fn cache_accounting_reports_savings(
    world: &mut SurfaceWorld,
    expected_hits: u64,
    expected_saved_tokens: u64,
    expected_saved_cost: f64,
) {
    let response = caller_response(world);
    assert_eq!(
        response
            .headers
            .get("x-agent-stream-total-tokens")
            .and_then(|value| value.parse::<u64>().ok()),
        Some(expected_saved_tokens),
        "expected cache hit to expose avoided token usage"
    );
    let stats = world
        .admin_client()
        .get_admin_json("/v1/cache/stats")
        .await;
    assert_eq!(stats.status, 200, "expected cache accounting lookup to succeed: {}", stats.text);
    assert_eq!(stats.body["hits"], expected_hits, "expected cache hit accounting, got {}", stats.text);
    let actual_saved_cost = stats.body["saved_cost_usd"]
        .as_f64()
        .unwrap_or_default();
    assert!(
        (actual_saved_cost - expected_saved_cost).abs() < 1e-9,
        "expected {expected_saved_cost} saved dollars, got {actual_saved_cost}"
    );
}

#[then(expr = "LLM Surface {string} counts the refused call once, with {int} tokens")]
async fn llm_surface_counts_refused_call_once(
    world: &mut SurfaceWorld,
    surface_name: String,
    expected_tokens: u64,
) {
    assert_refused_call_counted_once(world, &surface_name, expected_tokens).await;
}

#[then(expr = "IDE Surface {string} counts the refused call once, with {int} tokens")]
async fn ide_surface_counts_refused_call_once(
    world: &mut SurfaceWorld,
    surface_name: String,
    expected_tokens: u64,
) {
    assert_refused_call_counted_once(world, &surface_name, expected_tokens).await;
}

async fn assert_refused_call_counted_once(
    world: &SurfaceWorld,
    surface_name: &str,
    expected_tokens: u64,
) {
    let stats = settled_pipe_stats(world, surface_name, |stats| {
        stats["failed_requests"]
            .as_u64()
            .unwrap_or(0)
            >= 1
            && stats_tokens(stats) >= expected_tokens
    })
    .await;
    assert_eq!(stats["total_requests"], 1, "expected Surface {surface_name:?} to count the call once, got {stats}");
    assert_eq!(
        stats["failed_requests"], 1,
        "expected Surface {surface_name:?} to count the call as failed, got {stats}"
    );
    assert_eq!(
        stats_tokens(&stats),
        expected_tokens,
        "expected Surface {surface_name:?} to carry the refused call's usage, got {stats}"
    );
}

#[then(expr = "LLM Surface {string} request count is {int} with {int} served from the response cache")]
async fn llm_surface_request_count_with_cache_hits(
    world: &mut SurfaceWorld,
    surface_name: String,
    expected_requests: u64,
    expected_hits: u64,
) {
    assert_request_count_with_cache_hits(world, &surface_name, expected_requests, expected_hits).await;
}

#[then(expr = "IDE Surface {string} request count is {int} with {int} served from the response cache")]
async fn ide_surface_request_count_with_cache_hits(
    world: &mut SurfaceWorld,
    surface_name: String,
    expected_requests: u64,
    expected_hits: u64,
) {
    assert_request_count_with_cache_hits(world, &surface_name, expected_requests, expected_hits).await;
}

async fn assert_request_count_with_cache_hits(
    world: &SurfaceWorld,
    surface_name: &str,
    expected_requests: u64,
    expected_hits: u64,
) {
    let stats = settled_pipe_stats(world, surface_name, |stats| {
        stats["total_requests"]
            .as_u64()
            .unwrap_or(0)
            >= expected_requests
            && stats["cache_hits"]
                .as_u64()
                .unwrap_or(0)
                >= expected_hits
    })
    .await;
    assert_eq!(stats["total_requests"], expected_requests, "unexpected request count on {surface_name:?}: {stats}");
    assert_eq!(stats["cache_hits"], expected_hits, "unexpected response-cache hits on {surface_name:?}: {stats}");
    assert_eq!(stats["failed_requests"], 0, "expected no failed requests on {surface_name:?}: {stats}");
}

#[then(expr = "the appliance-wide request count is {int} with {int} failed")]
async fn appliance_wide_request_count(
    world: &mut SurfaceWorld,
    expected_requests: u64,
    expected_failed: u64,
) {
    let counts = |text: &str| {
        (
            metric_value(text, "agent_stream_requests_total", &[]),
            metric_value(text, "agent_stream_requests_failure_total", &[]),
        )
    };
    for _ in 0..30 {
        let (requests, _) = counts(&scrape_prometheus_metrics(world).await);
        if requests >= expected_requests as f64 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    let text = scrape_prometheus_metrics(world).await;
    let (requests, failed) = counts(&text);
    assert_eq!(requests, expected_requests as f64, "expected the appliance to count each call once\n{text}");
    assert_eq!(failed, expected_failed as f64, "unexpected appliance-wide failure count\n{text}");
}

fn stats_tokens(stats: &serde_json::Value) -> u64 {
    stats["total_input_tokens"]
        .as_u64()
        .unwrap_or(0)
        + stats["total_output_tokens"]
            .as_u64()
            .unwrap_or(0)
}

async fn current_pipe_stats(
    world: &SurfaceWorld,
    pipe_id: &str,
) -> Option<serde_json::Value> {
    let response = world
        .admin_client()
        .get_admin_json(&format!("/v1/dashboard/delta?pipe_id={pipe_id}"))
        .await;
    assert_eq!(response.status, 200, "expected telemetry lookup to succeed: {}", response.text);
    response.body["changes"]["metrics"]["pipe_stats"]
        .as_array()
        .and_then(|stats| stats.first())
        .cloned()
}

async fn pipe_stats(
    world: &SurfaceWorld,
    surface_name: &str,
    minimum_tokens: u64,
) -> serde_json::Value {
    let pipe_id = surface_id(surface_name);
    for _ in 0..30 {
        if let Some(stats) = current_pipe_stats(world, &pipe_id).await
            && (stats_tokens(&stats) >= minimum_tokens || minimum_tokens == 0)
        {
            return stats;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    panic!("telemetry for Surface {surface_name:?} did not become available");
}

/// Read a Surface's stats until `ready` holds, then once more after the
/// appliance's one-second stats cache has expired, so a record that would
/// overcount has time to land.
async fn settled_pipe_stats(
    world: &SurfaceWorld,
    surface_name: &str,
    ready: impl Fn(&serde_json::Value) -> bool,
) -> serde_json::Value {
    let pipe_id = surface_id(surface_name);
    for _ in 0..30 {
        if current_pipe_stats(world, &pipe_id)
            .await
            .is_some_and(|stats| ready(&stats))
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
    current_pipe_stats(world, &pipe_id)
        .await
        .unwrap_or_else(|| panic!("telemetry for Surface {surface_name:?} did not become available"))
}

async fn settled_spend_report_tokens(
    world: &SurfaceWorld,
    expected_tokens: u64,
    tokens_in: impl Fn(&serde_json::Value) -> u64,
    scope: &str,
) -> u64 {
    let now = chrono::Utc::now().timestamp();
    let path = format!("/v1/spend-report?from={}&to={}&scope={scope}", now - 3600, now + 3600);
    settled_tokens(world, &path, expected_tokens, tokens_in).await
}

/// Read `path` until `tokens_in` reaches `expected_tokens` (usage is recorded
/// off the response path), then once more after a pause, so a figure that
/// would overshoot has time to.
async fn settled_tokens(
    world: &SurfaceWorld,
    path: &str,
    expected_tokens: u64,
    tokens_in: impl Fn(&serde_json::Value) -> u64,
) -> u64 {
    let mut tokens = tokens_in(&admin_json(world, path).await);
    for _ in 0..30 {
        if tokens >= expected_tokens {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        tokens = tokens_in(&admin_json(world, path).await);
    }
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    tokens_in(&admin_json(world, path).await)
}

async fn admin_json(
    world: &SurfaceWorld,
    path: &str,
) -> serde_json::Value {
    let response = world
        .admin_client()
        .get_admin_json(path)
        .await;
    assert_eq!(response.status, 200, "expected {path} to succeed: {}", response.text);
    response.body
}

fn entity_id(
    ids: &std::collections::HashMap<String, String>,
    kind: &str,
    name: &str,
) -> String {
    ids.get(name)
        .unwrap_or_else(|| panic!("{kind} {name:?} should have an id"))
        .clone()
}

fn tokens_of(
    rows: &serde_json::Value,
    id_field: &str,
    id: &str,
) -> u64 {
    rows.as_array()
        .and_then(|rows| {
            rows.iter()
                .find(|row| row[id_field] == id)
        })
        .and_then(|row| row["total_tokens"].as_u64())
        .unwrap_or(0)
}

async fn team_usage_report(
    world: &SurfaceWorld,
    team_name: &str,
) -> serde_json::Value {
    let team_id = world
        .team_ids
        .get(team_name)
        .unwrap_or_else(|| panic!("team {team_name:?} should have an id"));
    let response = world
        .admin_client()
        .get_admin_json(&format!("/v1/teams/{team_id}/usage"))
        .await;
    assert_eq!(response.status, 200, "expected team usage lookup to succeed: {}", response.text);
    response.body
}
