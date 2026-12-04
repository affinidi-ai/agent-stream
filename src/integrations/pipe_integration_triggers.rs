//! Integration triggers for pipe events
//!
//! Handles integration notifications for:
//! - pipe.created - When a new pipe is created
//! - pipe.updated - When pipe configuration changes
//! - pipe.deleted - When a pipe is removed
//! - pipe.executed - When a pipe request is executed
//! - pipe.error - When a pipe execution fails
//! - pipe.budget.threshold_reached - When budget threshold is reached
//! - pipe.budget.exceeded - When budget limit is exceeded
//! - pipe.cost_spike - When an execution's cost spikes above the rolling baseline
//! - pipe.usage_alert - When a usage alert (cost/token/error-rate breach) trips
//! - model.deprecated, model.retiring, model.retired - When a model the surface
//!   uses reaches a lifecycle stage
//! - member.auto_provisioned - When a caller is auto-provisioned into a member

use super::event_stamp::EventStamp;
use super::filesystem::FileSystemNotificationStore;
use crate::pipes::config::{PipeConfig, PipeIntegrationMapping, PipeType};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use tracing::{error, info, warn};

/// Currency of every cost Agent Stream reports.
pub fn usd_currency() -> String {
    crate::governance::USAGE_CURRENCY.to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PipeExecution {
    /// `event_id` and `occurred_at`, fixed when the execution is recorded.
    #[serde(flatten)]
    pub stamp: EventStamp,
    pub pipe_id: String,
    pub pipe_name: String,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub total_tokens: u64,
    pub cost: f64,
    pub latency_ms: u64,
    pub provider: String,
    pub model: String,
    pub trace_id: String,
    /// `span_id`, `parent_span_id` and `trace_source` of the request.
    #[serde(flatten)]
    pub span: crate::observability::request_context::RequestSpan,
    /// Whether the execution completed: `false` for a stream that aborted
    /// before it finished.
    pub success: bool,
    /// Why the execution did not complete (`None` when `success`).
    pub error_message: Option<String>,
    /// Currency of `cost` (and of every stage cost in `usage_by_stage`).
    #[serde(default = "usd_currency")]
    pub currency: String,
    /// Usage of each stage that called a model, each under its own provider and
    /// model. `cost`, `input_tokens` and `output_tokens` above are grand totals.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub usage_by_stage: Vec<crate::governance::StageUsageEntry>,
    /// `true` when the response was streamed to the caller.
    #[serde(default)]
    pub streaming: bool,
    /// Id of the signed governance record written for this interaction, when
    /// governance recording is on, so a consumer receiving both can drop the
    /// duplicate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record_id: Option<String>,
    /// Member, teams and tenant the execution is attributed to.
    #[serde(flatten)]
    pub attribution: crate::governance::UsageAttribution,
    /// Full request body (JSON string), captured only when the surface enables
    /// `log_requests`. Feeds I/O-capturing observability (Langfuse / webhook).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_content: Option<String>,
    /// Full response body (JSON string), captured only when the surface enables
    /// `log_responses`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_content: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BudgetAlert {
    /// `event_id` and `occurred_at`, fixed when the alert is raised.
    #[serde(flatten)]
    pub stamp: EventStamp,
    /// Currency of `total_spent`, `budget_limit` and `remaining_budget`.
    #[serde(default = "usd_currency")]
    pub currency: String,
    pub pipe_id: String,
    pub pipe_name: String,
    pub month: String,
    pub total_spent: f64,
    pub budget_limit: f64,
    pub usage_percentage: f64,
    pub remaining_budget: f64,
    pub alert_threshold_percent: u8,
    pub budget_exceeded: bool,
    /// Tenant that owns the surface; absent for an appliance-wide surface.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    /// Pipe integrations for triggering events
    #[serde(skip)]
    pub integrations: Vec<PipeIntegrationMapping>,
}

/// A breach/anomaly usage alert ready to dispatch through the integration system.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsageAlertEvent {
    /// `event_id` and `occurred_at`, fixed when the alert trips.
    #[serde(flatten)]
    pub stamp: EventStamp,
    /// Currency of `threshold`, `observed` and `baseline` when the alert is a
    /// cost alert (`cost_threshold`, `cost_spike`).
    #[serde(default = "usd_currency")]
    pub currency: String,
    pub pipe_id: String,
    pub pipe_name: String,
    /// Integration event type: `pipe.cost_spike` or `pipe.usage_alert`.
    pub event_type: String,
    /// Lower-snake alert kind: `cost_threshold`, `token_threshold`, `error_rate`, `cost_spike`.
    pub alert_type: String,
    pub threshold: f64,
    pub observed: f64,
    pub baseline: Option<f64>,
    pub message: String,
    /// Tenant that owns the surface; absent for an appliance-wide surface.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    /// Per-alert notification-channel integration IDs to notify in addition to
    /// the pipe's own event-matched integrations.
    #[serde(skip)]
    pub channels: Vec<String>,
    /// The pipe's configured integrations.
    #[serde(skip)]
    pub integrations: Vec<PipeIntegrationMapping>,
}

/// Snapshot of a surface as reported by the lifecycle events: identity, type,
/// provider/model, tenant, and its governance recording and export status.
/// Secrets and routing detail never leave the appliance in this payload.
pub fn surface_lifecycle_state(pipe: &PipeConfig) -> serde_json::Value {
    let governance = pipe
        .governance_recording
        .as_ref()
        .filter(|g| g.is_active());
    let export = governance.and_then(|g| g.export.as_ref());
    serde_json::json!({
        "id": pipe.id,
        "name": pipe.name,
        "description": pipe.description,
        "surface_type": surface_type(pipe),
        "provider": surface_provider(pipe),
        "model": surface_model(pipe),
        "enabled": pipe.status.is_enabled(),
        "status": pipe.status,
        "tenant_id": pipe.tenant_id,
        "governance_enabled": governance.is_some(),
        "governance_export_otel": export.is_some_and(|e| e.otel),
        "governance_export_integrations": export.map(|e| e.integrations.clone()).unwrap_or_default(),
        "created_at": pipe.created_at,
        "updated_at": pipe.updated_at,
    })
}

fn surface_type(pipe: &PipeConfig) -> &'static str {
    match &pipe.pipe_type {
        PipeType::LLM { .. } => "llm",
        PipeType::Webhook { .. } => "webhook",
        PipeType::IDECatalog { .. } => "ide_catalog",
    }
}

fn surface_provider(pipe: &PipeConfig) -> Option<String> {
    match &pipe.pipe_type {
        PipeType::LLM { provider, .. } => Some(
            provider
                .provider_type()
                .to_string(),
        ),
        _ => None,
    }
}

fn surface_model(pipe: &PipeConfig) -> Option<String> {
    match &pipe.pipe_type {
        PipeType::LLM { provider, .. } => Some(
            provider
                .model_name()
                .to_string(),
        ),
        _ => None,
    }
}

fn lifecycle_runtime_values(
    event_type: &str,
    old: Option<&PipeConfig>,
    new: Option<&PipeConfig>,
) -> HashMap<String, String> {
    let current = new
        .or(old)
        .expect("a lifecycle event carries at least one surface state");
    let state_of = |p: Option<&PipeConfig>| {
        p.map(|p| surface_lifecycle_state(p).to_string())
            .unwrap_or_default()
    };
    let mut values = HashMap::new();
    values.insert("OLD_STATE".to_string(), state_of(old));
    values.insert("NEW_STATE".to_string(), state_of(new));
    values.insert("EVENT_TYPE".to_string(), event_type.to_string());
    EventStamp::now().insert_into(&mut values);
    values.insert("SURFACE_ID".to_string(), current.id.clone());
    values.insert("SURFACE_NAME".to_string(), current.name.clone());
    values.insert("SURFACE_TYPE".to_string(), surface_type(current).to_string());
    values.insert(
        "SURFACE_ENABLED".to_string(),
        current
            .status
            .is_enabled()
            .to_string(),
    );
    if let Some(provider) = surface_provider(current) {
        values.insert("SURFACE_PROVIDER".to_string(), provider);
    }
    if let Some(model) = surface_model(current) {
        values.insert("SURFACE_MODEL".to_string(), model);
    }
    if let Some(tenant) = &current.tenant_id {
        values.insert("TENANT_ID".to_string(), tenant.clone());
    }
    let state = surface_lifecycle_state(current);
    values.insert("GOVERNANCE_ENABLED".to_string(), state["governance_enabled"].to_string());
    values
}

/// A lifecycle event's target mappings and runtime values, taken from the live
/// copy of each surface state (`live` applies the appliance-wide
/// `[surface_defaults]`, as for `pipe.executed`): the event reaches the default
/// `pipe` integrations as well as the surface's own, and reports the governance
/// status the data plane applies.
fn lifecycle_event(
    event_type: &str,
    old: Option<&PipeConfig>,
    new: Option<&PipeConfig>,
    live: impl Fn(PipeConfig) -> PipeConfig,
) -> (Vec<PipeIntegrationMapping>, HashMap<String, String>) {
    let old = old.cloned().map(&live);
    let new = new.cloned().map(&live);
    let values = lifecycle_runtime_values(event_type, old.as_ref(), new.as_ref());
    let targets = new
        .as_ref()
        .or(old.as_ref())
        .map(|pipe| pipe.integrations.clone())
        .unwrap_or_default();
    (targets, values)
}

/// Trigger integrations when a pipe is created
pub async fn trigger_pipe_created(
    integration_store: &FileSystemNotificationStore,
    pipe: &PipeConfig,
) {
    let (targets, values) = lifecycle_event("pipe.created", None, Some(pipe), PipeConfig::with_global_surface_defaults);
    trigger_pipe_integrations(integration_store, &targets, &values, "pipe.created").await;
}

/// Trigger integrations when a pipe is updated
pub async fn trigger_pipe_updated(
    integration_store: &FileSystemNotificationStore,
    old_pipe: &PipeConfig,
    new_pipe: &PipeConfig,
) {
    let (targets, values) =
        lifecycle_event("pipe.updated", Some(old_pipe), Some(new_pipe), PipeConfig::with_global_surface_defaults);
    trigger_pipe_integrations(integration_store, &targets, &values, "pipe.updated").await;
}

/// Trigger integrations when a pipe is deleted
pub async fn trigger_pipe_deleted(
    integration_store: &FileSystemNotificationStore,
    pipe: &PipeConfig,
) {
    let (targets, values) = lifecycle_event("pipe.deleted", Some(pipe), None, PipeConfig::with_global_surface_defaults);
    trigger_pipe_integrations(integration_store, &targets, &values, "pipe.deleted").await;
}

/// Trigger integrations when a pipe is executed successfully
pub async fn trigger_pipe_executed(
    integration_store: &FileSystemNotificationStore,
    pipe_integrations: &[PipeIntegrationMapping],
    execution: &PipeExecution,
) {
    info!("[PIPE:{}] trigger_pipe_executed called for pipe: {}", execution.pipe_id, execution.pipe_name);
    info!("[PIPE:{}] Received {} pipe_integrations", execution.pipe_id, pipe_integrations.len());
    for (idx, mapping) in pipe_integrations
        .iter()
        .enumerate()
    {
        info!(
            "[PIPE:{}] Integration {}: id={}, event_types={:?}",
            execution.pipe_id, idx, mapping.integration_id, mapping.event_types
        );
    }

    let runtime_values = pipe_executed_values(execution);
    trigger_pipe_integrations(integration_store, pipe_integrations, &runtime_values, "pipe.executed").await;
}

/// The values every stamped event starts from: `new_state` as `NEW_STATE`, an
/// empty `OLD_STATE`, `EVENT_TYPE`, and the event's own `EVENT_ID`,
/// `OCCURRED_AT` and `TIMESTAMP`. Built once per event, so every destination
/// and retry sends the same values.
fn stamped_event_values(
    event_type: &str,
    new_state: &impl Serialize,
    stamp: &EventStamp,
) -> HashMap<String, String> {
    let mut values = HashMap::new();
    values.insert("NEW_STATE".to_string(), serde_json::to_string(new_state).unwrap_or_default());
    values.insert("OLD_STATE".to_string(), String::new());
    values.insert("EVENT_TYPE".to_string(), event_type.to_string());
    stamp.insert_into(&mut values);
    values
}

/// The runtime values of a `pipe.executed` event.
fn pipe_executed_values(execution: &PipeExecution) -> HashMap<String, String> {
    let mut runtime_values = stamped_event_values("pipe.executed", execution, &execution.stamp);

    // Add execution-specific variables
    runtime_values.insert("SURFACE_ID".to_string(), execution.pipe_id.clone());
    runtime_values.insert("SURFACE_NAME".to_string(), execution.pipe_name.clone());
    runtime_values.insert("SURFACE_PROVIDER".to_string(), execution.provider.clone());
    runtime_values.insert("SURFACE_MODEL".to_string(), execution.model.clone());
    runtime_values.insert(
        "INPUT_TOKENS".to_string(),
        execution
            .input_tokens
            .to_string(),
    );
    runtime_values.insert(
        "OUTPUT_TOKENS".to_string(),
        execution
            .output_tokens
            .to_string(),
    );
    runtime_values.insert(
        "TOTAL_TOKENS".to_string(),
        execution
            .total_tokens
            .to_string(),
    );
    runtime_values.insert("COST_USD".to_string(), format!("{:.6}", execution.cost));
    runtime_values.insert(
        "LATENCY_MS".to_string(),
        execution
            .latency_ms
            .to_string(),
    );
    insert_trace_values(&mut runtime_values, Some(&execution.trace_id), &execution.span);
    if let Some(tenant) = &execution
        .attribution
        .tenant_id
    {
        runtime_values.insert("TENANT_ID".to_string(), tenant.clone());
    }
    runtime_values.insert("CURRENCY".to_string(), execution.currency.clone());
    runtime_values.insert(
        "STREAMING".to_string(),
        execution
            .streaming
            .to_string(),
    );
    runtime_values.insert("SUCCESS".to_string(), execution.success.to_string());
    runtime_values.insert(
        "RECORD_ID".to_string(),
        execution
            .record_id
            .clone()
            .unwrap_or_default(),
    );

    // I/O content, present only when the surface enabled log_requests /
    // log_responses. Feeds Langfuse-style tracing and content webhooks.
    runtime_values.insert(
        "REQUEST_CONTENT".to_string(),
        execution
            .request_content
            .clone()
            .unwrap_or_default(),
    );
    runtime_values.insert(
        "RESPONSE_CONTENT".to_string(),
        execution
            .response_content
            .clone()
            .unwrap_or_default(),
    );
    runtime_values
}

/// Trigger integrations when a pipe execution fails. Private so that a request
/// path cannot await it: requests deliver with [`spawn_pipe_error`].
async fn trigger_pipe_error(
    integration_store: &FileSystemNotificationStore,
    pipe_integrations: &[PipeIntegrationMapping],
    event: &PipeErrorEvent,
) {
    let request = crate::observability::request_context::current();
    let event = event
        .clone()
        .with_request_caller(request.as_ref())
        .await;
    let runtime_values = pipe_error_values(&event);
    trigger_pipe_integrations(integration_store, pipe_integrations, &runtime_values, "pipe.error").await;
}

/// Deliver `event` off the request path, naming the caller of the request it
/// is raised in. Call it inside the request: the task it spawns re-enters a
/// snapshot of that request's context, so [`trigger_pipe_error`] attributes
/// the event there.
pub fn spawn_pipe_error(
    integration_store: std::sync::Arc<FileSystemNotificationStore>,
    pipe_integrations: Vec<PipeIntegrationMapping>,
    event: PipeErrorEvent,
) {
    deliver_off_request_path(async move {
        trigger_pipe_error(&integration_store, &pipe_integrations, &event).await;
    });
}

/// Deliver `execution` off the request path, so a slow or retried delivery
/// never holds the response. Call it inside the request: the task it spawns
/// re-enters a snapshot of that request's context.
pub fn spawn_pipe_executed(
    integration_store: std::sync::Arc<FileSystemNotificationStore>,
    pipe_integrations: Vec<PipeIntegrationMapping>,
    execution: PipeExecution,
) {
    deliver_off_request_path(async move {
        trigger_pipe_executed(&integration_store, &pipe_integrations, &execution).await;
    });
}

/// The default for `max_in_flight_integration_deliveries` in `config.toml`.
pub const DEFAULT_IN_FLIGHT_DELIVERIES: usize = 1024;

static DELIVERY_SLOTS: std::sync::OnceLock<std::sync::Arc<tokio::sync::Semaphore>> = std::sync::OnceLock::new();

/// Let at most `deliveries` Surface event deliveries run at once. Called once
/// at startup; until then, and in tests, [`DEFAULT_IN_FLIGHT_DELIVERIES`]
/// applies.
pub fn limit_in_flight_deliveries(deliveries: usize) {
    if DELIVERY_SLOTS
        .set(std::sync::Arc::new(tokio::sync::Semaphore::new(deliveries)))
        .is_err()
    {
        warn!(deliveries, "The in-flight integration delivery limit was already set; keeping the first one");
    }
}

/// The delivery slots every Surface event and Governance Record export shares.
pub(crate) fn delivery_slots() -> &'static std::sync::Arc<tokio::sync::Semaphore> {
    DELIVERY_SLOTS.get_or_init(|| std::sync::Arc::new(tokio::sync::Semaphore::new(DEFAULT_IN_FLIGHT_DELIVERIES)))
}

/// Run `delivery` in a task of its own, inside a snapshot of the current
/// request's context when there is one, or drop it when every delivery slot is
/// taken.
fn deliver_off_request_path(delivery: impl std::future::Future<Output = ()> + Send + 'static) {
    admit_delivery(delivery_slots(), delivery);
}

/// Spawn `delivery` holding one of `slots` until it finishes, retries
/// included. With no slot free it is dropped and counted in
/// `agent_stream_integration_deliveries_dropped_total`, with a warning that
/// names no event content, logged at most once every 10 seconds with the
/// number of drops it stands for, so the request never waits and held events
/// stay bounded.
pub(crate) fn admit_delivery(
    slots: &std::sync::Arc<tokio::sync::Semaphore>,
    delivery: impl std::future::Future<Output = ()> + Send + 'static,
) -> Option<tokio::task::JoinHandle<()>> {
    admit_delivery_warning_through(slots, &DROP_WARNINGS, delivery)
}

/// Rate limit for the dropped-delivery warning: a destination that hangs
/// drops every event raised while the slots are full.
static DROP_WARNINGS: crate::observability::warn_throttle::WarnThrottle =
    crate::observability::warn_throttle::WarnThrottle::new();

/// [`admit_delivery`], rate-limiting the dropped-delivery warning with
/// `warnings`.
fn admit_delivery_warning_through(
    slots: &std::sync::Arc<tokio::sync::Semaphore>,
    warnings: &crate::observability::warn_throttle::WarnThrottle,
    delivery: impl std::future::Future<Output = ()> + Send + 'static,
) -> Option<tokio::task::JoinHandle<()>> {
    let Ok(slot) = slots
        .clone()
        .try_acquire_owned()
    else {
        crate::metrics::backends::prometheus::INTEGRATION_DELIVERIES_DROPPED.inc();
        if let Some(dropped) = warnings.record() {
            warn!(
                dropped,
                "Dropped a Surface event or Governance Record export delivery: max_in_flight_integration_deliveries deliveries are already running"
            );
        }
        return None;
    };
    let request = crate::observability::request_context::current();
    Some(tokio::spawn(async move {
        let _slot = slot;
        match request {
            Some(request) => crate::observability::request_context::scope(request, delivery).await,
            None => delivery.await,
        }
    }))
}

/// The runtime values of a `pipe.error` event.
fn pipe_error_values(event: &PipeErrorEvent) -> HashMap<String, String> {
    let mut runtime_values = stamped_event_values("pipe.error", event, &event.stamp);

    // Add error-specific variables
    runtime_values.insert("SURFACE_ID".to_string(), event.pipe_id.clone());
    runtime_values.insert("SURFACE_NAME".to_string(), event.pipe_name.clone());
    runtime_values.insert("ERROR_MESSAGE".to_string(), event.error.clone());
    if let Some(tenant) = &event.tenant_id {
        runtime_values.insert("TENANT_ID".to_string(), tenant.clone());
    }
    insert_trace_values(&mut runtime_values, event.trace_id.as_deref(), &event.span);
    runtime_values
}

/// `TRACE_ID`, `SPAN_ID`, `PARENT_SPAN_ID` and `TRACE_SOURCE`, each when known.
fn insert_trace_values(
    runtime_values: &mut HashMap<String, String>,
    trace_id: Option<&str>,
    span: &crate::observability::request_context::RequestSpan,
) {
    let known = [
        ("TRACE_ID", trace_id),
        ("SPAN_ID", span.span_id.as_deref()),
        ("PARENT_SPAN_ID", span.parent_span_id.as_deref()),
        (
            "TRACE_SOURCE",
            span.trace_source
                .map(crate::observability::trace_context::TraceSource::as_str),
        ),
    ];
    for (name, value) in known {
        if let Some(value) = value {
            runtime_values.insert(name.to_string(), value.to_string());
        }
    }
}

/// A failed or refused execution: the `new_state` of `pipe.error`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PipeErrorEvent {
    /// `event_id` and `occurred_at`, fixed when the error is raised.
    #[serde(flatten)]
    pub stamp: EventStamp,
    pub pipe_id: String,
    pub pipe_name: String,
    /// The error returned to the caller.
    pub error: String,
    /// The stage that refused or failed the request (`judge`, `jury`,
    /// `prompt_guard_request`, `team_gate`, `usage_limit`, …).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage: Option<String>,
    /// Machine-readable refusal code of a team-gate or usage-limit block, e.g.
    /// `team_quota_exceeded`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    /// Canonical rejection categories of a content block, with their labels.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub categories: Vec<crate::rejection_taxonomy::CategoryDef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
    /// `span_id`, `parent_span_id` and `trace_source` of the request.
    #[serde(flatten)]
    pub span: crate::observability::request_context::RequestSpan,
    /// The caller, named by the peppered hash governance records use; never
    /// the raw identifier.
    #[serde(flatten)]
    pub caller: crate::governance::CallerIdentity,
    /// Member the request is attributed to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_id: Option<String>,
    /// How the caller authenticated: `jwt_bearer`, `api_key` or `mtls`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caller_auth_method: Option<String>,
    /// Keyed hash of the authenticated caller shared with Agent Gateway.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal_key: Option<String>,
    /// Tenant that owns the surface; absent for an appliance-wide surface.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
}

impl PipeErrorEvent {
    /// An error on `pipe` happening now, carrying the current request's trace
    /// id and span.
    pub fn new(
        pipe: &PipeConfig,
        error: impl Into<String>,
    ) -> Self {
        Self {
            stamp: EventStamp::now(),
            pipe_id: pipe.id.clone(),
            pipe_name: pipe.name.clone(),
            error: error.into(),
            trace_id: crate::observability::request_context::trace_id(),
            span: crate::observability::request_context::RequestSpan::current(),
            tenant_id: pipe.tenant_id.clone(),
            ..Default::default()
        }
    }

    /// The event naming the caller of `request`, as governance records name
    /// it.
    pub async fn with_request_caller(
        mut self,
        request: Option<&crate::observability::request_context::RequestContext>,
    ) -> Self {
        let Some(request) = request else {
            return self;
        };
        self.caller = crate::governance::caller_identity(request).await;
        self.member_id = request
            .usage
            .member_id
            .clone();
        self.caller_auth_method = request
            .identity
            .as_ref()
            .and_then(|identity| identity.kind.auth_method())
            .map(str::to_string);
        self.principal_key = request.principal_key.clone();
        self
    }

    pub fn at_stage(
        mut self,
        stage: impl Into<String>,
    ) -> Self {
        self.stage = Some(stage.into());
        self
    }

    pub fn with_code(
        mut self,
        code: impl Into<String>,
    ) -> Self {
        self.code = Some(code.into());
        self
    }

    /// Attach canonical rejection-category ids, labelled from the taxonomy.
    pub fn with_categories(
        mut self,
        ids: &[String],
    ) -> Self {
        self.categories = crate::rejection_taxonomy::labelled_categories(ids);
        self
    }
}

/// One evaluated drift dimension, as carried in a drift event's `dimensions`.
/// An unmeasured `baseline` / `current` / `delta` is `null`, never `0`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriftDimensionReport {
    pub id: String,
    pub label: String,
    pub unit: String,
    /// `stable`, `warn`, `drift` or `unknown`.
    pub status: String,
    pub baseline: Option<f64>,
    pub current: Option<f64>,
    pub delta: Option<f64>,
}

/// The evaluation behind a drift event: overall status, window and every dimension.
#[derive(Debug, Clone)]
pub struct DriftEvaluation {
    /// Overall status string (`stable`, `warn`, `drift` or `unknown`).
    pub status: String,
    /// Length of the trailing window the current values were measured over.
    pub window_seconds: i64,
    pub dimensions: Vec<DriftDimensionReport>,
    /// Tenant that owns the surface; absent for an appliance-wide surface.
    pub tenant_id: Option<String>,
}

/// Build the JSON `new_state` shared by `drift.detected` and `drift.resolved`.
fn drift_state_json(
    stamp: &EventStamp,
    pipe_id: &str,
    pipe_name: &str,
    eval: &DriftEvaluation,
) -> serde_json::Value {
    let mut state = serde_json::json!({
        "surface_id": pipe_id,
        "surface_name": pipe_name,
        "status": eval.status,
        "window_seconds": eval.window_seconds,
        "dimensions": eval.dimensions,
    });
    if let Some(obj) = state.as_object_mut() {
        if let Some(tenant) = &eval.tenant_id {
            obj.insert("tenant_id".into(), serde_json::json!(tenant));
        }
        if let Ok(serde_json::Value::Object(stamp)) = serde_json::to_value(stamp) {
            obj.extend(stamp);
        }
    }
    state
}

/// Trigger integrations when a surface's behaviour drifts past its baseline.
/// Fired by the periodic drift evaluator when a surface enters/stays in drift.
/// `new_state` carries the headline (worst) dimension as `dimension` /
/// `baseline` / `current` / `delta`, plus `status`, `window_seconds` and every
/// evaluated dimension in `dimensions`.
/// When `alert_integration_ids` is set (the surface's Drift Harness selected
/// explicit integrations), the alert fires to exactly those; otherwise it falls
/// back to the surface's own integration mappings for `drift.detected`.
#[allow(clippy::too_many_arguments)]
pub async fn trigger_pipe_drift_detected(
    integration_store: &FileSystemNotificationStore,
    pipe_integrations: &[PipeIntegrationMapping],
    alert_integration_ids: Option<&[String]>,
    pipe_id: &str,
    pipe_name: &str,
    worst: &DriftDimensionReport,
    eval: &DriftEvaluation,
) {
    let runtime_values = drift_detected_values(&EventStamp::now(), pipe_id, pipe_name, worst, eval);
    let mappings = drift_mappings(pipe_integrations, alert_integration_ids, "drift.detected");
    trigger_pipe_integrations(integration_store, &mappings, &runtime_values, "drift.detected").await;
}

/// The runtime values of a `drift.detected` event.
fn drift_detected_values(
    stamp: &EventStamp,
    pipe_id: &str,
    pipe_name: &str,
    worst: &DriftDimensionReport,
    eval: &DriftEvaluation,
) -> HashMap<String, String> {
    let mut drift_state = drift_state_json(stamp, pipe_id, pipe_name, eval);
    if let Some(obj) = drift_state.as_object_mut() {
        obj.insert("dimension".into(), serde_json::json!(worst.label));
        obj.insert("baseline".into(), serde_json::json!(worst.baseline));
        obj.insert("current".into(), serde_json::json!(worst.current));
        obj.insert("delta".into(), serde_json::json!(worst.delta));
    }

    let mut runtime_values = stamped_event_values("drift.detected", &drift_state, stamp);

    runtime_values.insert("SURFACE_ID".to_string(), pipe_id.to_string());
    runtime_values.insert("SURFACE_NAME".to_string(), pipe_name.to_string());
    runtime_values.insert("DRIFT_STATUS".to_string(), eval.status.clone());
    runtime_values.insert("DRIFT_DIMENSION".to_string(), worst.label.clone());
    let fmt = |v: Option<f64>| {
        v.map(|x| format!("{x:.4}"))
            .unwrap_or_default()
    };
    runtime_values.insert("DRIFT_BASELINE".to_string(), fmt(worst.baseline));
    runtime_values.insert("DRIFT_CURRENT".to_string(), fmt(worst.current));
    runtime_values.insert("DRIFT_DELTA".to_string(), fmt(worst.delta));
    runtime_values
}

/// Resolve which mappings a drift event fires to. An explicit Drift Harness
/// selection wins: a mapping per selected id for `event_type`, so the event
/// fires to exactly those integrations; otherwise the surface's own mappings.
fn drift_mappings(
    pipe_integrations: &[PipeIntegrationMapping],
    alert_integration_ids: Option<&[String]>,
    event_type: &str,
) -> Vec<PipeIntegrationMapping> {
    match alert_integration_ids {
        Some(ids) if !ids.is_empty() => ids
            .iter()
            .map(|id| PipeIntegrationMapping {
                integration_id: id.clone(),
                event_types: vec![event_type.to_string()],
                variables: serde_json::Value::Null,
            })
            .collect(),
        _ => pipe_integrations.to_vec(),
    }
}

/// Trigger integrations when a surface leaves drift (its overall status is no
/// longer `drift`). `new_state` has the same shape as `drift.detected` minus the
/// headline dimension; `status` is the new overall status.
pub async fn trigger_pipe_drift_resolved(
    integration_store: &FileSystemNotificationStore,
    pipe_integrations: &[PipeIntegrationMapping],
    alert_integration_ids: Option<&[String]>,
    pipe_id: &str,
    pipe_name: &str,
    eval: &DriftEvaluation,
) {
    let runtime_values = drift_resolved_values(&EventStamp::now(), pipe_id, pipe_name, eval);
    let mappings = drift_mappings(pipe_integrations, alert_integration_ids, "drift.resolved");
    trigger_pipe_integrations(integration_store, &mappings, &runtime_values, "drift.resolved").await;
}

/// The runtime values of a `drift.resolved` event.
fn drift_resolved_values(
    stamp: &EventStamp,
    pipe_id: &str,
    pipe_name: &str,
    eval: &DriftEvaluation,
) -> HashMap<String, String> {
    let state = drift_state_json(stamp, pipe_id, pipe_name, eval);
    let mut runtime_values = stamped_event_values("drift.resolved", &state, stamp);
    runtime_values.insert("SURFACE_ID".to_string(), pipe_id.to_string());
    runtime_values.insert("SURFACE_NAME".to_string(), pipe_name.to_string());
    runtime_values.insert("DRIFT_STATUS".to_string(), eval.status.clone());
    runtime_values
}

/// A Surface reaching a model lifecycle stage: the `new_state` of
/// `model.deprecated`, `model.retiring` and `model.retired`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ModelLifecycleEvent {
    /// `event_id` and `occurred_at`, fixed when the notice fires.
    #[serde(flatten)]
    pub stamp: EventStamp,
    pub surface_id: String,
    pub surface_name: String,
    pub model: String,
    /// `deprecated`, `retiring_30_days`, `retiring_7_days` or `retired`.
    pub stage: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retires_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replacement: Option<String>,
    /// Dashboard path of the configuration that holds the model.
    pub config_url: String,
    /// Tenant that owns the surface; absent for an appliance-wide surface.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
}

/// Runtime variables of a model lifecycle event.
fn model_lifecycle_values(
    event_type: &str,
    event: &ModelLifecycleEvent,
) -> HashMap<String, String> {
    let mut values = stamped_event_values(event_type, event, &event.stamp);
    values.extend([
        ("SURFACE_ID".to_string(), event.surface_id.clone()),
        ("SURFACE_NAME".to_string(), event.surface_name.clone()),
        ("MODEL".to_string(), event.model.clone()),
        ("MODEL_LIFECYCLE_STAGE".to_string(), event.stage.clone()),
        (
            "MODEL_RETIRES_AT".to_string(),
            event
                .retires_at
                .clone()
                .unwrap_or_default(),
        ),
        (
            "MODEL_REPLACEMENT".to_string(),
            event
                .replacement
                .clone()
                .unwrap_or_default(),
        ),
        ("MODEL_CONFIG_URL".to_string(), event.config_url.clone()),
    ]);
    if let Some(tenant) = &event.tenant_id {
        values.insert("TENANT_ID".to_string(), tenant.clone());
    }
    values
}

/// Trigger the surface's integrations mapped to `event_type`
/// (`model.deprecated`, `model.retiring` or `model.retired`) when it reaches a
/// model lifecycle stage.
pub async fn trigger_pipe_model_lifecycle(
    integration_store: &FileSystemNotificationStore,
    pipe_integrations: &[PipeIntegrationMapping],
    event_type: &str,
    event: &ModelLifecycleEvent,
) {
    let values = model_lifecycle_values(event_type, event);
    trigger_pipe_integrations(integration_store, pipe_integrations, &values, event_type).await;
}

/// Trigger integrations when budget threshold is reached
pub async fn trigger_pipe_budget_threshold(
    integration_store: &FileSystemNotificationStore,
    alert: &BudgetAlert,
) {
    let runtime_values = budget_threshold_values(alert);
    trigger_pipe_integrations(integration_store, &alert.integrations, &runtime_values, "pipe.budget.threshold_reached")
        .await;
}

/// The runtime values of a `pipe.budget.threshold_reached` event.
fn budget_threshold_values(alert: &BudgetAlert) -> HashMap<String, String> {
    let mut runtime_values = stamped_event_values("pipe.budget.threshold_reached", alert, &alert.stamp);

    // Add budget-specific variables
    runtime_values.insert("SURFACE_ID".to_string(), alert.pipe_id.clone());
    runtime_values.insert("SURFACE_NAME".to_string(), alert.pipe_name.clone());
    runtime_values.insert("MONTH".to_string(), alert.month.clone());
    runtime_values.insert("TOTAL_SPENT_USD".to_string(), format!("{:.2}", alert.total_spent));
    runtime_values.insert("BUDGET_LIMIT_USD".to_string(), format!("{:.2}", alert.budget_limit));
    runtime_values.insert("USAGE_PERCENTAGE".to_string(), format!("{:.1}", alert.usage_percentage));
    runtime_values.insert("REMAINING_BUDGET_USD".to_string(), format!("{:.2}", alert.remaining_budget));
    runtime_values.insert(
        "ALERT_THRESHOLD_PERCENT".to_string(),
        alert
            .alert_threshold_percent
            .to_string(),
    );
    runtime_values
}

/// Trigger integrations when budget is exceeded
pub async fn trigger_pipe_budget_exceeded(
    integration_store: &FileSystemNotificationStore,
    alert: &BudgetAlert,
) {
    let runtime_values = budget_exceeded_values(alert);
    trigger_pipe_integrations(integration_store, &alert.integrations, &runtime_values, "pipe.budget.exceeded").await;
}

/// The runtime values of a `pipe.budget.exceeded` event.
fn budget_exceeded_values(alert: &BudgetAlert) -> HashMap<String, String> {
    let mut runtime_values = stamped_event_values("pipe.budget.exceeded", alert, &alert.stamp);

    // Add budget-specific variables
    runtime_values.insert("SURFACE_ID".to_string(), alert.pipe_id.clone());
    runtime_values.insert("SURFACE_NAME".to_string(), alert.pipe_name.clone());
    runtime_values.insert("MONTH".to_string(), alert.month.clone());
    runtime_values.insert("TOTAL_SPENT_USD".to_string(), format!("{:.2}", alert.total_spent));
    runtime_values.insert("BUDGET_LIMIT_USD".to_string(), format!("{:.2}", alert.budget_limit));
    runtime_values.insert("USAGE_PERCENTAGE".to_string(), format!("{:.1}", alert.usage_percentage));
    runtime_values.insert("OVERSPEND_USD".to_string(), format!("{:.2}", alert.total_spent - alert.budget_limit));
    runtime_values
}

/// Trigger integrations when a usage alert (breach or cost-spike anomaly) trips.
pub async fn trigger_pipe_usage_alert(
    integration_store: &FileSystemNotificationStore,
    event: &UsageAlertEvent,
) {
    let runtime_values = usage_alert_values(event);

    // Synthesize a mapping per notification channel so a channel that is not
    // already an event-matched pipe integration still fires for this event.
    let mut combined: Vec<PipeIntegrationMapping> = event.integrations.clone();
    for channel in &event.channels {
        combined.push(PipeIntegrationMapping {
            integration_id: channel.clone(),
            event_types: vec![event.event_type.clone()],
            variables: serde_json::Value::Null,
        });
    }

    trigger_pipe_integrations(integration_store, &combined, &runtime_values, &event.event_type).await;
}

/// The runtime values of a `pipe.usage_alert` or `pipe.cost_spike` event.
fn usage_alert_values(event: &UsageAlertEvent) -> HashMap<String, String> {
    let mut runtime_values = stamped_event_values(&event.event_type, event, &event.stamp);

    runtime_values.insert("SURFACE_ID".to_string(), event.pipe_id.clone());
    runtime_values.insert("SURFACE_NAME".to_string(), event.pipe_name.clone());
    runtime_values.insert("ALERT_TYPE".to_string(), event.alert_type.clone());
    runtime_values.insert("THRESHOLD".to_string(), format!("{:.6}", event.threshold));
    runtime_values.insert("OBSERVED".to_string(), format!("{:.6}", event.observed));
    if let Some(baseline) = event.baseline {
        runtime_values.insert("BASELINE".to_string(), format!("{:.6}", baseline));
    }
    runtime_values.insert("MESSAGE".to_string(), event.message.clone());
    runtime_values
}

/// Details of an auto-provisioned member, dispatched to a surface's
/// integrations so operators can be notified the moment a new caller is minted.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemberProvisionedEvent {
    pub member_id: String,
    pub member_label: String,
    /// The primary identifier the caller was recognised by.
    pub identifier: String,
    pub team_ids: Vec<String>,
    pub team_names: Vec<String>,
}

/// Trigger integrations when a caller is auto-provisioned into a new member.
/// Fired against the originating surface's integrations, so a surface can wire
/// "notify on first-sight member creation" the same way it wires execution
/// events. Fires at most once per caller (first sight only).
pub async fn trigger_member_auto_provisioned(
    integration_store: &FileSystemNotificationStore,
    pipe_integrations: &[PipeIntegrationMapping],
    event: &MemberProvisionedEvent,
) {
    let runtime_values = member_provisioned_values(event);
    trigger_pipe_integrations(integration_store, pipe_integrations, &runtime_values, "member.auto_provisioned").await;
}

/// The runtime values of a `member.auto_provisioned` event.
fn member_provisioned_values(event: &MemberProvisionedEvent) -> HashMap<String, String> {
    let mut runtime_values = stamped_event_values("member.auto_provisioned", event, &EventStamp::now());
    runtime_values.insert("MEMBER_ID".to_string(), event.member_id.clone());
    runtime_values.insert("MEMBER_LABEL".to_string(), event.member_label.clone());
    runtime_values.insert("MEMBER_IDENTIFIER".to_string(), event.identifier.clone());
    runtime_values.insert("TEAM_IDS".to_string(), event.team_ids.join(","));
    runtime_values.insert("TEAM_NAMES".to_string(), event.team_names.join(","));
    runtime_values
}

/// Internal helper to trigger integrations with the 'pipe' category
async fn trigger_pipe_integrations(
    _integration_store: &FileSystemNotificationStore,
    pipe_integrations: &[PipeIntegrationMapping],
    runtime_values: &HashMap<String, String>,
    event_type: &str,
) {
    deliver_pipe_event(crate::storage::get_integration_storage(), pipe_integrations, runtime_values, event_type).await;
}

/// Deliver one event to every mapping that takes `event_type`, one after
/// another. A mapping skipped before its delivery starts is counted here; a
/// delivery's own outcome is counted by the delivery.
async fn deliver_pipe_event(
    storage: Option<std::sync::Arc<crate::storage::IntegrationStorage>>,
    pipe_integrations: &[PipeIntegrationMapping],
    runtime_values: &HashMap<String, String>,
    event_type: &str,
) {
    let pipe_id = runtime_values
        .get("SURFACE_ID")
        .map(|s| s.as_str())
        .unwrap_or("unknown");
    info!("[PIPE:{}] trigger_pipe_integrations called for event_type: {}", pipe_id, event_type);
    info!("[PIPE:{}] Total pipe_integrations passed in: {}", pipe_id, pipe_integrations.len());

    // Filter pipe integrations by event type
    info!("[PIPE:{}] Filtering integrations for event_type: {}", pipe_id, event_type);
    let matching_integrations: Vec<_> = pipe_integrations
        .iter()
        .enumerate()
        .filter_map(|(idx, mapping)| {
            let matches = mapping.event_types.is_empty()
                || mapping
                    .event_types
                    .contains(&event_type.to_string());
            info!(
                "[PIPE:{}] Integration {}: id={}, event_types={:?}, matches={}",
                pipe_id, idx, mapping.integration_id, mapping.event_types, matches
            );
            if matches {
                Some(mapping)
            } else {
                None
            }
        })
        .collect();

    if matching_integrations.is_empty() {
        info!("[PIPE:{}] No pipe integrations configured for event {}", pipe_id, event_type);
        return;
    }

    info!(
        "[PIPE:{}] Found {} pipe integration mappings for event {}",
        pipe_id,
        matching_integrations.len(),
        event_type
    );

    // Trigger each matching integration
    for mapping in matching_integrations {
        info!("[PIPE:{}] Processing integration: {}", pipe_id, mapping.integration_id);
        match trigger_mapping(storage.as_deref(), mapping, runtime_values, event_type).await {
            Ok(()) => {
                info!("[PIPE:{}] Successfully triggered pipe integration: {}", pipe_id, mapping.integration_id)
            }
            Err(e) => match crate::integrations::delivery::record_skip(event_type, &mapping.integration_id, &e) {
                Some(outcome) => {
                    warn!(
                        surface_id = %pipe_id,
                        integration_id = %mapping.integration_id,
                        event_type,
                        reason = %outcome.reason(),
                        "Integration skipped for a Surface event"
                    );
                }
                None => error!(
                    "[PIPE:{}] Failed to trigger integration {} for event {}: {}",
                    pipe_id, mapping.integration_id, event_type, e
                ),
            },
        }
    }
}

/// Load the integration `mapping` names from `storage` and trigger it with the
/// event's values and the mapping's own.
async fn trigger_mapping(
    storage: Option<&crate::storage::IntegrationStorage>,
    mapping: &PipeIntegrationMapping,
    runtime_values: &HashMap<String, String>,
    event_type: &str,
) -> Result<(), crate::integrations::errors::IntegrationError> {
    use crate::integrations::errors::IntegrationError;
    let storage =
        storage.ok_or_else(|| IntegrationError::StorageError("Integration storage not initialized".to_string()))?;
    let integration = storage
        .find(&mapping.integration_id)
        .await
        .map_err(|e| IntegrationError::StorageError(e.to_string()))?
        .ok_or_else(|| IntegrationError::NotFound(mapping.integration_id.clone()))?;
    let subject = format!("Pipe Event: {}", event_type);
    let message = format!("Pipe event '{}' occurred", event_type);
    let all_variables = mapped_values(runtime_values, mapping);
    crate::integrations::integration_service::trigger_loaded_integration(
        &integration,
        &subject,
        &message,
        &all_variables,
    )
    .await
}

/// The values one mapped integration is triggered with: the event's runtime
/// values, then the mapping's own `variables`, each a template over the
/// runtime values. A mapping variable replaces a runtime value of the same
/// name, except a value the event's stamp sets, which is kept.
fn mapped_values(
    runtime_values: &HashMap<String, String>,
    mapping: &PipeIntegrationMapping,
) -> HashMap<String, String> {
    let mut all_variables = runtime_values.clone();
    let Some(obj) = mapping.variables.as_object() else {
        return all_variables;
    };
    for (key, value) in obj {
        let Some(str_value) = value.as_str() else {
            continue;
        };
        if EventStamp::sets_variable(key) {
            warn!(
                integration_id = %mapping.integration_id,
                variable = %key,
                "A Surface integration mapping cannot replace the event's own value; the mapping variable is ignored"
            );
            continue;
        }
        let substituted =
            crate::integrations::runtime_variables::substitute_variables(str_value, Some("pipe"), runtime_values);
        all_variables.insert(key.clone(), substituted);
    }
    all_variables
}

#[cfg(test)]
mod lifecycle_tests {
    use super::*;
    use crate::governance::{GovernanceExport, GovernanceRecordingConfig};

    fn webhook_pipe() -> PipeConfig {
        PipeConfig::new(
            "surf-1".to_string(),
            "Support bot".to_string(),
            PipeType::Webhook {
                endpoint: "https://example.com".to_string(),
            },
        )
    }

    #[test]
    fn created_values_carry_tenant_and_governance_status() {
        let mut pipe = webhook_pipe();
        pipe.tenant_id = Some("tenant-a".to_string());
        pipe.governance_recording = Some(GovernanceRecordingConfig {
            export: Some(GovernanceExport {
                otel: true,
                integrations: vec!["int-1".to_string()],
            }),
            ..Default::default()
        });
        let values = lifecycle_runtime_values("pipe.created", None, Some(&pipe));
        assert_eq!(values["EVENT_TYPE"], "pipe.created");
        assert_eq!(values["SURFACE_ID"], "surf-1");
        assert_eq!(values["SURFACE_TYPE"], "webhook");
        assert_eq!(values["TENANT_ID"], "tenant-a");
        assert_eq!(values["GOVERNANCE_ENABLED"], "true");
        assert_eq!(values["OLD_STATE"], "");
        let new_state: serde_json::Value = serde_json::from_str(&values["NEW_STATE"]).unwrap();
        assert_eq!(new_state["tenant_id"], "tenant-a");
        assert_eq!(new_state["governance_enabled"], true);
        assert_eq!(new_state["governance_export_otel"], true);
        assert_eq!(new_state["governance_export_integrations"], serde_json::json!(["int-1"]));
    }

    #[test]
    fn updated_values_carry_both_states_so_renames_are_visible() {
        let old = webhook_pipe();
        let mut new = webhook_pipe();
        new.name = "Renamed".to_string();
        let values = lifecycle_runtime_values("pipe.updated", Some(&old), Some(&new));
        assert_eq!(values["SURFACE_NAME"], "Renamed");
        let old_state: serde_json::Value = serde_json::from_str(&values["OLD_STATE"]).unwrap();
        let new_state: serde_json::Value = serde_json::from_str(&values["NEW_STATE"]).unwrap();
        assert_eq!(old_state["name"], "Support bot");
        assert_eq!(new_state["name"], "Renamed");
    }

    #[test]
    fn deleted_values_have_empty_new_state_and_no_governance_without_config() {
        let pipe = webhook_pipe();
        let values = lifecycle_runtime_values("pipe.deleted", Some(&pipe), None);
        assert_eq!(values["NEW_STATE"], "");
        assert_eq!(values["GOVERNANCE_ENABLED"], "false");
        assert!(!values.contains_key("TENANT_ID"));
    }

    fn llm_pipe() -> PipeConfig {
        PipeConfig::new(
            "surf-llm".to_string(),
            "Chat".to_string(),
            PipeType::LLM {
                provider: Box::new(
                    serde_json::from_value(serde_json::json!({
                        "type": "openai", "provider_type": "openai", "model": "gpt-4o"
                    }))
                    .unwrap(),
                ),
                endpoint_path: None,
            },
        )
    }

    fn mapping(id: &str) -> PipeIntegrationMapping {
        PipeIntegrationMapping {
            integration_id: id.to_string(),
            event_types: vec!["pipe.created".into(), "pipe.updated".into(), "pipe.deleted".into()],
            variables: serde_json::Value::Null,
        }
    }

    fn with_watch_defaults(pipe: PipeConfig) -> PipeConfig {
        pipe.with_surface_defaults(&crate::pipes::surface_defaults::SurfaceDefaultsConfig {
            governance_recording: true,
            governance_export: GovernanceExport {
                otel: false,
                integrations: vec!["watch-governance".to_string()],
            },
            pipe_integrations: vec![mapping("watch-pipe")],
            ..Default::default()
        })
    }

    fn target_ids(targets: &[PipeIntegrationMapping]) -> Vec<&str> {
        targets
            .iter()
            .map(|m| m.integration_id.as_str())
            .collect()
    }

    #[test]
    fn lifecycle_events_reach_the_default_pipe_integrations_with_the_effective_governance() {
        let (targets, values) = lifecycle_event("pipe.created", None, Some(&llm_pipe()), with_watch_defaults);
        assert_eq!(target_ids(&targets), vec!["watch-pipe"]);
        assert_eq!(values["GOVERNANCE_ENABLED"], "true");
        let new_state: serde_json::Value = serde_json::from_str(&values["NEW_STATE"]).unwrap();
        assert_eq!(new_state["governance_export_integrations"], serde_json::json!(["watch-governance"]));

        let (targets, values) = lifecycle_event("pipe.deleted", Some(&llm_pipe()), None, with_watch_defaults);
        assert_eq!(target_ids(&targets), vec!["watch-pipe"]);
        assert_eq!(values["NEW_STATE"], "");
    }

    #[test]
    fn lifecycle_events_keep_the_surface_own_integrations_beside_the_defaults() {
        let old = llm_pipe();
        let mut new = llm_pipe();
        new.name = "Renamed".to_string();
        new.integrations = vec![mapping("own")];
        let (targets, _) = lifecycle_event("pipe.updated", Some(&old), Some(&new), with_watch_defaults);
        assert_eq!(target_ids(&targets), vec!["own", "watch-pipe"]);
    }

    #[test]
    fn lifecycle_events_without_defaults_reach_only_the_surface_own_integrations() {
        let mut pipe = llm_pipe();
        pipe.integrations = vec![mapping("own")];
        let (targets, values) = lifecycle_event("pipe.created", None, Some(&pipe), |p| p);
        assert_eq!(target_ids(&targets), vec!["own"]);
        assert_eq!(values["GOVERNANCE_ENABLED"], "false");
    }
}

#[cfg(test)]
mod usage_and_drift_event_tests {
    use super::*;

    #[test]
    fn drift_state_lists_every_dimension_with_nulls_for_unknown() {
        let eval = DriftEvaluation {
            status: "warn".to_string(),
            window_seconds: 3600,
            dimensions: vec![
                DriftDimensionReport {
                    id: "latency_ms".into(),
                    label: "Latency".into(),
                    unit: "ms".into(),
                    status: "warn".into(),
                    baseline: Some(1000.0),
                    current: Some(1300.0),
                    delta: Some(300.0),
                },
                DriftDimensionReport {
                    id: "quality".into(),
                    label: "Quality score".into(),
                    unit: "ratio".into(),
                    status: "unknown".into(),
                    baseline: None,
                    current: None,
                    delta: None,
                },
            ],
            tenant_id: None,
        };
        let v = drift_state_json(&EventStamp::default(), "s1", "Support", &eval);
        assert_eq!(v["status"], "warn");
        assert_eq!(v["window_seconds"], 3600);
        assert_eq!(v["dimensions"][0]["baseline"], 1000.0);
        assert!(v["dimensions"][1]["baseline"].is_null());
        assert!(v["dimensions"][1]["current"].is_null());
        assert!(v.get("tenant_id").is_none(), "an appliance-wide surface has no tenant");

        let owned = DriftEvaluation {
            tenant_id: Some("acme".to_string()),
            ..eval
        };
        assert_eq!(drift_state_json(&EventStamp::default(), "s1", "Support", &owned)["tenant_id"], "acme");
    }

    #[test]
    fn model_lifecycle_values_carry_surface_model_date_replacement_and_link() {
        let event = ModelLifecycleEvent {
            stamp: EventStamp::default(),
            surface_id: "p1".into(),
            surface_name: "Support".into(),
            model: "gpt-old".into(),
            stage: "retiring_7_days".into(),
            retires_at: Some("2027-01-15T00:00:00+00:00".into()),
            replacement: Some("gpt-new".into()),
            config_url: "/llm/p1?model_ref=%2Fpipe_type%2Fprovider%2Fmodel".into(),
            tenant_id: Some("acme".into()),
        };

        let values = model_lifecycle_values("model.retiring", &event);

        for (name, expected) in [
            ("EVENT_TYPE", "model.retiring"),
            ("SURFACE_ID", "p1"),
            ("SURFACE_NAME", "Support"),
            ("MODEL", "gpt-old"),
            ("MODEL_LIFECYCLE_STAGE", "retiring_7_days"),
            ("MODEL_RETIRES_AT", "2027-01-15T00:00:00+00:00"),
            ("MODEL_REPLACEMENT", "gpt-new"),
            ("MODEL_CONFIG_URL", "/llm/p1?model_ref=%2Fpipe_type%2Fprovider%2Fmodel"),
            ("TENANT_ID", "acme"),
            ("OLD_STATE", ""),
        ] {
            assert_eq!(
                values
                    .get(name)
                    .map(String::as_str),
                Some(expected),
                "{name}"
            );
        }
        let state: ModelLifecycleEvent = serde_json::from_str(&values["NEW_STATE"]).unwrap();
        assert_eq!(state, event);
    }

    #[test]
    fn model_lifecycle_values_leave_missing_fields_empty() {
        let values = model_lifecycle_values(
            "model.retired",
            &ModelLifecycleEvent {
                surface_id: "p1".into(),
                model: "gpt-gone".into(),
                stage: "retired".into(),
                ..Default::default()
            },
        );

        assert_eq!(values["MODEL_REPLACEMENT"], "");
        assert_eq!(values["MODEL_RETIRES_AT"], "");
        assert!(!values.contains_key("TENANT_ID"));
        let state: serde_json::Value = serde_json::from_str(&values["NEW_STATE"]).unwrap();
        assert!(
            state
                .get("replacement")
                .is_none()
        );
    }

    #[test]
    fn a_delivered_lifecycle_event_carries_its_event_id_and_time_and_no_timestamp() {
        let stamp = EventStamp::at("2026-12-04T10:00:00.123456+00:00".to_string());
        let values = model_lifecycle_values(
            "model.retiring",
            &ModelLifecycleEvent {
                stamp: stamp.clone(),
                surface_id: "p1".into(),
                model: "gpt-old".into(),
                stage: "retiring_7_days".into(),
                ..Default::default()
            },
        );
        let template = serde_json::json!({
            "event_type": "${EVENT_TYPE}",
            "model": "${MODEL}",
            "timestamp": "${TIMESTAMP}"
        });

        for integration_type in ["webhook", "stream"] {
            for content in [template.clone(), serde_json::Value::Null] {
                let integration = crate::storage::Integration::new(
                    "Lifecycle sink".to_string(),
                    String::new(),
                    integration_type.to_string(),
                    serde_json::json!({}),
                    content,
                    "active".to_string(),
                    Some("pipe".to_string()),
                );
                let body = crate::integrations::publishers::delivery_body(&integration, "s", "m", &values);
                assert_eq!(body["event_id"], stamp.event_id.as_str(), "{integration_type}: {body}");
                assert_eq!(body["occurred_at"], stamp.occurred_at.as_str(), "{integration_type}: {body}");
                assert!(
                    body.get("timestamp")
                        .is_none(),
                    "{integration_type}: {body}"
                );
            }
        }
        assert_eq!(values["TIMESTAMP"], stamp.occurred_at, "the deprecated alias renders the occurrence time");
        let state: serde_json::Value = serde_json::from_str(&values["NEW_STATE"]).unwrap();
        assert_eq!(state["event_id"], stamp.event_id.as_str(), "{state}");
        assert_eq!(state["occurred_at"], stamp.occurred_at.as_str(), "{state}");
    }

    #[test]
    fn drift_mappings_prefer_the_selected_integrations_for_the_event() {
        let own = vec![PipeIntegrationMapping {
            integration_id: "own".into(),
            event_types: vec!["drift.detected".into()],
            variables: serde_json::Value::Null,
        }];
        let picked = vec!["picked".to_string()];
        let m = drift_mappings(&own, Some(&picked), "drift.resolved");
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].integration_id, "picked");
        assert_eq!(m[0].event_types, vec!["drift.resolved".to_string()]);
        // No explicit selection falls back to the surface's own mappings.
        assert_eq!(drift_mappings(&own, None, "drift.resolved")[0].integration_id, "own");
        assert_eq!(drift_mappings(&own, Some(&[]), "drift.resolved")[0].integration_id, "own");
    }

    #[test]
    fn execution_event_carries_currency_stage_usage_and_record_id() {
        let exec = PipeExecution {
            stamp: EventStamp::default(),
            pipe_id: "s1".into(),
            pipe_name: "S".into(),
            input_tokens: 1,
            output_tokens: 2,
            total_tokens: 3,
            cost: 0.1,
            latency_ms: 5,
            provider: "openai".into(),
            model: "gpt-4o".into(),
            trace_id: "t".into(),
            span: Default::default(),
            success: false,
            error_message: Some("stream aborted before completion".into()),
            currency: usd_currency(),
            usage_by_stage: vec![crate::governance::StageUsageEntry {
                stage: "llm".into(),
                provider: Some("openai".into()),
                model: Some("gpt-4o".into()),
                input_tokens: 1,
                output_tokens: 2,
                cost: 0.1,
                ..Default::default()
            }],
            streaming: true,
            record_id: Some("rec-1".into()),
            attribution: Default::default(),
            request_content: None,
            response_content: None,
        };
        let v = serde_json::to_value(&exec).unwrap();
        assert_eq!(v["currency"], "USD");
        assert_eq!(v["streaming"], true);
        assert_eq!(v["success"], false);
        assert_eq!(v["record_id"], "rec-1");
        assert_eq!(v["usage_by_stage"][0]["stage"], "llm");
        // An older event without the new fields still parses.
        let old: PipeExecution = serde_json::from_value(serde_json::json!({
            "pipe_id": "s", "pipe_name": "S", "input_tokens": 0, "output_tokens": 0, "total_tokens": 0,
            "cost": 0.0, "latency_ms": 0, "provider": "", "model": "", "trace_id": "",
            "success": true, "error_message": null
        }))
        .unwrap();
        assert_eq!(old.currency, "USD");
        assert!(!old.streaming && old.record_id.is_none() && old.usage_by_stage.is_empty());
    }
}

#[cfg(test)]
mod error_and_attribution_tests {
    use super::*;

    fn pipe(tenant: Option<&str>) -> PipeConfig {
        let mut pipe = PipeConfig::new(
            "surf-1".to_string(),
            "Support bot".to_string(),
            PipeType::Webhook {
                endpoint: "https://example.com".to_string(),
            },
        );
        pipe.tenant_id = tenant.map(str::to_string);
        pipe
    }

    fn sorted_keys(value: &serde_json::Value) -> Vec<&str> {
        let mut keys: Vec<&str> = value
            .as_object()
            .expect("the payload is a JSON object")
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        keys
    }

    #[test]
    fn pipe_error_event_serialises_its_current_fields() {
        let bare = serde_json::to_value(PipeErrorEvent::new(&pipe(None), "boom")).unwrap();
        assert_eq!(sorted_keys(&bare), ["error", "event_id", "occurred_at", "pipe_id", "pipe_name"]);

        let full = PipeErrorEvent {
            trace_id: Some("trace-1".to_string()),
            ..PipeErrorEvent::new(&pipe(Some("acme")), "boom")
        }
        .at_stage("regex_request")
        .with_code("team_quota_exceeded")
        .with_categories(&["prompt_injection".to_string()]);
        let full = serde_json::to_value(full).unwrap();
        assert_eq!(
            sorted_keys(&full),
            [
                "categories",
                "code",
                "error",
                "event_id",
                "occurred_at",
                "pipe_id",
                "pipe_name",
                "stage",
                "tenant_id",
                "trace_id"
            ]
        );
        assert_eq!(sorted_keys(&full["categories"][0]), ["id", "label"]);
    }

    #[test]
    fn pipe_execution_serialises_its_current_fields() {
        let bare = PipeExecution {
            stamp: EventStamp::now(),
            pipe_id: "s1".into(),
            pipe_name: "S".into(),
            input_tokens: 1,
            output_tokens: 2,
            total_tokens: 3,
            cost: 0.1,
            latency_ms: 5,
            provider: "openai".into(),
            model: "gpt-4o".into(),
            trace_id: "trace-1".into(),
            span: Default::default(),
            success: true,
            error_message: None,
            currency: usd_currency(),
            usage_by_stage: Vec::new(),
            streaming: false,
            record_id: None,
            attribution: Default::default(),
            request_content: None,
            response_content: None,
        };
        let value = serde_json::to_value(&bare).unwrap();
        assert_eq!(
            sorted_keys(&value),
            [
                "cost",
                "currency",
                "error_message",
                "event_id",
                "input_tokens",
                "latency_ms",
                "model",
                "occurred_at",
                "output_tokens",
                "pipe_id",
                "pipe_name",
                "provider",
                "streaming",
                "success",
                "total_tokens",
                "trace_id",
            ]
        );
        assert!(value["error_message"].is_null());

        let full = PipeExecution {
            error_message: Some("stream aborted before completion".into()),
            usage_by_stage: vec![crate::governance::StageUsageEntry {
                stage: "llm".into(),
                ..Default::default()
            }],
            record_id: Some("rec-1".into()),
            attribution: crate::governance::UsageAttribution {
                member_id: Some("m-1".to_string()),
                team_ids: vec!["t-1".to_string()],
                team_names: vec!["Payments".to_string()],
                tenant_id: Some("acme".to_string()),
            },
            request_content: Some("{}".into()),
            response_content: Some("{}".into()),
            ..bare
        };
        assert_eq!(
            sorted_keys(&serde_json::to_value(&full).unwrap()),
            [
                "cost",
                "currency",
                "error_message",
                "event_id",
                "input_tokens",
                "latency_ms",
                "member_id",
                "model",
                "occurred_at",
                "output_tokens",
                "pipe_id",
                "pipe_name",
                "provider",
                "record_id",
                "request_content",
                "response_content",
                "streaming",
                "success",
                "team_ids",
                "team_names",
                "tenant_id",
                "total_tokens",
                "trace_id",
                "usage_by_stage",
            ]
        );
    }

    #[tokio::test]
    async fn pipe_error_carries_stage_code_categories_trace_and_tenant() {
        use crate::observability::request_context::{RequestContext, scope};
        let ctx = RequestContext {
            trace_id: "trace-1".to_string(),
            ..Default::default()
        };
        let event = scope(ctx, async {
            PipeErrorEvent::new(&pipe(Some("acme")), "{\"error\":{}}")
                .at_stage("judge")
                .with_categories(&["prompt_injection".to_string()])
        })
        .await;
        let v = serde_json::to_value(&event).unwrap();
        assert_eq!(v["pipe_id"], "surf-1");
        assert_eq!(v["pipe_name"], "Support bot");
        assert_eq!(v["error"], "{\"error\":{}}");
        assert_eq!(v["stage"], "judge");
        assert_eq!(v["categories"], serde_json::json!([{"id": "prompt_injection", "label": "Prompt Injection"}]));
        assert_eq!(v["trace_id"], "trace-1");
        assert_eq!(v["tenant_id"], "acme");
        assert!(v.get("code").is_none());

        let gate = PipeErrorEvent::new(&pipe(None), "quota")
            .at_stage("team_gate")
            .with_code("team_quota_exceeded");
        let v = serde_json::to_value(&gate).unwrap();
        assert_eq!(v["code"], "team_quota_exceeded");
        for absent in ["categories", "trace_id", "tenant_id"] {
            assert!(v.get(absent).is_none(), "{absent} is omitted when unknown");
        }
    }

    #[test]
    fn a_surface_template_may_use_every_trace_value_a_pipe_event_fills() {
        let span = crate::observability::request_context::RequestSpan {
            span_id: Some("b7ad6b7169203331".to_string()),
            parent_span_id: Some("00f067aa0ba902b7".to_string()),
            trace_source: Some(crate::observability::trace_context::TraceSource::Header),
        };
        let mut values = HashMap::new();
        insert_trace_values(&mut values, Some("4bf92f3577b34da6a3ce929d0e0e4736"), &span);
        let mut filled: Vec<&str> = values
            .keys()
            .map(String::as_str)
            .collect();
        filled.sort_unstable();
        assert_eq!(filled, ["PARENT_SPAN_ID", "SPAN_ID", "TRACE_ID", "TRACE_SOURCE"]);

        let template = filled
            .iter()
            .map(|name| format!("${{{name}}}"))
            .collect::<Vec<_>>()
            .join(" ");
        assert_eq!(
            crate::integrations::runtime_variables::validate_template_variables(&template, "pipe"),
            Vec::<String>::new(),
            "a Surface template naming {template} is refused on save"
        );
    }

    #[tokio::test]
    async fn a_pipe_error_carries_the_request_span_ids() {
        use crate::observability::request_context::{RequestContext, scope};
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            "traceparent",
            axum::http::HeaderValue::from_static("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
        );
        let continued = RequestContext::for_request(&headers);
        let span_id = continued.span_id.clone();
        let event = scope(continued, async { PipeErrorEvent::new(&pipe(None), "refused") }).await;
        let v = serde_json::to_value(&event).unwrap();
        assert_eq!(v["trace_id"], "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(v["span_id"], span_id.as_str());
        assert_eq!(v["parent_span_id"], "00f067aa0ba902b7");
        assert_eq!(v["trace_source"], "header");
        let values = pipe_error_values(&event);
        assert_eq!(values["TRACE_ID"], "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(values["SPAN_ID"], span_id);
        assert_eq!(values["PARENT_SPAN_ID"], "00f067aa0ba902b7");
        assert_eq!(values["TRACE_SOURCE"], "header");

        let started = RequestContext::for_request(&axum::http::HeaderMap::new());
        let span_id = started.span_id.clone();
        let event = scope(started, async { PipeErrorEvent::new(&pipe(None), "refused") }).await;
        let v = serde_json::to_value(&event).unwrap();
        assert_eq!(v["span_id"], span_id.as_str());
        assert_eq!(v["trace_source"], "minted");
        assert!(
            v.get("parent_span_id")
                .is_none(),
            "a minted trace has no parent span"
        );
        assert!(!pipe_error_values(&event).contains_key("PARENT_SPAN_ID"));

        let without_a_span =
            scope(RequestContext::default(), async { PipeErrorEvent::new(&pipe(None), "refused") }).await;
        let outside = PipeErrorEvent::new(&pipe(None), "refused");
        for event in [without_a_span, outside] {
            let v = serde_json::to_value(&event).unwrap();
            let values = pipe_error_values(&event);
            for (field, variable) in
                [("span_id", "SPAN_ID"), ("parent_span_id", "PARENT_SPAN_ID"), ("trace_source", "TRACE_SOURCE")]
            {
                assert!(v.get(field).is_none(), "{field} is omitted outside a request span");
                assert!(!values.contains_key(variable), "{variable} is not set outside a request span");
            }
        }
    }

    /// The peppered hash a governance record names `identifier` by.
    fn record_hash(identifier: &str) -> String {
        let fields = std::collections::HashMap::from([("caller".to_string(), serde_json::json!(identifier))]);
        crate::identity::identity_hash::compute_canonical_identity_hash(&fields)
    }

    #[tokio::test]
    async fn a_guard_refusal_names_its_caller() {
        use crate::observability::request_context::RequestContext;
        let mut by_api_key = RequestContext::for_request(&axum::http::HeaderMap::new());
        by_api_key.set_identity(Some(&crate::source_auth::AuthenticatedIdentity::ApiKey {
            key_name: "billing-bot".to_string(),
        }));
        let principal_key = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
        by_api_key.principal_key = Some(principal_key.to_string());
        let mut member_by_header = by_api_key.clone();
        member_by_header
            .usage
            .member_id = Some("m-1".to_string());
        member_by_header.member_verified = Some(false);

        for (request, hashed, kind, verified, member_id) in [
            (&by_api_key, "billing-bot", "api_key", true, None),
            (&member_by_header, "m-1", "member", false, Some("m-1")),
        ] {
            let event = PipeErrorEvent::new(&pipe(None), "refused")
                .at_stage("regex_request")
                .with_request_caller(Some(request))
                .await;
            let v = serde_json::to_value(&event).unwrap();
            assert_eq!(v["caller_identity_hash"], record_hash(hashed), "{v}");
            assert_eq!(v["caller_identity_kind"], kind, "{v}");
            assert_eq!(v["caller_identity_verified"], verified, "{v}");
            assert_eq!(v["member_id"].as_str(), member_id, "{v}");
            assert_eq!(v["caller_auth_method"], "api_key", "{v}");
            assert_eq!(v["principal_key"], principal_key, "the caller's keyed hash shared with Agent Gateway: {v}");
            assert!(
                !v.to_string()
                    .contains("billing-bot"),
                "the raw key name never reaches the event: {v}"
            );
            let values = pipe_error_values(&event);
            assert!(
                values
                    .values()
                    .all(|value| !value.contains("billing-bot")),
                "no template value carries the raw key name"
            );
        }
    }

    #[tokio::test]
    async fn a_refusal_without_a_caller_names_none() {
        use crate::observability::request_context::RequestContext;
        let no_caller = RequestContext::for_request(&axum::http::HeaderMap::new());
        for request in [Some(&no_caller), None] {
            let event = PipeErrorEvent::new(&pipe(None), "refused")
                .with_request_caller(request)
                .await;
            let v = serde_json::to_value(&event).unwrap();
            for field in [
                "caller_identity_hash",
                "caller_identity_kind",
                "caller_identity_verified",
                "member_id",
                "caller_auth_method",
                "principal_key",
            ] {
                assert!(v.get(field).is_none(), "{field} is omitted without a caller: {v}");
            }
        }
    }

    #[test]
    fn a_pipe_execution_carries_the_request_span_ids() {
        use crate::observability::request_context::RequestSpan;
        use crate::observability::trace_context::TraceSource;
        let execution = |span: RequestSpan| PipeExecution {
            stamp: EventStamp::default(),
            pipe_id: "s1".into(),
            pipe_name: "S".into(),
            input_tokens: 1,
            output_tokens: 2,
            total_tokens: 3,
            cost: 0.1,
            latency_ms: 5,
            provider: "openai".into(),
            model: "gpt-4o".into(),
            trace_id: "4bf92f3577b34da6a3ce929d0e0e4736".into(),
            span,
            success: true,
            error_message: None,
            currency: usd_currency(),
            usage_by_stage: Vec::new(),
            streaming: false,
            record_id: None,
            attribution: Default::default(),
            request_content: None,
            response_content: None,
        };

        let continued = execution(RequestSpan {
            span_id: Some("53995c3f42cd8ad8".into()),
            parent_span_id: Some("00f067aa0ba902b7".into()),
            trace_source: Some(TraceSource::Header),
        });
        let values = pipe_executed_values(&continued);
        let new_state: serde_json::Value = serde_json::from_str(&values["NEW_STATE"]).unwrap();
        assert_eq!(new_state["span_id"], "53995c3f42cd8ad8");
        assert_eq!(new_state["parent_span_id"], "00f067aa0ba902b7");
        assert_eq!(new_state["trace_source"], "header");
        for (variable, value) in [
            ("TRACE_ID", "4bf92f3577b34da6a3ce929d0e0e4736"),
            ("SPAN_ID", "53995c3f42cd8ad8"),
            ("PARENT_SPAN_ID", "00f067aa0ba902b7"),
            ("TRACE_SOURCE", "header"),
        ] {
            assert_eq!(
                values
                    .get(variable)
                    .map(String::as_str),
                Some(value),
                "{variable}"
            );
        }

        let outside = execution(RequestSpan::default());
        let values = pipe_executed_values(&outside);
        let new_state: serde_json::Value = serde_json::from_str(&values["NEW_STATE"]).unwrap();
        for (field, variable) in
            [("span_id", "SPAN_ID"), ("parent_span_id", "PARENT_SPAN_ID"), ("trace_source", "TRACE_SOURCE")]
        {
            assert!(new_state.get(field).is_none(), "{field} is omitted without a request span");
            assert!(!values.contains_key(variable), "{variable} is not set without a request span");
        }
        assert_eq!(values["TRACE_ID"], "4bf92f3577b34da6a3ce929d0e0e4736");
    }

    #[test]
    fn executions_and_alerts_carry_member_teams_and_tenant() {
        let attribution = crate::governance::UsageAttribution {
            member_id: Some("m-1".to_string()),
            team_ids: vec!["t-1".to_string()],
            team_names: vec!["Payments".to_string()],
            tenant_id: Some("acme".to_string()),
        };
        let exec = PipeExecution {
            stamp: EventStamp::default(),
            pipe_id: "s1".into(),
            pipe_name: "S".into(),
            input_tokens: 1,
            output_tokens: 2,
            total_tokens: 3,
            cost: 0.1,
            latency_ms: 5,
            provider: "openai".into(),
            model: "gpt-4o".into(),
            trace_id: "t".into(),
            span: Default::default(),
            success: true,
            error_message: None,
            currency: usd_currency(),
            usage_by_stage: Vec::new(),
            streaming: false,
            record_id: None,
            attribution,
            request_content: None,
            response_content: None,
        };
        let v = serde_json::to_value(&exec).unwrap();
        assert_eq!(v["member_id"], "m-1");
        assert_eq!(v["team_ids"], serde_json::json!(["t-1"]));
        assert_eq!(v["team_names"], serde_json::json!(["Payments"]));
        assert_eq!(v["tenant_id"], "acme");
        let back: PipeExecution = serde_json::from_value(v).unwrap();
        assert_eq!(
            back.attribution
                .member_id
                .as_deref(),
            Some("m-1")
        );

        let alert = UsageAlertEvent {
            stamp: EventStamp::default(),
            currency: usd_currency(),
            pipe_id: "s1".into(),
            pipe_name: "S".into(),
            event_type: "pipe.usage_alert".into(),
            alert_type: "error_rate".into(),
            threshold: 0.1,
            observed: 0.5,
            baseline: None,
            message: "m".into(),
            tenant_id: Some("acme".into()),
            channels: Vec::new(),
            integrations: Vec::new(),
        };
        assert_eq!(serde_json::to_value(&alert).unwrap()["tenant_id"], "acme");
    }
}

#[cfg(test)]
mod off_request_path_tests {
    use super::*;
    use crate::observability::request_context::{self, RequestContext};
    use std::time::{Duration, Instant};

    /// A delivery held by its destination: the call that starts it returns at
    /// once, and the delivery still completes, inside the request's context,
    /// once the destination answers.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_slow_integration_does_not_delay_the_response() {
        let held_for = Duration::from_millis(200);
        let (answer, answered) = tokio::sync::oneshot::channel::<()>();
        let (delivered, seen) = tokio::sync::oneshot::channel::<Option<String>>();
        tokio::spawn(async move {
            tokio::time::sleep(held_for).await;
            let _ = answer.send(());
        });
        let request = RequestContext {
            trace_id: "4bf92f3577b34da6a3ce929d0e0e4736".to_string(),
            ..Default::default()
        };

        let started = Instant::now();
        request_context::scope(request, async {
            deliver_off_request_path(async move {
                let _ = answered.await;
                let _ = delivered.send(request_context::current().map(|request| request.trace_id));
            });
        })
        .await;
        let returned_after = started.elapsed();

        assert!(returned_after < held_for, "the call waited {returned_after:?} for the held delivery");
        let seen = tokio::time::timeout(Duration::from_secs(5), seen)
            .await
            .expect("the delivery completes once the destination answers")
            .expect("the delivery ran");
        assert_eq!(
            seen.as_deref(),
            Some("4bf92f3577b34da6a3ce929d0e0e4736"),
            "the delivery runs in the request's context"
        );
    }

    #[tokio::test]
    async fn a_delivery_past_the_cap_is_dropped_and_counted() {
        use crate::metrics::backends::prometheus::INTEGRATION_DELIVERIES_DROPPED;
        use std::sync::atomic::{AtomicBool, Ordering};

        let slots = std::sync::Arc::new(tokio::sync::Semaphore::new(1));
        let (release, released) = tokio::sync::oneshot::channel::<()>();
        let held = admit_delivery(&slots, async move {
            let _ = released.await;
        })
        .expect("the first delivery takes the only slot");
        let dropped_before = INTEGRATION_DELIVERIES_DROPPED.get();
        let ran = std::sync::Arc::new(AtomicBool::new(false));
        let ran_in_delivery = ran.clone();

        let past_the_cap = admit_delivery(&slots, async move { ran_in_delivery.store(true, Ordering::SeqCst) });

        assert!(past_the_cap.is_none(), "a delivery past the cap was admitted");
        assert_eq!(INTEGRATION_DELIVERIES_DROPPED.get(), dropped_before + 1);
        let _ = release.send(());
        held.await
            .expect("the held delivery finishes");
        assert!(!ran.load(Ordering::SeqCst), "the dropped delivery ran");
    }

    #[tokio::test]
    async fn a_burst_of_dropped_deliveries_is_warned_about_once_per_interval() {
        use crate::metrics::backends::prometheus::INTEGRATION_DELIVERIES_DROPPED;
        use crate::observability::warn_throttle::WarnThrottle;

        let no_free_slot = std::sync::Arc::new(tokio::sync::Semaphore::new(0));
        let throttle = WarnThrottle::new();
        let dropped_before = INTEGRATION_DELIVERIES_DROPPED.get();

        let (logs, ()) = crate::observability::log_capture::capture_logs(async {
            for _ in 0..3 {
                assert!(admit_delivery_warning_through(&no_free_slot, &throttle, async {}).is_none());
            }
            throttle.expire();
            assert!(admit_delivery_warning_through(&no_free_slot, &throttle, async {}).is_none());
        })
        .await;

        let warnings: Vec<&str> = logs
            .lines()
            .filter(|line| line.contains("Dropped a Surface event"))
            .collect();
        assert_eq!(warnings.len(), 2, "one warning in each interval: {logs}");
        assert!(warnings[0].contains("dropped=1"), "{logs}");
        assert!(warnings[1].contains("dropped=3"), "the next warning counts the two held back and its own: {logs}");
        assert!(INTEGRATION_DELIVERIES_DROPPED.get() >= dropped_before + 4, "every drop is counted");
    }

    #[tokio::test]
    async fn a_finished_delivery_frees_its_slot() {
        let slots = std::sync::Arc::new(tokio::sync::Semaphore::new(1));
        for delivery in 1..=3 {
            admit_delivery(&slots, async {})
                .unwrap_or_else(|| panic!("delivery {delivery} found no free slot"))
                .await
                .expect("the delivery finishes");
        }
        assert_eq!(slots.available_permits(), 1);
    }
}

#[cfg(test)]
mod event_count_tests {
    use super::*;
    use crate::metrics::backends::prometheus::INTEGRATION_EVENTS;
    use crate::storage::{Integration, IntegrationStorage};

    fn skips(
        event_type: &str,
        integration_id: &str,
        reason: &str,
    ) -> u64 {
        INTEGRATION_EVENTS
            .with_label_values(&[event_type, integration_id, "skipped", reason])
            .get()
    }

    fn mapping(integration_id: &str) -> PipeIntegrationMapping {
        PipeIntegrationMapping {
            integration_id: integration_id.to_string(),
            event_types: Vec::new(),
            variables: serde_json::Value::Null,
        }
    }

    /// The label names of every sample of the counter, as the metrics
    /// endpoint shows them.
    fn label_names() -> Vec<Vec<String>> {
        crate::metrics::backends::prometheus::get_metrics()
            .lines()
            .filter_map(|line| line.strip_prefix("agent_stream_integration_events_total{"))
            .map(|labels| {
                let mut names: Vec<String> = labels
                    .split_once('}')
                    .map_or("", |(labels, _)| labels)
                    .split("\",")
                    .filter_map(|label| label.split_once('='))
                    .map(|(name, _)| name.to_string())
                    .collect();
                names.sort();
                names
            })
            .collect()
    }

    #[tokio::test]
    async fn a_skipped_pipe_event_is_counted() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let storage = IntegrationStorage::new_with_encryption(dir.path().to_path_buf(), None)
            .await
            .expect("integration storage");
        let integration = |integration_type: &str, status: &str| {
            Integration::new(
                "Watch".to_string(),
                String::new(),
                integration_type.to_string(),
                serde_json::json!({}),
                serde_json::Value::Null,
                status.to_string(),
                Some("pipe".to_string()),
            )
        };
        let inactive = integration("webhook", "inactive");
        let unknown_type = integration("carrier-pigeon", "active");
        storage
            .save(&inactive)
            .await
            .expect("saved");
        storage
            .save(&unknown_type)
            .await
            .expect("saved");
        let missing = uuid::Uuid::new_v4().to_string();
        let without_storage = uuid::Uuid::new_v4().to_string();
        let values = HashMap::from([("SURFACE_ID".to_string(), "s1".to_string())]);

        deliver_pipe_event(
            Some(std::sync::Arc::new(storage)),
            &[mapping(&inactive.id), mapping(&missing), mapping(&unknown_type.id)],
            &values,
            "pipe.executed",
        )
        .await;
        deliver_pipe_event(None, &[mapping(&without_storage)], &values, "pipe.error").await;

        assert_eq!(
            [
                skips("pipe.executed", &inactive.id, "inactive"),
                skips("pipe.executed", &missing, "integration_not_found"),
                skips("pipe.executed", &unknown_type.id, "unknown_type"),
                skips("pipe.error", &without_storage, "storage_unavailable"),
            ],
            [1; 4]
        );
        let names = label_names();
        assert!(!names.is_empty(), "the counter is exported");
        for sample in names {
            assert_eq!(sample, ["event_type", "integration_id", "reason", "result"], "no other label");
        }
    }

    #[tokio::test]
    async fn an_inactive_integration_is_skipped_with_one_warning_that_names_the_reason() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let storage = IntegrationStorage::new_with_encryption(dir.path().to_path_buf(), None)
            .await
            .expect("integration storage");
        let inactive = Integration::new(
            "Watch".to_string(),
            String::new(),
            "webhook".to_string(),
            serde_json::json!({}),
            serde_json::Value::Null,
            "inactive".to_string(),
            Some("pipe".to_string()),
        );
        storage
            .save(&inactive)
            .await
            .expect("saved");
        let values = HashMap::from([("SURFACE_ID".to_string(), "s1".to_string())]);

        let (logs, ()) = crate::observability::log_capture::capture_logs(deliver_pipe_event(
            Some(std::sync::Arc::new(storage)),
            &[mapping(&inactive.id)],
            &values,
            "pipe.executed",
        ))
        .await;

        let warnings: Vec<bool> = logs
            .lines()
            .filter(|line| line.contains(" WARN "))
            .map(|line| line.contains("reason=inactive") && line.contains(&inactive.id))
            .collect();
        assert_eq!(warnings, [true], "{logs}");
    }
}

#[cfg(test)]
mod event_stamp_tests {
    use super::*;
    use chrono::{DateTime, FixedOffset};

    fn time(value: &str) -> DateTime<FixedOffset> {
        DateTime::parse_from_rfc3339(value).unwrap_or_else(|_| panic!("RFC 3339: {value}"))
    }

    fn execution() -> PipeExecution {
        PipeExecution {
            stamp: EventStamp::now(),
            pipe_id: "s1".into(),
            pipe_name: "S".into(),
            input_tokens: 1,
            output_tokens: 2,
            total_tokens: 3,
            cost: 0.1,
            latency_ms: 5,
            provider: "openai".into(),
            model: "gpt-4o".into(),
            trace_id: "4bf92f3577b34da6a3ce929d0e0e4736".into(),
            span: Default::default(),
            success: true,
            error_message: None,
            currency: usd_currency(),
            usage_by_stage: Vec::new(),
            streaming: false,
            record_id: None,
            attribution: Default::default(),
            request_content: None,
            response_content: None,
        }
    }

    fn budget_alert(budget_exceeded: bool) -> BudgetAlert {
        BudgetAlert {
            stamp: EventStamp::now(),
            currency: usd_currency(),
            pipe_id: "s1".into(),
            pipe_name: "S".into(),
            month: "2026-11".into(),
            total_spent: 120.0,
            budget_limit: 100.0,
            usage_percentage: 120.0,
            remaining_budget: 0.0,
            alert_threshold_percent: 80,
            budget_exceeded,
            tenant_id: None,
            integrations: Vec::new(),
        }
    }

    fn usage_alert() -> UsageAlertEvent {
        UsageAlertEvent {
            stamp: EventStamp::now(),
            currency: usd_currency(),
            pipe_id: "s1".into(),
            pipe_name: "S".into(),
            event_type: "pipe.usage_alert".into(),
            alert_type: "error_rate".into(),
            threshold: 0.1,
            observed: 0.5,
            baseline: None,
            message: "m".into(),
            tenant_id: None,
            channels: Vec::new(),
            integrations: Vec::new(),
        }
    }

    fn drift() -> (DriftDimensionReport, DriftEvaluation) {
        let worst = DriftDimensionReport {
            id: "latency_ms".into(),
            label: "Latency".into(),
            unit: "ms".into(),
            status: "drift".into(),
            baseline: Some(1000.0),
            current: Some(1900.0),
            delta: Some(900.0),
        };
        let eval = DriftEvaluation {
            status: "drift".into(),
            window_seconds: 3600,
            dimensions: vec![worst.clone()],
            tenant_id: None,
        };
        (worst, eval)
    }

    /// An operator finds in the metric the name they select in a mapping:
    /// every event type a Surface sends is counted under its own name.
    #[test]
    fn every_event_type_a_surface_sends_is_counted_under_its_own_name() {
        use crate::integrations::delivery::event_type_label;

        let pipe = PipeConfig::new(
            "s1".to_string(),
            "S".to_string(),
            PipeType::Webhook {
                endpoint: "https://example.com".to_string(),
            },
        );
        let (worst, eval) = drift();
        let mut spike = usage_alert();
        spike.event_type = "pipe.cost_spike".to_string();
        let member = MemberProvisionedEvent {
            member_id: "m1".to_string(),
            member_label: "M".to_string(),
            identifier: "caller".to_string(),
            team_ids: Vec::new(),
            team_names: Vec::new(),
        };
        let mut sent = vec![
            pipe_error_values(&PipeErrorEvent::new(&pipe, "refused")),
            pipe_executed_values(&execution()),
            budget_threshold_values(&budget_alert(false)),
            budget_exceeded_values(&budget_alert(true)),
            usage_alert_values(&usage_alert()),
            usage_alert_values(&spike),
            drift_detected_values(&EventStamp::now(), "s1", "S", &worst, &eval),
            drift_resolved_values(&EventStamp::now(), "s1", "S", &eval),
            member_provisioned_values(&member),
        ];
        for event_type in ["pipe.created", "pipe.updated", "pipe.deleted"] {
            sent.push(lifecycle_event(event_type, Some(&pipe), Some(&pipe), |pipe| pipe).1);
        }

        assert_eq!(sent.len(), 12);
        for values in sent {
            let event_type = values["EVENT_TYPE"].as_str();
            assert_eq!(event_type_label(event_type), event_type);
        }
    }

    /// A Surface lifecycle event and a member event are created when their
    /// values are built, once per event, and are stamped then.
    #[test]
    fn lifecycle_and_member_events_have_their_own_id_and_creation_time() {
        let pipe = PipeConfig::new(
            "s1".to_string(),
            "S".to_string(),
            PipeType::Webhook {
                endpoint: "https://example.com".to_string(),
            },
        );
        let member = MemberProvisionedEvent {
            member_id: "m1".to_string(),
            member_label: "M".to_string(),
            identifier: "caller".to_string(),
            team_ids: Vec::new(),
            team_names: Vec::new(),
        };
        let created_from = chrono::Utc::now();
        let sent = [
            lifecycle_event("pipe.created", None, Some(&pipe), |pipe| pipe).1,
            lifecycle_event("pipe.updated", Some(&pipe), Some(&pipe), |pipe| pipe).1,
            lifecycle_event("pipe.deleted", Some(&pipe), None, |pipe| pipe).1,
            member_provisioned_values(&member),
        ];
        let created_to = chrono::Utc::now();

        let mut ids = std::collections::HashSet::new();
        for values in &sent {
            let kind = &values["EVENT_TYPE"];
            let id = values.get("EVENT_ID");
            assert!(id.is_some_and(|id| uuid::Uuid::parse_str(id).is_ok()), "{kind}: EVENT_ID {id:?}");
            let occurred_at = &values["OCCURRED_AT"];
            assert!(
                created_from <= time(occurred_at) && time(occurred_at) <= created_to,
                "{kind}: OCCURRED_AT {occurred_at} between {created_from} and {created_to}"
            );
            assert!(ids.insert(id.cloned()), "{kind}: every event has its own id");
        }
    }

    /// Each event is created once; its values are built when a delivery
    /// starts and again for a later destination or retry. Both carry the id
    /// and the time the event was created with, never the time they were built.
    #[test]
    fn an_event_keeps_its_id_and_occurrence_time_across_retries() {
        let pipe = PipeConfig::new(
            "s1".to_string(),
            "S".to_string(),
            PipeType::Webhook {
                endpoint: "https://example.com".to_string(),
            },
        );
        let (worst, eval) = drift();
        let created_from = chrono::Utc::now();
        let error = PipeErrorEvent::new(&pipe, "refused");
        let executed = execution();
        let threshold = budget_alert(false);
        let exceeded = budget_alert(true);
        let alert = usage_alert();
        let detected = EventStamp::now();
        let resolved = EventStamp::now();
        let created_to = chrono::Utc::now();
        std::thread::sleep(std::time::Duration::from_millis(5));

        type BuildValues<'a> = Box<dyn Fn() -> HashMap<String, String> + 'a>;
        let kinds: [(&str, BuildValues<'_>); 7] = [
            ("pipe.error", Box::new(|| pipe_error_values(&error))),
            ("pipe.executed", Box::new(|| pipe_executed_values(&executed))),
            ("pipe.budget.threshold_reached", Box::new(|| budget_threshold_values(&threshold))),
            ("pipe.budget.exceeded", Box::new(|| budget_exceeded_values(&exceeded))),
            ("pipe.usage_alert", Box::new(|| usage_alert_values(&alert))),
            ("drift.detected", Box::new(|| drift_detected_values(&detected, "s1", "S", &worst, &eval))),
            ("drift.resolved", Box::new(|| drift_resolved_values(&resolved, "s1", "S", &eval))),
        ];
        let mut ids = std::collections::HashSet::new();
        for (kind, values) in kinds {
            let first = values();
            std::thread::sleep(std::time::Duration::from_millis(5));
            let later = values();

            assert_eq!(first["EVENT_TYPE"], kind);
            let id = first.get("EVENT_ID").cloned();
            assert!(
                id.as_deref()
                    .is_some_and(|id| uuid::Uuid::parse_str(id).is_ok()),
                "{kind}: EVENT_ID {id:?}"
            );
            let occurred_at = first["OCCURRED_AT"].clone();
            assert!(
                created_from <= time(&occurred_at) && time(&occurred_at) <= created_to,
                "{kind}: OCCURRED_AT {occurred_at} is when the event was created, between {created_from} and {created_to}"
            );
            assert_eq!(first["TIMESTAMP"], occurred_at, "{kind}: TIMESTAMP is when the event occurred");

            for built in [&first, &later] {
                assert_eq!(built.get("EVENT_ID"), id.as_ref(), "{kind}");
                assert_eq!(built["OCCURRED_AT"], occurred_at, "{kind}");
                let state: serde_json::Value = serde_json::from_str(&built["NEW_STATE"]).unwrap();
                assert_eq!(state["event_id"].as_str(), id.as_deref(), "{kind}: {state}");
                assert_eq!(state["occurred_at"], occurred_at.as_str(), "{kind}: {state}");
            }
            assert!(ids.insert(id), "{kind}: every event has its own id");
        }

        for category in ["pipe", "llm_drift"] {
            assert_eq!(
                crate::integrations::runtime_variables::validate_template_variables(
                    "${EVENT_ID} ${OCCURRED_AT}",
                    category
                ),
                Vec::<String>::new(),
                "{category} templates can use the event id and time"
            );
        }
    }

    #[tokio::test]
    async fn a_mapping_cannot_replace_the_event_id_or_occurrence_time() {
        let stamp = EventStamp::at("2026-11-24T10:00:00+00:00".to_string());
        let mut runtime_values = HashMap::from([
            ("SURFACE_ID".to_string(), "s1".to_string()),
            ("TRACE_ID".to_string(), "4bf92f3577b34da6a3ce929d0e0e4736".to_string()),
        ]);
        stamp.insert_into(&mut runtime_values);
        let mapping = PipeIntegrationMapping {
            integration_id: "watch-stream".to_string(),
            event_types: Vec::new(),
            variables: serde_json::json!({
                "EVENT_ID": "replayed-id-${SURFACE_ID}",
                "OCCURRED_AT": "2000-01-01T00:00:00+00:00",
                "TIMESTAMP": "1999-01-01T00:00:00+00:00",
                "TRACE_ID": "custom-${SURFACE_ID}",
                "_CHANNEL": "#ops"
            }),
        };

        let (logs, values) =
            crate::observability::log_capture::capture_logs(async { mapped_values(&runtime_values, &mapping) }).await;

        assert_eq!(values["EVENT_ID"], stamp.event_id);
        assert_eq!(values["OCCURRED_AT"], stamp.occurred_at);
        assert_eq!(values["TIMESTAMP"], stamp.occurred_at, "TIMESTAMP renders the occurrence time");
        assert_eq!(values["TRACE_ID"], "custom-s1", "any other runtime value is still replaced");
        assert_eq!(values["_CHANNEL"], "#ops");
        assert_eq!(values["SURFACE_ID"], "s1");
        for variable in ["EVENT_ID", "OCCURRED_AT", "TIMESTAMP"] {
            assert!(
                logs.lines()
                    .any(|line| line.contains("WARN") && line.contains(variable) && line.contains("watch-stream")),
                "one warning names {variable} and the integration: {logs}"
            );
        }
        for value in ["replayed-id", "2000-01-01", "1999-01-01"] {
            assert!(!logs.contains(value), "the warning never repeats the value: {logs}");
        }
    }
}
