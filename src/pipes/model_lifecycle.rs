//! Surfaces that use a deprecated or retired catalog model: the model usage
//! scan joined with the lifecycle fields of the catalog.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, LazyLock, Mutex, RwLock};
use std::time::{Duration, Instant};

use axum::{
    Extension, Json,
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::{Value, json};
use tracing::warn;

use crate::auth_manager::pat::PatResourceScope;
use crate::identity::state::IdentityApiState;
use crate::llm_catalog::store::{ModelLifecycle, ModelStatus, model_lifecycle};
use crate::pipes::model_usage::{
    ModelReference, ModelReferenceKind, ModelUsageIndex, dispatched_references, dispatches, scan, visible_pipes,
};
use crate::pipes::types::llm::OverridePolicy;
use crate::pipes::types::llm_provider_ext::LLMProviderExt;
use crate::pipes::{PipeConfig, PipeType};
use crate::tenancy::PatTenantContext;

/// One reference to a deprecated or retired model, with the dashboard link
/// that opens the configuration holding it.
#[derive(Serialize, Debug, Clone, PartialEq, Eq)]
pub(crate) struct LifecycleReference {
    pub model: String,
    #[serde(flatten)]
    pub reference: ModelReference,
    #[serde(flatten)]
    pub lifecycle: ModelLifecycle,
    pub config_url: String,
}

#[derive(Serialize, Debug, Clone, PartialEq, Eq)]
pub(crate) struct AffectedPipe {
    pub tenant_id: Option<String>,
    pub pipe_id: String,
    pub pipe_name: String,
    pub references: Vec<LifecycleReference>,
}

#[derive(Serialize, Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ModelLifecycleUsage {
    pub pipes: Vec<AffectedPipe>,
}

/// Lifecycle of every catalog model that is not `active`.
struct CatalogLifecycles {
    by_provider: HashMap<(String, String), ModelLifecycle>,
    /// Keyed by model value alone, for references without a provider type,
    /// active entries included; `None` when providers disagree on the
    /// lifecycle of that value.
    by_model: HashMap<String, Option<ModelLifecycle>>,
}

impl CatalogLifecycles {
    fn from_providers(providers: &[Value]) -> Self {
        let mut by_provider = HashMap::new();
        let mut by_model: HashMap<String, Option<ModelLifecycle>> = HashMap::new();
        for provider in providers {
            let Some(enum_value) = provider
                .get("enum_value")
                .and_then(Value::as_str)
            else {
                continue;
            };
            for model in provider
                .get("models")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let Some(value) = model
                    .get("value")
                    .and_then(Value::as_str)
                else {
                    continue;
                };
                let Ok(lifecycle) = model_lifecycle(model) else {
                    continue;
                };
                by_model
                    .entry(value.to_string())
                    .and_modify(|known| {
                        if known.as_ref() != Some(&lifecycle) {
                            *known = None;
                        }
                    })
                    .or_insert_with(|| Some(lifecycle.clone()));
                if lifecycle.status == ModelStatus::Active {
                    continue;
                }
                by_provider.insert((enum_value.to_ascii_lowercase(), value.to_string()), lifecycle);
            }
        }
        Self { by_provider, by_model }
    }

    fn is_empty(&self) -> bool {
        self.by_provider.is_empty()
    }

    fn lookup(
        &self,
        provider_type: Option<&str>,
        model: &str,
    ) -> Option<&ModelLifecycle> {
        match provider_type {
            Some(provider) => self
                .by_provider
                .get(&(provider.to_ascii_lowercase(), model.to_string())),
            None => self
                .by_model
                .get(model)
                .and_then(Option::as_ref)
                .filter(|lifecycle| lifecycle.status != ModelStatus::Active),
        }
    }
}

/// Dashboard link to the configuration holding `reference`: the LLM Surface
/// editor opened at the reference, or the IDE Surface editor for a Catalogue
/// member.
pub(crate) fn config_url(
    pipe_id: &str,
    reference: &ModelReference,
) -> String {
    let pipe = urlencoding::encode(pipe_id);
    if reference.kind == ModelReferenceKind::IdeCatalogMember {
        return format!("/ide/{pipe}");
    }
    format!("/llm/{pipe}?model_ref={}", urlencoding::encode(&reference.path))
}

/// Every Surface in `index` that references a deprecated or retired model of
/// `providers`, with only those references, sorted by tenant then Surface id.
pub(crate) fn affected_pipes(
    index: &ModelUsageIndex,
    providers: &[Value],
) -> ModelLifecycleUsage {
    affected_with(index, &CatalogLifecycles::from_providers(providers))
}

fn affected_with(
    index: &ModelUsageIndex,
    lifecycles: &CatalogLifecycles,
) -> ModelLifecycleUsage {
    let mut affected: BTreeMap<(Option<String>, String), AffectedPipe> = BTreeMap::new();
    for project in &index.projects {
        for usage in &project.models {
            for pipe in &usage.pipes {
                for reference in &pipe.references {
                    let Some(lifecycle) = lifecycles.lookup(
                        reference
                            .provider_type
                            .as_deref(),
                        &usage.model,
                    ) else {
                        continue;
                    };
                    affected
                        .entry((project.tenant_id.clone(), pipe.pipe_id.clone()))
                        .or_insert_with(|| AffectedPipe {
                            tenant_id: project.tenant_id.clone(),
                            pipe_id: pipe.pipe_id.clone(),
                            pipe_name: pipe.pipe_name.clone(),
                            references: Vec::new(),
                        })
                        .references
                        .push(LifecycleReference {
                            model: usage.model.clone(),
                            reference: reference.clone(),
                            lifecycle: lifecycle.clone(),
                            config_url: config_url(&pipe.pipe_id, reference),
                        });
                }
            }
        }
    }
    ModelLifecycleUsage {
        pipes: affected
            .into_values()
            .map(|mut pipe| {
                pipe.references
                    .sort_by(|a, b| {
                        a.reference
                            .path
                            .cmp(&b.reference.path)
                    });
                pipe
            })
            .collect(),
    }
}

/// Lifecycles of the catalog snapshot they were read from, rebuilt only when
/// the catalog changes, since every request reads them.
type CachedLifecycles = Option<(Arc<Vec<Value>>, Arc<CatalogLifecycles>)>;
static LIFECYCLES: RwLock<CachedLifecycles> = RwLock::new(None);

fn catalog_lifecycles(providers: Arc<Vec<Value>>) -> Arc<CatalogLifecycles> {
    if let Ok(guard) = LIFECYCLES.read()
        && let Some((cached, lifecycles)) = guard.as_ref()
        && Arc::ptr_eq(cached, &providers)
    {
        return Arc::clone(lifecycles);
    }
    let lifecycles = Arc::new(CatalogLifecycles::from_providers(&providers));
    if let Ok(mut guard) = LIFECYCLES.write() {
        *guard = Some((providers, Arc::clone(&lifecycles)));
    }
    lifecycles
}

/// Deprecation warnings already logged, by Surface and model, so a busy
/// Surface logs one a day.
static WARNED: LazyLock<Mutex<HashMap<(String, String), Instant>>> = LazyLock::new(Default::default);
const WARN_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);

/// Whether a request to the resolved Surface `pipe` can dispatch to
/// `reference`, by the same rule the Surface save check applies
/// ([`dispatches`]). The request has already taken its route: an inline
/// routing target it chose is its provider, so routing rule targets are not
/// checked again.
fn request_dispatches(
    pipe: &PipeConfig,
    reference: &ModelReference,
) -> bool {
    reference.kind != ModelReferenceKind::RoutingTarget && dispatches(pipe, reference)
}

fn is_retired(
    lifecycle: &ModelLifecycle,
    now: DateTime<Utc>,
) -> bool {
    lifecycle.status == ModelStatus::Retired
        || lifecycle
            .retires_at
            .is_some_and(|retires_at| now >= retires_at)
}

/// The model `body` names, with the Surface's provider reference, when the
/// provider of `pipe` runs that model instead of its configured one: the
/// provider runs the model a request names, the Surface's `model` override
/// policy is not `gateway_wins`, and the name differs from the configured one.
fn requested_model(
    pipe: &PipeConfig,
    body: &Value,
) -> Option<(String, ModelReference)> {
    let PipeType::LLM { provider, .. } = &pipe.pipe_type else {
        return None;
    };
    let gateway_wins = pipe
        .override_policy
        .as_ref()
        .and_then(|policy| policy.model.as_ref())
        == Some(&OverridePolicy::GatewayWins);
    if gateway_wins || !provider.runs_requested_model() {
        return None;
    }
    let requested = body
        .get("model")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|model| !model.is_empty() && *model != provider.model_name().trim())?;
    dispatched_references(pipe)
        .into_iter()
        .find(|(_, reference)| reference.kind == ModelReferenceKind::Provider)
        .map(|(_, reference)| (requested.to_string(), reference))
}

/// The deprecated or retired models a request to the resolved Surface `pipe`
/// with body `body` can dispatch to, with whether each is retired at `now`.
fn request_lifecycles(
    pipe: &PipeConfig,
    body: Option<&Value>,
    lifecycles: &CatalogLifecycles,
    now: DateTime<Utc>,
) -> Vec<(LifecycleReference, bool)> {
    if lifecycles.is_empty() {
        return Vec::new();
    }
    let mut found: Vec<LifecycleReference> = affected_with(&scan(std::slice::from_ref(pipe)), lifecycles)
        .pipes
        .into_iter()
        .flat_map(|affected| affected.references)
        .filter(|reference| request_dispatches(pipe, &reference.reference))
        .collect();
    if let Some((model, reference)) = body.and_then(|body| requested_model(pipe, body))
        && let Some(lifecycle) = lifecycles.lookup(
            reference
                .provider_type
                .as_deref(),
            &model,
        )
    {
        found.push(LifecycleReference {
            config_url: config_url(&pipe.id, &reference),
            lifecycle: lifecycle.clone(),
            model,
            reference,
        });
    }
    found
        .into_iter()
        .map(|reference| {
            let retired = is_retired(&reference.lifecycle, now);
            (reference, retired)
        })
        .collect()
}

/// Refuse a request to the resolved Surface `pipe` once a model it dispatches
/// to has reached its retirement date, returning that model's reference. The
/// models checked include the one the request `body` names when the provider
/// runs it. A deprecated model it dispatches to is allowed and logged as a
/// warning. Agent Stream never switches the model itself.
pub(crate) fn check_request_models(
    pipe: &PipeConfig,
    body: Option<&Value>,
) -> Result<(), Box<LifecycleReference>> {
    let Some(catalog) = crate::llm_catalog::global_catalog() else {
        return Ok(());
    };
    let lifecycles = catalog_lifecycles(catalog.cached_providers());
    let found = request_lifecycles(pipe, body, &lifecycles, Utc::now());
    if let Some((retired, _)) = found
        .iter()
        .find(|(_, retired)| *retired)
    {
        warn!(
            "[PIPE:{}] Request refused: model '{}' was retired; choose another model for the Surface",
            pipe.id, retired.model
        );
        return Err(Box::new(retired.clone()));
    }
    for (reference, _) in &found {
        warn_deprecated(&pipe.id, reference);
    }
    Ok(())
}

fn warn_deprecated(
    pipe_id: &str,
    reference: &LifecycleReference,
) {
    let key = (pipe_id.to_string(), reference.model.clone());
    let Ok(mut warned) = WARNED.lock() else {
        return;
    };
    if warned
        .get(&key)
        .is_some_and(|at| at.elapsed() < WARN_INTERVAL)
    {
        return;
    }
    warned.insert(key, Instant::now());
    warn!(
        "[PIPE:{}] Surface uses deprecated model '{}', which retires on {}; replacement: {}",
        pipe_id,
        reference.model,
        retirement_date(&reference.lifecycle),
        reference
            .lifecycle
            .replacement
            .as_deref()
            .unwrap_or("none listed")
    );
}

fn retirement_date(lifecycle: &ModelLifecycle) -> String {
    lifecycle
        .retires_at
        .map(|at| {
            at.format("%Y-%m-%d")
                .to_string()
        })
        .unwrap_or_else(|| "an unspecified date".to_string())
}

/// The error a request gets once `retired` has reached its retirement date:
/// it asks for another model, without suggesting one, and links to the
/// configuration holding the model.
pub(crate) fn retired_model_message(retired: &LifecycleReference) -> String {
    format!(
        "Model '{}' was retired on {} and can no longer be used. Choose another model for the Surface at {}.",
        retired.model,
        retirement_date(&retired.lifecycle),
        retired.config_url
    )
}

/// `410 Gone` in the OpenAI error shape for a request refused by
/// [`check_request_models`].
pub(crate) fn retired_model_response(retired: &LifecycleReference) -> Response {
    (
        StatusCode::GONE,
        Json(json!({
            "error": {
                "message": retired_model_message(retired),
                "type": "invalid_request_error",
                "code": "model_retired",
                "model": retired.model,
                "replacement": retired.lifecycle.replacement,
                "config_url": retired.config_url,
            }
        })),
    )
        .into_response()
}

/// `GET /v1/pipes-model-lifecycle`: the Surfaces the caller may list that use
/// a deprecated or retired catalog model.
pub(crate) async fn get_model_lifecycle_usage(
    State(state): State<IdentityApiState>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
) -> Result<Json<ModelLifecycleUsage>, (StatusCode, &'static str)> {
    let pipe_store = state
        .pipe_store
        .as_ref()
        .ok_or((StatusCode::INTERNAL_SERVER_ERROR, "Pipe store not configured"))?;
    let pipes = visible_pipes(
        pipe_store.list().await,
        context
            .as_ref()
            .map(|Extension(context)| context),
        scope
            .as_ref()
            .map(|Extension(scope)| scope),
    );
    let providers = crate::llm_catalog::global_catalog()
        .map(|catalog| catalog.cached_providers())
        .unwrap_or_default();
    Ok(Json(affected_pipes(&scan(&pipes), &providers)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pipes::PipeConfig;
    use serde_json::json;

    const RETIRES_AT: &str = "2027-01-15T00:00:00Z";

    fn pipe_from(value: Value) -> PipeConfig {
        match serde_json::from_value(value) {
            Ok(pipe) => pipe,
            Err(e) => panic!("invalid pipe fixture: {e}"),
        }
    }

    fn llm_pipe(
        id: &str,
        tenant: Option<&str>,
        provider: &str,
        model: &str,
    ) -> PipeConfig {
        pipe_from(json!({
            "id": id,
            "name": format!("Surface {id}"),
            "tenant_id": tenant,
            "pipe_type": { "type": "llm", "provider": { "provider_type": provider, "model": model } },
            "created_at": "2026-01-01T00:00:00Z",
        }))
    }

    fn catalog() -> Vec<Value> {
        vec![
            json!({ "enum_value": "openai", "models": [
                { "name": "Old", "value": "gpt-old", "status": "deprecated", "deprecated_at": "2026-11-01T00:00:00Z", "retires_at": RETIRES_AT, "replacement": "gpt-new" },
                { "name": "Gone", "value": "gpt-gone", "status": "retired", "retires_at": RETIRES_AT },
                { "name": "New", "value": "gpt-new" },
                { "name": "Shared", "value": "embed-x", "status": "deprecated", "retires_at": RETIRES_AT },
            ] }),
            json!({ "enum_value": "anthropic", "models": [
                { "name": "Old", "value": "gpt-old" },
                { "name": "Shared", "value": "embed-x", "status": "deprecated", "retires_at": RETIRES_AT },
                { "name": "Split", "value": "split", "status": "retired", "retires_at": RETIRES_AT },
            ] }),
            json!({ "enum_value": "mistral", "models": [
                { "name": "Split", "value": "split", "status": "deprecated", "retires_at": RETIRES_AT },
            ] }),
        ]
    }

    fn affected(pipes: &[PipeConfig]) -> ModelLifecycleUsage {
        affected_pipes(&scan(pipes), &catalog())
    }

    #[test]
    fn test_deprecated_provider_model_lists_lifecycle_and_link() {
        let usage = affected(&[llm_pipe("p1", Some("tenant-a"), "openai", "gpt-old")]);

        assert_eq!(usage.pipes.len(), 1);
        let pipe = &usage.pipes[0];
        assert_eq!(
            (pipe.tenant_id.as_deref(), pipe.pipe_id.as_str(), pipe.pipe_name.as_str()),
            (Some("tenant-a"), "p1", "Surface p1")
        );
        assert_eq!(pipe.references.len(), 1);
        let reference = &pipe.references[0];
        assert_eq!(reference.model, "gpt-old");
        assert_eq!(reference.lifecycle.status, ModelStatus::Deprecated);
        assert_eq!(
            reference
                .lifecycle
                .replacement
                .as_deref(),
            Some("gpt-new")
        );
        assert_eq!(reference.config_url, "/llm/p1?model_ref=%2Fpipe_type%2Fprovider%2Fmodel");
    }

    #[test]
    fn test_active_models_and_other_providers_are_not_affected() {
        let usage = affected(&[
            llm_pipe("active", None, "openai", "gpt-new"),
            llm_pipe("same-value-other-provider", None, "anthropic", "gpt-old"),
            llm_pipe("unknown", None, "openai", "not-in-catalog"),
        ]);

        assert_eq!(usage, ModelLifecycleUsage::default());
    }

    #[test]
    fn test_provider_type_matches_regardless_of_case() {
        let lifecycles = CatalogLifecycles::from_providers(&[json!({ "enum_value": "OpenAI", "models": [
            { "name": "Gone", "value": "gpt-gone", "status": "retired", "retires_at": RETIRES_AT },
        ] })]);

        for provider in ["openai", "OpenAI", "OPENAI"] {
            assert_eq!(
                lifecycles
                    .lookup(Some(provider), "gpt-gone")
                    .map(|lifecycle| lifecycle.status),
                Some(ModelStatus::Retired),
                "{provider}"
            );
        }
        assert!(
            lifecycles
                .lookup(Some("anthropic"), "gpt-gone")
                .is_none()
        );
    }

    #[test]
    fn test_retired_model_is_affected() {
        let usage = affected(&[llm_pipe("p1", None, "openai", "gpt-gone")]);

        assert_eq!(
            usage.pipes[0].references[0]
                .lifecycle
                .status,
            ModelStatus::Retired
        );
    }

    #[test]
    fn test_reference_without_provider_matches_value_only_when_unambiguous() {
        let mut agreed = llm_pipe("agreed", None, "openai", "gpt-new");
        agreed.cache = Some(
            match serde_json::from_value(json!({
                "enabled": true,
                "mode": "semantic",
                "embedder": { "endpoint_url": "https://api.openai.com/v1/embeddings", "model": "embed-x" },
            })) {
                Ok(cache) => cache,
                Err(e) => panic!("cache fixture: {e}"),
            },
        );
        let mut split = agreed.clone();
        split.id = "split".to_string();
        if let Some(embedder) = split
            .cache
            .as_mut()
            .and_then(|cache| cache.embedder.as_mut())
        {
            embedder.model = "split".to_string();
        }

        let usage = affected(&[agreed, split]);

        let ids: Vec<&str> = usage
            .pipes
            .iter()
            .map(|pipe| pipe.pipe_id.as_str())
            .collect();
        assert_eq!(ids, vec!["agreed"]);
        assert_eq!(
            usage.pipes[0].references[0]
                .reference
                .path,
            "/cache/embedder/model"
        );
    }

    #[test]
    fn test_one_entry_per_pipe_with_every_affected_reference() {
        let mut pipe = llm_pipe("p1", None, "openai", "gpt-old");
        pipe.judge = Some(
            match serde_json::from_value(json!({
                "enabled": true,
                "llm": { "provider_type": "openai", "model": "gpt-gone", "endpoint_url": "https://api.openai.com/v1/chat/completions" },
            })) {
                Ok(judge) => judge,
                Err(e) => panic!("judge fixture: {e}"),
            },
        );

        let usage = affected(&[pipe]);

        assert_eq!(usage.pipes.len(), 1);
        let paths: Vec<&str> = usage.pipes[0]
            .references
            .iter()
            .map(|r| r.reference.path.as_str())
            .collect();
        assert_eq!(paths, vec!["/judge/llm/model", "/pipe_type/provider/model"]);
    }

    #[test]
    fn test_ide_catalog_member_links_to_ide_editor() {
        let ide = pipe_from(json!({
            "id": "ide",
            "name": "IDE",
            "pipe_type": { "type": "ide_catalog", "config": { "members": [{ "pipe_id": "llm-a" }] } },
            "created_at": "2026-01-01T00:00:00Z",
        }));

        let usage = affected(&[llm_pipe("llm-a", None, "openai", "gpt-old"), ide]);

        let ide_urls: Vec<&str> = usage
            .pipes
            .iter()
            .filter(|pipe| pipe.pipe_id == "ide")
            .flat_map(|pipe| &pipe.references)
            .map(|r| r.config_url.as_str())
            .collect();
        assert_eq!(ide_urls, vec!["/ide/ide"]);
    }

    #[test]
    fn test_reference_serializes_flat() {
        let usage = affected(&[llm_pipe("p1", None, "openai", "gpt-old")]);

        let value = match serde_json::to_value(&usage.pipes[0].references[0]) {
            Ok(value) => value,
            Err(e) => panic!("serialize: {e}"),
        };
        assert_eq!(
            value,
            json!({
                "model": "gpt-old",
                "kind": "provider",
                "path": "/pipe_type/provider/model",
                "provider_type": "openai",
                "status": "deprecated",
                "deprecated_at": "2026-11-01T00:00:00Z",
                "retires_at": RETIRES_AT,
                "replacement": "gpt-new",
                "config_url": "/llm/p1?model_ref=%2Fpipe_type%2Fprovider%2Fmodel",
            })
        );
    }

    fn at(text: &str) -> DateTime<Utc> {
        match text.parse() {
            Ok(at) => at,
            Err(e) => panic!("timestamp fixture: {e}"),
        }
    }

    fn request_models(
        pipe: &PipeConfig,
        now: &str,
    ) -> Vec<(String, bool)> {
        body_request_models(pipe, None, now)
    }

    fn body_request_models(
        pipe: &PipeConfig,
        body: Option<&Value>,
        now: &str,
    ) -> Vec<(String, bool)> {
        request_lifecycles(pipe, body, &CatalogLifecycles::from_providers(&catalog()), at(now))
            .into_iter()
            .map(|(reference, retired)| (reference.model, retired))
            .collect()
    }

    fn with_model_policy(
        mut pipe: PipeConfig,
        policy: &str,
    ) -> PipeConfig {
        pipe.override_policy = Some(match serde_json::from_value(json!({ "model": policy })) {
            Ok(policy) => policy,
            Err(e) => panic!("override policy fixture: {e}"),
        });
        pipe
    }

    #[test]
    fn test_request_refuses_retired_model_named_in_body() {
        let pipe = llm_pipe("p1", None, "openai", "gpt-new");
        let body = json!({ "model": "gpt-gone" });

        assert_eq!(
            body_request_models(&pipe, Some(&body), "2026-12-01T00:00:00Z"),
            vec![("gpt-gone".to_string(), true)]
        );
        assert_eq!(
            body_request_models(&with_model_policy(pipe, "client_wins"), Some(&body), "2026-12-01T00:00:00Z"),
            vec![("gpt-gone".to_string(), true)]
        );
    }

    #[test]
    fn test_request_body_model_reference_points_at_the_provider() {
        let pipe = llm_pipe("p1", None, "openai", "gpt-new");
        let body = json!({ "model": "gpt-old" });

        let found = request_lifecycles(
            &pipe,
            Some(&body),
            &CatalogLifecycles::from_providers(&catalog()),
            at("2026-12-01T00:00:00Z"),
        );

        assert_eq!(found.len(), 1);
        let (reference, retired) = &found[0];
        assert!(!retired);
        assert_eq!(reference.model, "gpt-old");
        assert_eq!(reference.reference.kind, ModelReferenceKind::Provider);
        assert_eq!(reference.config_url, "/llm/p1?model_ref=%2Fpipe_type%2Fprovider%2Fmodel");
    }

    #[test]
    fn test_request_body_model_is_ignored_when_the_provider_does_not_run_it() {
        let pipe = llm_pipe("p1", None, "openai", "gpt-new");
        let retired = json!({ "model": "gpt-gone" });

        assert!(
            body_request_models(&with_model_policy(pipe.clone(), "gateway_wins"), Some(&retired), RETIRES_AT)
                .is_empty()
        );
        assert!(body_request_models(&pipe, Some(&json!({ "model": "gpt-new" })), RETIRES_AT).is_empty());
        assert!(body_request_models(&pipe, Some(&json!({ "model": "" })), RETIRES_AT).is_empty());
        assert!(body_request_models(&pipe, Some(&json!({})), RETIRES_AT).is_empty());
    }

    fn target(model: &str) -> Value {
        json!({ "provider_type": "openai", "model": model, "endpoint_url": "https://api.openai.com/v1/chat/completions" })
    }

    #[test]
    fn test_request_deprecated_model_is_allowed_until_its_retirement_date() {
        let pipe = llm_pipe("p1", None, "openai", "gpt-old");

        assert_eq!(request_models(&pipe, "2027-01-14T23:59:59Z"), vec![("gpt-old".to_string(), false)]);
        assert_eq!(request_models(&pipe, RETIRES_AT), vec![("gpt-old".to_string(), true)]);
    }

    #[test]
    fn test_request_retired_status_is_refused_before_its_date_and_active_model_passes() {
        assert_eq!(
            request_models(&llm_pipe("p1", None, "openai", "gpt-gone"), "2026-12-01T00:00:00Z"),
            vec![("gpt-gone".to_string(), true)]
        );
        assert!(request_models(&llm_pipe("p1", None, "openai", "gpt-new"), "2028-01-01T00:00:00Z").is_empty());
    }

    #[test]
    fn test_request_ignores_targets_it_cannot_dispatch_to() {
        let mut pipe = llm_pipe("p1", None, "openai", "gpt-new");
        pipe.judge = Some(match serde_json::from_value(json!({ "enabled": false, "llm": target("gpt-gone") })) {
            Ok(judge) => judge,
            Err(e) => panic!("judge fixture: {e}"),
        });
        pipe.routing_rules = match serde_json::from_value(json!([
            { "match": { "kind": "header", "name": "x-tier", "equals": "old" }, "target": { "llm": target("gpt-gone") } },
        ])) {
            Ok(rules) => rules,
            Err(e) => panic!("routing fixture: {e}"),
        };
        assert!(request_models(&pipe, RETIRES_AT).is_empty());

        if let Some(judge) = pipe.judge.as_mut() {
            judge.enabled = true;
        }
        assert_eq!(request_models(&pipe, RETIRES_AT), vec![("gpt-gone".to_string(), true)]);
    }

    #[test]
    fn test_request_counts_switched_off_failover_targets() {
        let mut pipe = llm_pipe("p1", None, "openai", "gpt-new");
        pipe.failover = Some(
            match serde_json::from_value(json!({ "enabled": false, "targets": [{ "llm": target("gpt-gone") }] })) {
                Ok(failover) => failover,
                Err(e) => panic!("failover fixture: {e}"),
            },
        );

        assert_eq!(request_models(&pipe, RETIRES_AT), vec![("gpt-gone".to_string(), true)]);
    }

    fn guarded_pipe(
        guard_enabled: bool,
        detector_enabled: bool,
        external_enabled: bool,
        cache: Value,
    ) -> PipeConfig {
        pipe_from(json!({
            "id": "p1",
            "name": "Surface p1",
            "pipe_type": { "type": "llm", "provider": { "provider_type": "openai", "model": "gpt-new" } },
            "prompt_guard": {
                "enabled": guard_enabled,
                "llm_pii": [{ "enabled": detector_enabled, "provider_type": "openai", "endpoint_url": "https://api.openai.com/v1/chat/completions", "model": "gpt-gone" }],
                "external": { "enabled": external_enabled, "endpoint_url": "https://guard.example/check", "model": "gpt-gone" },
            },
            "cache": cache,
            "created_at": "2026-01-01T00:00:00Z",
        }))
    }

    fn cache(
        enabled: bool,
        mode: &str,
        model: &str,
    ) -> Value {
        json!({
            "enabled": enabled,
            "mode": mode,
            "embedder": { "endpoint_url": "https://api.openai.com/v1/embeddings", "model": model },
        })
    }

    fn request_paths(pipe: &PipeConfig) -> Vec<String> {
        request_lifecycles(pipe, None, &CatalogLifecycles::from_providers(&catalog()), at(RETIRES_AT))
            .into_iter()
            .map(|(reference, _)| reference.reference.path)
            .collect()
    }

    #[test]
    fn test_request_ignores_switched_off_guards() {
        let off = cache(false, "semantic", "embed-x");

        assert!(request_paths(&guarded_pipe(false, true, true, off.clone())).is_empty());
        assert!(request_paths(&guarded_pipe(true, false, false, off.clone())).is_empty());
        assert_eq!(
            request_paths(&guarded_pipe(true, true, false, off.clone())),
            vec!["/prompt_guard/llm_pii/0/model".to_string()]
        );
        assert_eq!(
            request_paths(&guarded_pipe(true, false, true, off)),
            vec!["/prompt_guard/external/model".to_string()]
        );
    }

    #[test]
    fn test_request_counts_cache_embedder_only_when_semantic_cache_is_on() {
        assert!(request_paths(&guarded_pipe(false, false, false, cache(false, "semantic", "embed-x"))).is_empty());
        assert!(request_paths(&guarded_pipe(false, false, false, cache(true, "exact", "embed-x"))).is_empty());
        assert_eq!(
            request_paths(&guarded_pipe(false, false, false, cache(true, "semantic", "embed-x"))),
            vec!["/cache/embedder/model".to_string()]
        );
    }

    #[test]
    fn test_reference_without_provider_ignores_value_active_on_another_provider() {
        let mut pipe = llm_pipe("p1", None, "openai", "gpt-new");
        pipe.cache = match serde_json::from_value(cache(true, "semantic", "gpt-old")) {
            Ok(cache) => Some(cache),
            Err(e) => panic!("cache fixture: {e}"),
        };

        assert_eq!(affected(std::slice::from_ref(&pipe)), ModelLifecycleUsage::default());
        assert!(request_paths(&pipe).is_empty());
    }

    #[test]
    fn test_retired_model_message_asks_for_another_model_with_link() {
        let usage = affected(&[llm_pipe("p1", None, "openai", "gpt-old")]);
        let reference = &usage.pipes[0].references[0];

        let message = retired_model_message(reference);

        assert_eq!(
            message,
            "Model 'gpt-old' was retired on 2027-01-15 and can no longer be used. Choose another model for the Surface at /llm/p1?model_ref=%2Fpipe_type%2Fprovider%2Fmodel."
        );
        assert_eq!(
            reference
                .lifecycle
                .replacement
                .as_deref(),
            Some("gpt-new")
        );
        assert!(!message.contains("gpt-new"));
    }
}
