//! Model usage scan: which Surfaces reference which models, grouped by tenant.
//!
//! Computed on demand from the stored Surface configs; nothing is persisted.

use std::collections::{BTreeMap, HashMap};

use axum::{
    Extension, Json,
    extract::{Query, State},
    http::StatusCode,
};
use serde::{Deserialize, Serialize};
use tracing::info;

use crate::auth_manager::pat::PatResourceScope;
use crate::identity::state::IdentityApiState;
use crate::pipes::catalog::IdeCatalogConfig;
use crate::pipes::config::{CacheConfig, CacheMode};
use crate::pipes::judge_jury::{DeciderStrategy, JudgeConfig, JuryConfig, LLMTarget, MirrorMode};
use crate::pipes::prompt_guard::PromptGuardConfig;
use crate::pipes::types::llm::LLMProvider;
use crate::pipes::{FileSystemPipeStore, PipeConfig, PipeType};
use crate::tenancy::{PatTenantContext, ResourceKind, can_access, scope_allows_resource};

const MAX_MODEL_QUERY_LEN: usize = 512;

/// Where in a Surface config a model is referenced.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ModelReferenceKind {
    Provider,
    IdeCatalogMember,
    RoutingTarget,
    PromptGuardPii,
    PromptGuardExternal,
    Judge,
    CacheEmbedder,
    Juror,
    DeciderRouter,
    DeciderCandidate,
    DeciderMerger,
    FailoverTarget,
    LoadBalancingTarget,
}

/// One model reference inside one Surface config.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct ModelReference {
    pub kind: ModelReferenceKind,
    /// JSON Pointer into the stored Surface config: the model field, or the
    /// Catalogue member entry for [`ModelReferenceKind::IdeCatalogMember`].
    pub path: String,
    /// Alias of the Variant whose overrides hold the reference; `None` for the base.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variant: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_type: Option<String>,
    /// Client-facing model id the Catalogue member publishes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_model_id: Option<String>,
}

impl ModelReference {
    /// Position of a base reference in its list (PII detector, juror,
    /// candidate, target or routing rule); `None` for a single-valued field.
    pub(crate) fn index(&self) -> Option<usize> {
        self.path
            .split('/')
            .find_map(|segment| segment.parse().ok())
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct PipeModelUsage {
    pub pipe_id: String,
    pub pipe_name: String,
    pub references: Vec<ModelReference>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct ModelUsage {
    pub model: String,
    pub pipes: Vec<PipeModelUsage>,
}

/// Model usage of one tenant; `tenant_id` is `None` for appliance-wide Surfaces.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct ProjectModelUsage {
    pub tenant_id: Option<String>,
    pub models: Vec<ModelUsage>,
}

/// Model usage grouped tenant → model → Surface, each level sorted.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct ModelUsageIndex {
    pub projects: Vec<ProjectModelUsage>,
}

/// One Surface that uses a looked-up model, with its tenant.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct ModelPipeUsage {
    pub tenant_id: Option<String>,
    pub pipe_id: String,
    pub pipe_name: String,
    pub references: Vec<ModelReference>,
}

impl ModelUsageIndex {
    /// Every Surface, in every tenant, that references `model` (exact match).
    pub fn find_model(
        &self,
        model: &str,
    ) -> Vec<ModelPipeUsage> {
        self.projects
            .iter()
            .flat_map(|project| {
                project
                    .models
                    .iter()
                    .filter(|usage| usage.model == model)
                    .flat_map(|usage| &usage.pipes)
                    .map(|pipe| ModelPipeUsage {
                        tenant_id: project.tenant_id.clone(),
                        pipe_id: pipe.pipe_id.clone(),
                        pipe_name: pipe.pipe_name.clone(),
                        references: pipe.references.clone(),
                    })
            })
            .collect()
    }

    fn reference_count(&self) -> usize {
        self.projects
            .iter()
            .flat_map(|project| &project.models)
            .flat_map(|usage| &usage.pipes)
            .map(|pipe| pipe.references.len())
            .sum()
    }
}

/// Index every model reference in `pipes`. Deleted Surfaces are skipped; a
/// Catalogue member resolves only against Surfaces in `pipes`.
pub fn scan(pipes: &[PipeConfig]) -> ModelUsageIndex {
    let live: Vec<&PipeConfig> = pipes
        .iter()
        .filter(|pipe| !pipe.status.is_deleted())
        .collect();
    let by_id: HashMap<&str, &PipeConfig> = live
        .iter()
        .map(|pipe| (pipe.id.as_str(), *pipe))
        .collect();

    let mut grouped: BTreeMap<Option<String>, BTreeMap<String, BTreeMap<String, PipeModelUsage>>> = BTreeMap::new();
    for pipe in &live {
        for (model, reference) in pipe_references(pipe, &by_id) {
            grouped
                .entry(pipe.tenant_id.clone())
                .or_default()
                .entry(model)
                .or_default()
                .entry(pipe.id.clone())
                .or_insert_with(|| PipeModelUsage {
                    pipe_id: pipe.id.clone(),
                    pipe_name: pipe.name.clone(),
                    references: Vec::new(),
                })
                .references
                .push(reference);
        }
    }

    ModelUsageIndex {
        projects: grouped
            .into_iter()
            .map(|(tenant_id, models)| ProjectModelUsage {
                tenant_id,
                models: models
                    .into_iter()
                    .map(|(model, pipes)| ModelUsage {
                        model,
                        pipes: pipes.into_values().collect(),
                    })
                    .collect(),
            })
            .collect(),
    }
}

/// Whether the Surface `pipe` can dispatch to `reference`, one of its own
/// references. A Variant override never counts: a Variant is checked on its
/// resolved config. An inline routing target counts while routing is on. A
/// switched-off Judge, Prompt Guard, PII detector or external guardrail
/// dispatches nothing, and neither does a cache embedder unless the cache is
/// on in semantic mode. Failover and load-balancing targets count even when
/// switched off, since per-request routing can still select them.
pub(crate) fn dispatches(
    pipe: &PipeConfig,
    reference: &ModelReference,
) -> bool {
    if reference.variant.is_some() {
        return false;
    }
    match reference.kind {
        ModelReferenceKind::RoutingTarget => pipe.routing_enabled,
        ModelReferenceKind::Judge => pipe
            .judge
            .as_ref()
            .is_some_and(|judge| judge.enabled),
        ModelReferenceKind::PromptGuardPii => pipe
            .prompt_guard
            .as_ref()
            .filter(|guard| guard.enabled)
            .and_then(|guard| {
                guard
                    .llm_pii
                    .get(reference.index()?)
            })
            .is_some_and(|detector| detector.enabled),
        ModelReferenceKind::PromptGuardExternal => pipe
            .prompt_guard
            .as_ref()
            .filter(|guard| guard.enabled)
            .and_then(|guard| guard.external.as_ref())
            .is_some_and(|external| external.enabled),
        ModelReferenceKind::CacheEmbedder => pipe
            .cache
            .as_ref()
            .is_some_and(|cache| cache.enabled && cache.mode == CacheMode::Semantic),
        _ => true,
    }
}

/// Every model the Surface `pipe` can dispatch to, by [`dispatches`].
pub(crate) fn dispatched_references(pipe: &PipeConfig) -> Vec<(String, ModelReference)> {
    pipe_references(pipe, &HashMap::new())
        .into_iter()
        .filter(|(_, reference)| dispatches(pipe, reference))
        .collect()
}

/// Scan every stored Surface after a new model catalog version is published,
/// log a summary, and return the index.
pub async fn scan_after_catalog_publish(
    pipe_store: &FileSystemPipeStore,
    catalog_version: &str,
) -> ModelUsageIndex {
    let index = scan(&pipe_store.list().await);
    info!(
        catalog_version = %catalog_version,
        projects = index.projects.len(),
        references = index.reference_count(),
        "Scanned Surface model usage after model catalog publish"
    );
    index
}

#[derive(Deserialize, Debug)]
pub struct ModelUsageQuery {
    pub model: Option<String>,
}

#[derive(Serialize, Debug)]
#[serde(untagged)]
pub enum ModelUsageResponse {
    Index(ModelUsageIndex),
    Model { model: String, pipes: Vec<ModelPipeUsage> },
}

/// `GET /v1/pipes-model-usage[?model=<id>]`: the model usage index of the
/// Surfaces the caller may list, or only the Surfaces using `model`.
pub async fn get_model_usage(
    State(state): State<IdentityApiState>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
    Query(query): Query<ModelUsageQuery>,
) -> Result<Json<ModelUsageResponse>, (StatusCode, &'static str)> {
    let model = match query.model {
        Some(model) if model.trim().is_empty() || model.len() > MAX_MODEL_QUERY_LEN => {
            return Err((StatusCode::BAD_REQUEST, "model must be 1 to 512 characters"));
        }
        other => other,
    };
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
    let index = scan(&pipes);
    Ok(Json(match model {
        None => ModelUsageResponse::Index(index),
        Some(model) => ModelUsageResponse::Model {
            pipes: index.find_model(&model),
            model,
        },
    }))
}

pub(crate) fn visible_pipes(
    pipes: Vec<PipeConfig>,
    context: Option<&PatTenantContext>,
    scope: Option<&PatResourceScope>,
) -> Vec<PipeConfig> {
    pipes
        .into_iter()
        .filter(|pipe| {
            can_access(pipe.tenant_id.as_deref(), context)
                && scope_allows_resource(scope, context, ResourceKind::Pipes, &pipe.id)
        })
        .collect()
}

struct Location<'a> {
    prefix: String,
    variant: Option<&'a str>,
}

impl Location<'_> {
    fn reference(
        &self,
        kind: ModelReferenceKind,
        path: &str,
        provider_type: Option<&str>,
    ) -> ModelReference {
        ModelReference {
            kind,
            path: format!("{}{path}", self.prefix),
            variant: self
                .variant
                .map(str::to_string),
            provider_type: provider_type
                .filter(|p| !p.is_empty())
                .map(str::to_string),
            member_model_id: None,
        }
    }
}

type Found = Vec<(String, ModelReference)>;

fn push(
    found: &mut Found,
    model: &str,
    reference: ModelReference,
) {
    let model = model.trim();
    if !model.is_empty() {
        found.push((model.to_string(), reference));
    }
}

fn pipe_references(
    pipe: &PipeConfig,
    by_id: &HashMap<&str, &PipeConfig>,
) -> Found {
    let mut found = Found::new();
    let base = Location {
        prefix: String::new(),
        variant: None,
    };
    collect_pipe_type(&mut found, &base, &pipe.pipe_type, by_id);
    collect_guards(
        &mut found,
        &base,
        pipe.prompt_guard.as_ref(),
        pipe.judge.as_ref(),
        pipe.jury.as_ref(),
        pipe.cache.as_ref(),
    );
    collect_dispatch_targets(&mut found, &base, pipe);

    for (index, rule) in pipe
        .routing_rules
        .iter()
        .enumerate()
    {
        if rule
            .target
            .variant_alias()
            .is_some()
        {
            continue;
        }
        if let Some(llm) = &rule.target.llm {
            let path = format!("/routing_rules/{index}/target/llm/model");
            push_target(&mut found, &base, ModelReferenceKind::RoutingTarget, &path, llm);
        }
    }

    for (index, variant) in pipe
        .variants
        .iter()
        .enumerate()
    {
        let location = Location {
            prefix: format!("/variants/{index}/overrides"),
            variant: Some(&variant.alias),
        };
        let overrides = &variant.overrides;
        if let Some(pipe_type) = &overrides.pipe_type {
            collect_pipe_type(&mut found, &location, pipe_type, by_id);
        }
        collect_guards(
            &mut found,
            &location,
            overrides
                .prompt_guard
                .as_ref(),
            overrides.judge.as_ref(),
            overrides.jury.as_ref(),
            overrides.cache.as_ref(),
        );
    }
    found
}

fn collect_dispatch_targets(
    found: &mut Found,
    location: &Location,
    pipe: &PipeConfig,
) {
    if let Some(decider) = pipe
        .decider
        .as_ref()
        .filter(|decider| decider.enabled)
    {
        if decider.strategy == DeciderStrategy::Route
            && let Some(router) = &decider.llm
        {
            push_target(found, location, ModelReferenceKind::DeciderRouter, "/decider/llm/model", router);
        }
        for (index, candidate) in decider
            .candidates
            .iter()
            .enumerate()
        {
            let path = format!("/decider/candidates/{index}/llm/model");
            push_target(found, location, ModelReferenceKind::DeciderCandidate, &path, &candidate.llm);
        }
        if decider.strategy == DeciderStrategy::Mirror
            && decider.mirror.mode == MirrorMode::Merge
            && let Some(merger) = &decider.mirror.merger
        {
            push_target(found, location, ModelReferenceKind::DeciderMerger, "/decider/mirror/merger/model", merger);
        }
    }
    for (index, target) in pipe
        .failover
        .iter()
        .flat_map(|failover| failover.targets.iter())
        .enumerate()
    {
        let path = format!("/failover/targets/{index}/llm/model");
        push_target(found, location, ModelReferenceKind::FailoverTarget, &path, &target.llm);
    }
    for (index, target) in pipe
        .load_balancing
        .iter()
        .flat_map(|lb| lb.targets.iter())
        .enumerate()
    {
        let path = format!("/load_balancing/targets/{index}/llm/model");
        push_target(found, location, ModelReferenceKind::LoadBalancingTarget, &path, &target.llm);
    }
}

fn collect_pipe_type(
    found: &mut Found,
    location: &Location,
    pipe_type: &PipeType,
    by_id: &HashMap<&str, &PipeConfig>,
) {
    match pipe_type {
        PipeType::LLM { provider, .. } => {
            let path = format!("/pipe_type/provider/{}", provider_model_field(provider));
            let reference = location.reference(ModelReferenceKind::Provider, &path, Some(provider.provider_type()));
            push(found, provider.model_name(), reference);
        }
        PipeType::IDECatalog { config } => collect_catalogue_members(found, location, config, by_id),
        PipeType::Webhook { .. } => {}
    }
}

fn collect_catalogue_members(
    found: &mut Found,
    location: &Location,
    config: &IdeCatalogConfig,
    by_id: &HashMap<&str, &PipeConfig>,
) {
    for (index, member) in config
        .members
        .iter()
        .enumerate()
    {
        let Some(resolved) = by_id
            .get(member.pipe_id.as_str())
            .and_then(|target| {
                target
                    .resolve_variant(
                        member
                            .variant_alias
                            .as_deref(),
                    )
                    .ok()
            })
        else {
            continue;
        };
        if let PipeType::LLM { provider, .. } = &resolved.pipe_type {
            let path = format!("/pipe_type/config/members/{index}");
            let mut reference =
                location.reference(ModelReferenceKind::IdeCatalogMember, &path, Some(provider.provider_type()));
            reference.member_model_id = Some(member.model_id());
            push(found, provider.model_name(), reference);
        }
    }
}

fn collect_guards(
    found: &mut Found,
    location: &Location,
    prompt_guard: Option<&PromptGuardConfig>,
    judge: Option<&JudgeConfig>,
    jury: Option<&JuryConfig>,
    cache: Option<&CacheConfig>,
) {
    if let Some(guard) = prompt_guard {
        for (index, detector) in guard
            .llm_pii
            .iter()
            .enumerate()
        {
            let path = format!("/prompt_guard/llm_pii/{index}/model");
            let reference =
                location.reference(ModelReferenceKind::PromptGuardPii, &path, Some(&detector.provider_type));
            push(found, &detector.model, reference);
        }
        if let Some(model) = guard
            .external
            .as_ref()
            .and_then(|external| external.model.as_deref())
        {
            let reference =
                location.reference(ModelReferenceKind::PromptGuardExternal, "/prompt_guard/external/model", None);
            push(found, model, reference);
        }
    }
    if let Some(judge) = judge {
        push_target(found, location, ModelReferenceKind::Judge, "/judge/llm/model", &judge.llm);
    }
    for (index, juror) in jury
        .filter(|jury| jury.enabled)
        .iter()
        .flat_map(|jury| jury.jurors.iter())
        .enumerate()
        .filter(|(_, juror)| juror.enabled)
    {
        let path = format!("/jury/jurors/{index}/llm/model");
        push_target(found, location, ModelReferenceKind::Juror, &path, &juror.llm);
    }
    if let Some(embedder) = cache.and_then(|cache| cache.embedder.as_ref()) {
        let reference = location.reference(ModelReferenceKind::CacheEmbedder, "/cache/embedder/model", None);
        push(found, &embedder.model, reference);
    }
}

fn push_target(
    found: &mut Found,
    location: &Location,
    kind: ModelReferenceKind,
    path: &str,
    target: &LLMTarget,
) {
    let reference = location.reference(kind, path, Some(&target.provider_type));
    push(found, &target.model, reference);
}

fn provider_model_field(provider: &LLMProvider) -> &'static str {
    match provider {
        LLMProvider::AzureOpenAI { .. } => "deployment_name",
        LLMProvider::Custom { .. } => "name",
        _ => "model",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn llm_pipe(
        id: &str,
        tenant: Option<&str>,
        model: &str,
    ) -> PipeConfig {
        pipe_from(json!({
            "id": id,
            "name": format!("Surface {id}"),
            "tenant_id": tenant,
            "pipe_type": { "type": "llm", "provider": { "provider_type": "openai", "model": model } },
            "created_at": "2026-01-01T00:00:00Z",
        }))
    }

    fn pipe_from(value: Value) -> PipeConfig {
        match serde_json::from_value(value) {
            Ok(pipe) => pipe,
            Err(e) => panic!("invalid pipe fixture: {e}"),
        }
    }

    fn from<T: serde::de::DeserializeOwned>(value: Value) -> T {
        match serde_json::from_value(value) {
            Ok(parsed) => parsed,
            Err(e) => panic!("invalid fixture: {e}"),
        }
    }

    fn target(model: &str) -> Value {
        json!({
            "provider_type": "openai",
            "model": model,
            "endpoint_url": "https://api.openai.com/v1/chat/completions",
        })
    }

    fn reference(
        kind: ModelReferenceKind,
        path: &str,
        provider_type: Option<&str>,
    ) -> ModelReference {
        ModelReference {
            kind,
            path: path.to_string(),
            variant: None,
            provider_type: provider_type.map(str::to_string),
            member_model_id: None,
        }
    }

    fn references_to(
        index: &ModelUsageIndex,
        model: &str,
    ) -> Vec<(String, ModelReference)> {
        index
            .find_model(model)
            .into_iter()
            .flat_map(|usage| {
                usage
                    .references
                    .into_iter()
                    .map(move |r| (usage.pipe_id.clone(), r))
            })
            .collect()
    }

    #[test]
    fn test_scan_provider_model_grouped_by_tenant() {
        let index = scan(&[llm_pipe("p1", Some("tenant-a"), "gpt-4o")]);

        assert_eq!(
            index,
            ModelUsageIndex {
                projects: vec![ProjectModelUsage {
                    tenant_id: Some("tenant-a".to_string()),
                    models: vec![ModelUsage {
                        model: "gpt-4o".to_string(),
                        pipes: vec![PipeModelUsage {
                            pipe_id: "p1".to_string(),
                            pipe_name: "Surface p1".to_string(),
                            references: vec![reference(
                                ModelReferenceKind::Provider,
                                "/pipe_type/provider/model",
                                Some("openai")
                            )],
                        }],
                    }],
                }],
            }
        );
    }

    #[test]
    fn test_scan_azure_provider_points_at_deployment_name() {
        let pipe = pipe_from(json!({
            "id": "az",
            "name": "Azure",
            "pipe_type": { "type": "llm", "provider": {
                "provider_type": "azure",
                "deployment_name": "gpt-4o-prod",
                "endpoint": "https://example.openai.azure.com",
                "api_version": "2024-06-01",
            } },
            "created_at": "2026-01-01T00:00:00Z",
        }));

        let refs = references_to(&scan(&[pipe]), "gpt-4o-prod");

        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0].1.path, "/pipe_type/provider/deployment_name");
    }

    #[test]
    fn test_scan_ide_catalog_members_resolve_member_model() {
        let mut member_pipe = llm_pipe("llm-a", None, "gpt-4o");
        member_pipe.variants = from(json!([{
            "id": "v1",
            "alias": "cheap",
            "name": "Cheap",
            "overrides": { "pipe_type": { "type": "llm", "provider": { "provider_type": "openai", "model": "gpt-4o-mini" } } },
        }]));
        let ide = pipe_from(json!({
            "id": "ide",
            "name": "IDE",
            "pipe_type": { "type": "ide_catalog", "config": { "members": [
                { "pipe_id": "llm-a" },
                { "pipe_id": "llm-a", "variant_alias": "cheap", "mnemonic": "fast" },
                { "pipe_id": "missing" },
            ] } },
            "created_at": "2026-01-01T00:00:00Z",
        }));

        let index = scan(&[member_pipe, ide]);

        let base_member = references_to(&index, "gpt-4o")
            .into_iter()
            .find(|(pipe_id, _)| pipe_id == "ide");
        assert_eq!(
            base_member,
            Some((
                "ide".to_string(),
                ModelReference {
                    member_model_id: Some("llm-a".to_string()),
                    ..reference(ModelReferenceKind::IdeCatalogMember, "/pipe_type/config/members/0", Some("openai"))
                }
            ))
        );
        let variant_member = references_to(&index, "gpt-4o-mini")
            .into_iter()
            .find(|(pipe_id, _)| pipe_id == "ide")
            .map(|(_, r)| r);
        assert_eq!(
            variant_member,
            Some(ModelReference {
                member_model_id: Some("fast".to_string()),
                ..reference(ModelReferenceKind::IdeCatalogMember, "/pipe_type/config/members/1", Some("openai"))
            })
        );
        let ide_reference_count = index
            .projects
            .iter()
            .flat_map(|p| &p.models)
            .flat_map(|m| &m.pipes)
            .filter(|p| p.pipe_id == "ide")
            .map(|p| p.references.len())
            .sum::<usize>();
        assert_eq!(ide_reference_count, 2, "an unresolvable member adds no reference");
    }

    #[test]
    fn test_scan_routing_inline_target_only_when_no_variant() {
        let mut pipe = llm_pipe("p1", None, "gpt-4o");
        pipe.routing_rules = from(json!([
            { "match": { "kind": "header", "name": "x-tier", "equals": "fast" }, "target": { "llm": target("llama-fast") } },
            { "match": { "kind": "header", "name": "x-tier", "equals": "slow" }, "target": { "variant": "slow", "llm": target("shadowed") } },
        ]));

        let index = scan(&[pipe]);

        assert_eq!(
            references_to(&index, "llama-fast"),
            vec![(
                "p1".to_string(),
                reference(ModelReferenceKind::RoutingTarget, "/routing_rules/0/target/llm/model", Some("openai"))
            )]
        );
        assert!(references_to(&index, "shadowed").is_empty());
    }

    #[test]
    fn test_scan_prompt_guard_models() {
        let mut pipe = llm_pipe("p1", None, "gpt-4o");
        pipe.prompt_guard = Some(from(json!({
            "llm_pii": [
                { "provider_type": "ollama", "endpoint_url": "http://pii.local/v1/chat/completions", "model": "pii-a" },
                { "endpoint_url": "https://pii.example/v1/chat/completions", "model": "pii-b" },
            ],
            "external": { "endpoint_url": "https://guard.example/check", "model": "guard-model" },
        })));

        let index = scan(&[pipe]);

        assert_eq!(
            references_to(&index, "pii-a"),
            vec![(
                "p1".to_string(),
                reference(ModelReferenceKind::PromptGuardPii, "/prompt_guard/llm_pii/0/model", Some("ollama"))
            )]
        );
        assert_eq!(
            references_to(&index, "pii-b"),
            vec![(
                "p1".to_string(),
                reference(ModelReferenceKind::PromptGuardPii, "/prompt_guard/llm_pii/1/model", None)
            )]
        );
        assert_eq!(
            references_to(&index, "guard-model"),
            vec![(
                "p1".to_string(),
                reference(ModelReferenceKind::PromptGuardExternal, "/prompt_guard/external/model", None)
            )]
        );
    }

    #[test]
    fn test_scan_judge_model() {
        let mut pipe = llm_pipe("p1", None, "gpt-4o");
        pipe.judge = Some(from(json!({ "enabled": true, "llm": target("judge-mini") })));

        assert_eq!(
            references_to(&scan(&[pipe]), "judge-mini"),
            vec![("p1".to_string(), reference(ModelReferenceKind::Judge, "/judge/llm/model", Some("openai")))]
        );
    }

    #[test]
    fn test_scan_cache_embedder_model() {
        let mut pipe = llm_pipe("p1", None, "gpt-4o");
        pipe.cache = Some(from(json!({
            "enabled": true,
            "mode": "semantic",
            "embedder": { "endpoint_url": "https://api.openai.com/v1/embeddings", "model": "text-embedding-3-small" },
        })));

        assert_eq!(
            references_to(&scan(&[pipe]), "text-embedding-3-small"),
            vec![("p1".to_string(), reference(ModelReferenceKind::CacheEmbedder, "/cache/embedder/model", None))]
        );
    }

    fn juror(
        enabled: bool,
        model: &str,
    ) -> Value {
        json!({ "enabled": enabled, "name": model, "system_prompt": "", "llm": target(model) })
    }

    fn paths_to(
        index: &ModelUsageIndex,
        model: &str,
    ) -> Vec<String> {
        references_to(index, model)
            .into_iter()
            .map(|(_, r)| r.path)
            .collect()
    }

    #[test]
    fn test_scan_enabled_jurors_of_enabled_jury() {
        let mut pipe = llm_pipe("p1", None, "gpt-4o");
        pipe.jury = Some(from(json!({
            "enabled": true,
            "jurors": [juror(false, "juror-off"), juror(true, "juror-on")],
        })));

        let index = scan(&[pipe]);

        assert_eq!(
            references_to(&index, "juror-on"),
            vec![("p1".to_string(), reference(ModelReferenceKind::Juror, "/jury/jurors/1/llm/model", Some("openai")))]
        );
        assert!(references_to(&index, "juror-off").is_empty());
    }

    #[test]
    fn test_scan_disabled_jury_lists_no_jurors() {
        let mut pipe = llm_pipe("p1", None, "gpt-4o");
        pipe.jury = Some(from(json!({ "enabled": false, "jurors": [juror(true, "juror-on")] })));

        assert!(references_to(&scan(&[pipe]), "juror-on").is_empty());
    }

    #[test]
    fn test_scan_variant_jury_override_records_variant_alias() {
        let mut pipe = llm_pipe("p1", None, "gpt-4o");
        pipe.variants = from(json!([{
            "id": "v1",
            "alias": "strict",
            "name": "Strict",
            "overrides": { "jury": { "enabled": true, "jurors": [juror(true, "juror-strict")] } },
        }]));

        assert_eq!(
            references_to(&scan(&[pipe]), "juror-strict"),
            vec![(
                "p1".to_string(),
                ModelReference {
                    variant: Some("strict".to_string()),
                    ..reference(
                        ModelReferenceKind::Juror,
                        "/variants/0/overrides/jury/jurors/0/llm/model",
                        Some("openai")
                    )
                }
            )]
        );
    }

    #[test]
    fn test_scan_route_decider_router_and_candidates_without_merger() {
        let mut pipe = llm_pipe("p1", None, "gpt-4o");
        pipe.decider = Some(from(json!({
            "enabled": true,
            "strategy": "route",
            "llm": target("router-mini"),
            "candidates": [
                { "id": "a", "name": "A", "llm": target("cand-a") },
                { "id": "b", "name": "B", "llm": target("cand-b") },
            ],
            "mirror": { "mode": "merge", "merger": target("merger-x") },
        })));

        let index = scan(&[pipe]);

        assert_eq!(
            references_to(&index, "router-mini"),
            vec![(
                "p1".to_string(),
                reference(ModelReferenceKind::DeciderRouter, "/decider/llm/model", Some("openai"))
            )]
        );
        assert_eq!(
            references_to(&index, "cand-b"),
            vec![(
                "p1".to_string(),
                reference(ModelReferenceKind::DeciderCandidate, "/decider/candidates/1/llm/model", Some("openai"))
            )]
        );
        assert_eq!(paths_to(&index, "cand-a"), vec!["/decider/candidates/0/llm/model".to_string()]);
        assert!(references_to(&index, "merger-x").is_empty());
    }

    #[test]
    fn test_scan_mirror_decider_merger_without_router() {
        let mut pipe = llm_pipe("p1", None, "gpt-4o");
        pipe.decider = Some(from(json!({
            "enabled": true,
            "strategy": "mirror",
            "llm": target("router-mini"),
            "candidates": [{ "id": "a", "name": "A", "llm": target("cand-a") }],
            "mirror": { "mode": "merge", "merger": target("merger-x") },
        })));

        let index = scan(&[pipe]);

        assert_eq!(
            references_to(&index, "merger-x"),
            vec![(
                "p1".to_string(),
                reference(ModelReferenceKind::DeciderMerger, "/decider/mirror/merger/model", Some("openai"))
            )]
        );
        assert!(references_to(&index, "router-mini").is_empty());
    }

    #[test]
    fn test_scan_mirror_collect_and_disabled_decider_list_no_merger_or_candidates() {
        let mut collect = llm_pipe("collect", None, "gpt-4o");
        collect.decider = Some(from(json!({
            "enabled": true,
            "strategy": "mirror",
            "candidates": [{ "id": "a", "name": "A", "llm": target("cand-a") }],
            "mirror": { "mode": "collect", "merger": target("merger-x") },
        })));
        let mut disabled = llm_pipe("disabled", None, "gpt-4o");
        disabled.decider = Some(from(json!({
            "enabled": false,
            "llm": target("router-off"),
            "candidates": [{ "id": "a", "name": "A", "llm": target("cand-off") }],
        })));

        let index = scan(&[collect, disabled]);

        assert!(references_to(&index, "merger-x").is_empty());
        assert!(references_to(&index, "router-off").is_empty());
        assert!(references_to(&index, "cand-off").is_empty());
        assert_eq!(paths_to(&index, "cand-a"), vec!["/decider/candidates/0/llm/model".to_string()]);
    }

    #[test]
    fn test_scan_failover_and_load_balancing_targets_even_when_off() {
        let mut pipe = llm_pipe("p1", None, "gpt-4o");
        pipe.failover = Some(from(json!({
            "enabled": false,
            "targets": [{ "llm": target("fo-a") }, { "llm": target("fo-b") }],
        })));
        pipe.load_balancing = Some(from(json!({ "enabled": false, "targets": [{ "llm": target("lb-a") }] })));

        let index = scan(&[pipe]);

        assert_eq!(
            references_to(&index, "fo-b"),
            vec![(
                "p1".to_string(),
                reference(ModelReferenceKind::FailoverTarget, "/failover/targets/1/llm/model", Some("openai"))
            )]
        );
        assert_eq!(paths_to(&index, "fo-a"), vec!["/failover/targets/0/llm/model".to_string()]);
        assert_eq!(
            references_to(&index, "lb-a"),
            vec![(
                "p1".to_string(),
                reference(
                    ModelReferenceKind::LoadBalancingTarget,
                    "/load_balancing/targets/0/llm/model",
                    Some("openai")
                )
            )]
        );
    }

    #[test]
    fn test_reference_kind_serializes_snake_case() {
        let kinds = [
            ModelReferenceKind::Juror,
            ModelReferenceKind::DeciderRouter,
            ModelReferenceKind::DeciderCandidate,
            ModelReferenceKind::DeciderMerger,
            ModelReferenceKind::FailoverTarget,
            ModelReferenceKind::LoadBalancingTarget,
        ];

        assert_eq!(
            serde_json::to_value(kinds).ok(),
            Some(json!([
                "juror",
                "decider_router",
                "decider_candidate",
                "decider_merger",
                "failover_target",
                "load_balancing_target"
            ]))
        );
    }

    #[test]
    fn test_scan_variant_overrides_record_variant_alias() {
        let mut pipe = llm_pipe("p1", None, "gpt-4o");
        pipe.variants = from(json!([{
            "id": "v1",
            "alias": "strict",
            "name": "Strict",
            "overrides": {
                "pipe_type": { "type": "llm", "provider": { "provider_type": "anthropic", "model": "claude-x" } },
                "judge": { "enabled": true, "llm": target("judge-strict") },
            },
        }]));

        let index = scan(&[pipe]);

        assert_eq!(
            references_to(&index, "claude-x"),
            vec![(
                "p1".to_string(),
                ModelReference {
                    variant: Some("strict".to_string()),
                    ..reference(
                        ModelReferenceKind::Provider,
                        "/variants/0/overrides/pipe_type/provider/model",
                        Some("anthropic")
                    )
                }
            )]
        );
        assert_eq!(
            references_to(&index, "judge-strict")
                .into_iter()
                .map(|(_, r)| r.path)
                .collect::<Vec<_>>(),
            vec!["/variants/0/overrides/judge/llm/model".to_string()]
        );
    }

    #[test]
    fn test_scan_pipe_without_guard_models_lists_only_provider() {
        let index = scan(&[llm_pipe("p1", None, "gpt-4o")]);

        assert_eq!(index.reference_count(), 1);
        for model in [
            "judge-mini",
            "pii-a",
            "guard-model",
            "text-embedding-3-small",
            "llama-fast",
            "juror-on",
            "router-mini",
            "cand-a",
            "merger-x",
            "fo-a",
            "lb-a",
        ] {
            assert!(
                index
                    .find_model(model)
                    .is_empty(),
                "{model} must not be referenced"
            );
        }
    }

    #[test]
    fn test_reference_index_reads_the_list_position() {
        let at = |path: &str| reference(ModelReferenceKind::PromptGuardPii, path, None).index();

        assert_eq!(at("/prompt_guard/llm_pii/3/model"), Some(3));
        assert_eq!(at("/routing_rules/12/target/llm/model"), Some(12));
        assert_eq!(at("/prompt_guard/external/model"), None);
        assert_eq!(at("/prompt_guard/llm_pii/x/model"), None);
    }

    fn switchable_pipe(on: bool) -> PipeConfig {
        let mut pipe = llm_pipe("p1", None, "gpt-4o");
        pipe.routing_enabled = on;
        pipe.routing_rules = from(json!([
            { "match": { "kind": "header", "name": "x-tier", "equals": "old" }, "target": { "llm": target("route-x") } },
        ]));
        pipe.judge = Some(from(json!({ "enabled": on, "llm": target("judge-x") })));
        pipe.prompt_guard = Some(from(json!({
            "enabled": true,
            "llm_pii": [{ "enabled": on, "provider_type": "openai", "endpoint_url": "https://api.openai.com/v1/chat/completions", "model": "pii-x" }],
            "external": { "enabled": true, "endpoint_url": "https://guard.example/check", "model": "external-x" },
        })));
        pipe.cache = Some(from(json!({
            "enabled": true,
            "mode": if on { "semantic" } else { "exact" },
            "embedder": { "endpoint_url": "https://api.openai.com/v1/embeddings", "model": "embed-x" },
        })));
        pipe.variants = from(json!([{
            "id": "v1",
            "alias": "strict",
            "name": "Strict",
            "overrides": { "judge": { "enabled": true, "llm": target("judge-strict") } },
        }]));
        pipe
    }

    fn dispatched_models(pipe: &PipeConfig) -> Vec<String> {
        dispatched_references(pipe)
            .into_iter()
            .map(|(model, _)| model)
            .collect()
    }

    #[test]
    fn test_dispatched_references_skip_switched_off_targets_and_variant_overrides() {
        let pipe = switchable_pipe(false);

        assert_eq!(dispatched_models(&pipe), vec!["gpt-4o".to_string(), "external-x".to_string()]);
        assert_eq!(scan(std::slice::from_ref(&pipe)).reference_count(), 7);
    }

    #[test]
    fn test_dispatched_references_list_switched_on_targets() {
        let mut models = dispatched_models(&switchable_pipe(true));
        models.sort();

        assert_eq!(models, vec!["embed-x", "external-x", "gpt-4o", "judge-x", "pii-x", "route-x"]);
    }

    #[test]
    fn test_scan_empty_store_is_empty() {
        assert_eq!(scan(&[]), ModelUsageIndex::default());
    }

    #[test]
    fn test_scan_skips_deleted_pipes() {
        let mut deleted = llm_pipe("gone", None, "gpt-4o");
        deleted.status = crate::entity_status::EntityStatus::Deleted;

        assert_eq!(scan(&[deleted]), ModelUsageIndex::default());
    }

    #[test]
    fn test_find_model_spans_tenants_and_misses_unused_model() {
        let index = scan(&[
            llm_pipe("p-b", Some("tenant-b"), "gpt-4o"),
            llm_pipe("p-a", Some("tenant-a"), "gpt-4o"),
            llm_pipe("p-shared", None, "gpt-4o"),
            llm_pipe("p-other", Some("tenant-a"), "claude-x"),
        ]);

        let users: Vec<(Option<String>, String)> = index
            .find_model("gpt-4o")
            .into_iter()
            .map(|usage| (usage.tenant_id, usage.pipe_id))
            .collect();
        assert_eq!(
            users,
            vec![
                (None, "p-shared".to_string()),
                (Some("tenant-a".to_string()), "p-a".to_string()),
                (Some("tenant-b".to_string()), "p-b".to_string()),
            ]
        );
        assert!(
            index
                .find_model("gpt-5")
                .is_empty()
        );
        assert!(
            index
                .find_model("GPT-4O")
                .is_empty()
        );
    }

    #[test]
    fn test_visible_pipes_scopes_tenant_token_to_its_tenant() {
        let pipes = vec![
            llm_pipe("own", Some("tenant-a"), "gpt-4o"),
            llm_pipe("foreign", Some("tenant-b"), "gpt-4o"),
            llm_pipe("shared", None, "gpt-4o"),
        ];
        let context = PatTenantContext {
            token_id: "token-a".to_string(),
            tenant_id: "tenant-a".to_string(),
        };

        let scoped: Vec<String> = visible_pipes(pipes.clone(), Some(&context), None)
            .into_iter()
            .map(|p| p.id)
            .collect();
        let appliance: Vec<String> = visible_pipes(pipes, None, None)
            .into_iter()
            .map(|p| p.id)
            .collect();

        assert_eq!(scoped, vec!["own".to_string()]);
        assert_eq!(appliance, vec!["own".to_string(), "foreign".to_string(), "shared".to_string()]);
    }

    #[tokio::test]
    async fn test_scan_after_catalog_publish_reads_store() {
        let dir = match tempfile::tempdir() {
            Ok(dir) => dir,
            Err(e) => panic!("tempdir: {e}"),
        };
        let store = match FileSystemPipeStore::new(
            dir.path()
                .to_string_lossy()
                .to_string(),
        )
        .await
        {
            Ok(store) => store,
            Err(e) => panic!("pipe store: {e:?}"),
        };
        if let Err(e) = store
            .save(llm_pipe("p1", Some("tenant-a"), "gpt-4o"))
            .await
        {
            panic!("save: {e:?}");
        }

        let index = scan_after_catalog_publish(&store, "2026.12.01").await;

        assert_eq!(
            index
                .find_model("gpt-4o")
                .into_iter()
                .map(|u| u.pipe_id)
                .collect::<Vec<_>>(),
            vec!["p1".to_string()]
        );
    }
}
