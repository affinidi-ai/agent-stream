//! API handlers for LLM provider catalog CRUD operations.

use std::sync::Arc;

use axum::{
    Extension, Json,
    extract::{Path, State, rejection::JsonRejection},
    http::StatusCode,
    response::IntoResponse,
};
use serde::Deserialize;
use serde_json::Value;
use tracing::info;

use super::guards::{GuardRefusal, HoldReason};
use super::install::PostInstall;
use super::refresh::{
    CatalogManifest, CatalogRefresher, RefreshFailure, RefreshFailureKind, RefreshOutcome, download_catalog,
    installed_publication, pending_publication, reset_sequence, rollback_catalog,
};
use super::review::{
    RemovedModel, UpdateMode, counted_new_models, installable_providers, lifecycle_providers, new_models, read_record,
    removed_models, set_update_mode,
};
use super::store::{CatalogError, LlmProviderCatalog};
use super::update_check::install_pending;
use crate::auth_manager::middleware::{AuthGuardOk, pat_scope_allows};
use crate::auth_manager::pat::{PatContext, PatResourceScope};
use crate::rbac::Feature;
use crate::tenancy::PatTenantContext;

#[derive(Clone)]
pub struct LlmCatalogState {
    pub catalog: Arc<LlmProviderCatalog>,
    /// Install from the manifest at `llm_catalog.refresh_url`. `None`
    /// disables the refresh action.
    pub(crate) refresher: Option<Arc<CatalogRefresher>>,
    /// The steps after an install, shared with the daily check.
    pub(crate) post_install: Arc<PostInstall>,
    /// The last pending publication a review downloaded, so a review
    /// downloads each publication once. The checks an install applies run on
    /// every review: what a new provider's host resolves to can change
    /// between two reviews of one publication.
    pub(crate) reviewed: Arc<tokio::sync::Mutex<Option<ReviewedPublication>>>,
}

pub(crate) type ReviewedPublication = (CatalogManifest, Arc<Value>);

const STORAGE_ERROR: &str = "The LLM catalog could not be read or written. See the server log.";

/// A storage failure names files on the appliance, so its detail goes to the
/// log and the caller gets [`STORAGE_ERROR`].
fn catalog_error_response(err: CatalogError) -> axum::response::Response {
    let status = match err {
        CatalogError::Duplicate(_) | CatalogError::Conflict(_) => StatusCode::CONFLICT,
        CatalogError::Validation(_) => StatusCode::BAD_REQUEST,
        CatalogError::NotFound(_) => StatusCode::NOT_FOUND,
        CatalogError::Io(_) => {
            tracing::error!(error = %err, "LLM catalog storage failure");
            return (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({ "error": STORAGE_ERROR })))
                .into_response();
        }
    };
    (status, Json(serde_json::json!({ "error": err.to_string() }))).into_response()
}

/// A refusal caused by what the refresh source served (or what its host
/// resolves to) is a bad gateway; one caused by the stored catalog is a
/// conflict. A storage failure is already logged with its detail by
/// [`CatalogRefresher::refresh_guarded`].
fn refresh_failure_response(failure: RefreshFailure) -> axum::response::Response {
    let (status, message) = match failure.kind {
        RefreshFailureKind::Storage => (StatusCode::INTERNAL_SERVER_ERROR, STORAGE_ERROR.to_string()),
        RefreshFailureKind::Conflict
        | RefreshFailureKind::RetirementGuard
        | RefreshFailureKind::ManualMode
        | RefreshFailureKind::Superseded => (StatusCode::CONFLICT, failure.message),
        RefreshFailureKind::Transport
        | RefreshFailureKind::Validation
        | RefreshFailureKind::Rollback
        | RefreshFailureKind::HashMismatch => (StatusCode::BAD_GATEWAY, failure.message),
    };
    (status, Json(serde_json::json!({ "error": message }))).into_response()
}

/// GET /api/v1/llm-providers
pub async fn list_providers(State(state): State<LlmCatalogState>) -> impl IntoResponse {
    match state.catalog.list_providers() {
        Ok(providers) => (StatusCode::OK, Json(serde_json::json!({ "providers": providers }))).into_response(),
        Err(e) => catalog_error_response(e),
    }
}

/// GET /api/v1/llm-providers/{enum_value}
pub async fn get_provider(
    State(state): State<LlmCatalogState>,
    Path(enum_value): Path<String>,
) -> impl IntoResponse {
    match state
        .catalog
        .get_provider(&enum_value)
    {
        Ok(Some(provider)) => (StatusCode::OK, Json(provider)).into_response(),
        Ok(None) => catalog_error_response(CatalogError::NotFound(enum_value)),
        Err(e) => catalog_error_response(e),
    }
}

/// POST /api/v1/llm-providers
pub async fn create_provider(
    State(state): State<LlmCatalogState>,
    Json(provider): Json<Value>,
) -> impl IntoResponse {
    match state
        .catalog
        .create_provider(provider)
        .await
    {
        Ok(created) => {
            info!(
                enum_value = created
                    .get("enum_value")
                    .and_then(|v| v.as_str())
                    .unwrap_or(""),
                "LLM provider created"
            );
            (StatusCode::CREATED, Json(created)).into_response()
        }
        Err(e) => catalog_error_response(e),
    }
}

/// PUT /api/v1/llm-providers/{enum_value}
pub async fn update_provider(
    State(state): State<LlmCatalogState>,
    Path(enum_value): Path<String>,
    Json(provider): Json<Value>,
) -> impl IntoResponse {
    match state
        .catalog
        .update_provider(&enum_value, provider)
        .await
    {
        Ok(updated) => {
            info!(enum_value = %enum_value, "LLM provider updated");
            (StatusCode::OK, Json(updated)).into_response()
        }
        Err(e) => catalog_error_response(e),
    }
}

/// DELETE /api/v1/llm-providers/{enum_value}
pub async fn delete_provider(
    State(state): State<LlmCatalogState>,
    Path(enum_value): Path<String>,
) -> impl IntoResponse {
    match state
        .catalog
        .delete_provider(&enum_value)
        .await
    {
        Ok(true) => {
            info!(enum_value = %enum_value, "LLM provider deleted");
            (StatusCode::OK, Json(serde_json::json!({ "deleted": enum_value }))).into_response()
        }
        Ok(false) => catalog_error_response(CatalogError::NotFound(enum_value)),
        Err(e) => catalog_error_response(e),
    }
}

/// GET /api/v1/llm-providers/custom
///
/// Returns the raw custom-catalog text for the JSON editor plus the parsed,
/// currently-merging custom providers for the **Custom** tab list.
pub async fn get_custom(State(state): State<LlmCatalogState>) -> impl IntoResponse {
    let raw = state
        .catalog
        .read_custom_raw();
    let providers = state
        .catalog
        .custom_providers();
    (StatusCode::OK, Json(serde_json::json!({ "raw": raw, "providers": providers }))).into_response()
}

/// PUT /api/v1/llm-providers/custom
///
/// Validate the submitted custom-catalog document (JSON schema + no built-in
/// `enum_value` collision + no duplicates) and persist it. On success the
/// merged runtime catalog picks the changes up on the next read (mtime-gated),
/// so custom providers become selectable everywhere built-in ones are.
pub async fn put_custom(
    State(state): State<LlmCatalogState>,
    Json(doc): Json<Value>,
) -> impl IntoResponse {
    match state
        .catalog
        .save_custom(doc)
        .await
    {
        Ok(providers) => {
            info!(count = providers.len(), "Custom LLM catalog saved");
            (StatusCode::OK, Json(serde_json::json!({ "providers": providers }))).into_response()
        }
        Err(e) => catalog_error_response(e),
    }
}

fn no_refresh_source() -> axum::response::Response {
    (
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({
            "error": "No refresh source configured. Set `llm_catalog.refresh_url` in agent-stream.json."
        })),
    )
        .into_response()
}

fn status_body(state: &LlmCatalogState) -> Value {
    let record = read_record(&state.catalog).unwrap_or_else(|e| {
        tracing::warn!(error = %e, "Model list review record cannot be read");
        Default::default()
    });
    serde_json::json!({
        "available": state.refresher.is_some(),
        "rollback_available": state.catalog.has_backup(),
        "installed_version": installed_publication(&state.catalog).map(|installed| installed.version),
        "last_checked_at": record.last_checked_at,
        "update_mode": record.update_mode,
        "pending": pending_publication(&state.catalog).map(|pending| serde_json::json!({
            "version": pending.version,
            "version_id": pending.version_id,
            "published_at": pending.published_at,
        })),
    })
}

/// GET /api/v1/llm-providers/refresh
///
/// Report whether a refresh is configured (a non-empty `llm_catalog.refresh_url`),
/// whether `llm.json.bak` exists, the installed publication, when the last
/// update check succeeded, the update mode, and the newer publication the last
/// check found that no install has accepted yet.
pub async fn refresh_status(State(state): State<LlmCatalogState>) -> impl IntoResponse {
    (StatusCode::OK, Json(status_body(&state))).into_response()
}

#[derive(Deserialize)]
pub struct UpdateModeRequest {
    update_mode: UpdateMode,
}

async fn published_providers(
    state: &LlmCatalogState,
    refresher: &CatalogRefresher,
    pending: &CatalogManifest,
) -> Result<Arc<Vec<Value>>, RefreshFailure> {
    let document = {
        let mut reviewed = state.reviewed.lock().await;
        match reviewed.as_ref() {
            Some((manifest, document)) if manifest == pending => document.clone(),
            _ => {
                let document = Arc::new(download_catalog(pending, refresher.allows_insecure_source()).await?);
                *reviewed = Some((pending.clone(), document.clone()));
                document
            }
        }
    };
    installable_providers(&state.catalog, &document)
        .await
        .map(Arc::new)
}

/// Whether the caller may view Surfaces: its role holds `pipes.view` and the
/// access token it used, when scoped, names it. An unknown caller may not.
async fn sees_surfaces(
    state: &LlmCatalogState,
    caller: Option<&AuthGuardOk>,
    pat: Option<&PatContext>,
) -> bool {
    let Some(AuthGuardOk(user_id)) = caller else {
        return false;
    };
    match state
        .post_install
        .users
        .load_user_by_id(user_id)
        .await
    {
        Ok(Some(user)) => {
            state
                .post_install
                .rbac
                .has_permission(&user.role, &Feature::PipesView)
                && pat_scope_allows(pat, &Feature::PipesView)
        }
        Ok(None) => false,
        Err(e) => {
            tracing::warn!(error = %e, "The caller could not be read; the review names no Surfaces");
            false
        }
    }
}

/// The Surfaces the caller may list that use one of the `removed` models.
/// `catalogs` are the providers the install leaves in place, so a model value
/// another provider also lists names no Surface that does not name its
/// provider.
async fn affected_by(
    state: &LlmCatalogState,
    removed: &[RemovedModel],
    catalogs: &[&[Value]],
    context: Option<&PatTenantContext>,
    scope: Option<&PatResourceScope>,
) -> Vec<crate::pipes::model_lifecycle::AffectedPipe> {
    let Some(pipe_store) = state
        .post_install
        .pipe_store
        .as_ref()
    else {
        return Vec::new();
    };
    if removed.is_empty() {
        return Vec::new();
    }
    let pipes = crate::pipes::model_usage::visible_pipes(pipe_store.list().await, context, scope);
    let index = crate::pipes::model_usage::scan(&pipes);
    crate::pipes::model_lifecycle::affected_pipes(&index, &lifecycle_providers(removed, catalogs)).pipes
}

/// GET /api/v1/llm-providers/refresh/review
///
/// Download the pending publication, run the checks an install applies
/// without installing it, and list, per provider, the models it adds, each
/// with its lifecycle, and whether the provider is switched on. A new
/// provider a custom provider shadows is left out, as the install skips it.
/// `new_model_count` counts only active models of switched-on providers: an
/// install adds the models of the others disabled. `removed_models` lists the
/// installed models the publication newly marks deprecated or retired, and
/// those it omits that the install removes (`omitted: true`), and
/// `affected_pipes` the Surfaces the caller may list that use them; it is
/// empty for a caller without `pipes.view`. Answers `404` while no
/// publication is pending.
pub async fn review_update(
    State(state): State<LlmCatalogState>,
    caller: Option<Extension<AuthGuardOk>>,
    pat: Option<Extension<PatContext>>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
) -> impl IntoResponse {
    let Some(refresher) = state.refresher.clone() else {
        return no_refresh_source();
    };
    let Some(pending) = pending_publication(&state.catalog) else {
        return (StatusCode::NOT_FOUND, Json(serde_json::json!({ "error": "No model list update is pending." })))
            .into_response();
    };
    let published = match published_providers(&state, &refresher, &pending).await {
        Ok(published) => published,
        Err(failure) => return refresh_failure_response(failure),
    };
    let stored = match state.catalog.list_providers() {
        Ok(stored) => stored,
        Err(e) => return catalog_error_response(e),
    };
    let custom = match state
        .catalog
        .custom_enum_values()
    {
        Ok(custom) => custom,
        Err(e) => return catalog_error_response(e),
    };
    let providers = new_models(&stored, &published, &custom);
    let removed = removed_models(&stored, &published);
    let affected = if sees_surfaces(
        &state,
        caller
            .as_ref()
            .map(|Extension(caller)| caller),
        pat.as_ref()
            .map(|Extension(pat)| pat),
    )
    .await
    {
        let runtime = state
            .catalog
            .cached_providers();
        affected_by(
            &state,
            &removed,
            &[published.as_slice(), runtime.as_slice()],
            context
                .as_ref()
                .map(|Extension(context)| context),
            scope
                .as_ref()
                .map(|Extension(scope)| scope),
        )
        .await
    } else {
        Vec::new()
    };
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "version": pending.version,
            "version_id": pending.version_id,
            "publication_sequence": pending.publication_sequence,
            "sha256": pending.sha256,
            "new_model_count": counted_new_models(&providers),
            "providers": providers,
            "removed_models": removed,
            "affected_pipes": affected,
        })),
    )
        .into_response()
}

/// PUT /api/v1/llm-providers/refresh/mode
///
/// Store whether the daily check installs a newer publication itself
/// (`automatic`) or waits for a catalog editor (`manual`), and answer the new
/// refresh status. A body without a known `update_mode` answers `400`, as does
/// an appliance without a refresh source. Waits for a running refresh, so an
/// automatic install that has not written yet sees the new mode. Every change
/// is a `security_audit` event with the caller and the old and new mode. A
/// switch from manual to automatic installs a pending publication at once,
/// behind the guard of the daily check, in the background, so a caller that
/// disconnects cannot cancel it.
pub async fn set_refresh_mode(
    State(state): State<LlmCatalogState>,
    caller: Option<Extension<AuthGuardOk>>,
    request: Result<Json<UpdateModeRequest>, JsonRejection>,
) -> axum::response::Response {
    let Some(refresher) = state.refresher.clone() else {
        return no_refresh_source();
    };
    let Ok(Json(request)) = request else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "`update_mode` must be \"manual\" or \"automatic\"." })),
        )
            .into_response();
    };
    let actor_id = caller
        .as_ref()
        .map(|Extension(AuthGuardOk(user_id))| user_id.as_str())
        .unwrap_or("unknown");
    let changed = {
        let _refresh = state
            .catalog
            .refresh_lock()
            .lock()
            .await;
        set_update_mode(&state.catalog, request.update_mode)
    };
    match changed {
        Ok(previous) => {
            tracing::warn!(
                target: "security_audit",
                event = "llm_catalog_update_mode",
                outcome = "changed",
                actor_id,
                previous_mode = previous.as_str(),
                update_mode = request.update_mode.as_str(),
                "Built-in LLM catalog update mode changed"
            );
            if previous == UpdateMode::Manual && request.update_mode == UpdateMode::Automatic {
                let post_install = state.post_install.clone();
                tokio::spawn(async move {
                    install_pending(&refresher, &post_install).await;
                });
            }
            (StatusCode::OK, Json(status_body(&state))).into_response()
        }
        Err(e) => catalog_error_response(e),
    }
}

/// The publication a caller reviewed before installing.
#[derive(Deserialize)]
pub struct RefreshRequest {
    version_id: String,
    #[serde(default)]
    publication_sequence: Option<u64>,
    #[serde(default)]
    sha256: Option<String>,
}

impl RefreshRequest {
    /// Whether `candidate` is the publication this request reviewed: the same
    /// `version_id`, and the same sequence and catalog digest where given.
    fn names(
        &self,
        candidate: &CatalogManifest,
    ) -> bool {
        self.version_id == candidate.version_id
            && self
                .publication_sequence
                .is_none_or(|sequence| sequence == candidate.publication_sequence)
            && self
                .sha256
                .as_deref()
                .is_none_or(|sha256| sha256.eq_ignore_ascii_case(&candidate.sha256))
    }
}

/// POST /api/v1/llm-providers/refresh
///
/// Read the manifest at `llm_catalog.refresh_url`, download the catalog it
/// names, check it against the manifest, and merge its model data into the
/// built-in catalog, keeping the previous file as `llm.json.bak`. A refused
/// publication or a failed download leaves the catalog untouched. The
/// retirement guard of the daily check does not apply, so an operator can
/// install a publication they held back. After an accepted publication the
/// [`PostInstall`] steps run in the background, so a caller that disconnects
/// cannot cancel them once `llm.json` is replaced. A body naming the reviewed
/// `version_id`, and optionally its `publication_sequence` and `sha256`,
/// refuses, with `409`, a source now serving another publication or other
/// content under that ID, and then checks the source again so the pending
/// publication names what it serves now; a body that names none is a `400`.
/// Without a body any publication installs.
pub async fn refresh_builtin(
    State(state): State<LlmCatalogState>,
    request: axum::body::Bytes,
) -> impl IntoResponse {
    let Some(refresher) = state.refresher.clone() else {
        return no_refresh_source();
    };
    let reviewed = if request.is_empty() {
        None
    } else {
        match serde_json::from_slice::<RefreshRequest>(&request) {
            Ok(request) => Some(request),
            Err(_) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({
                        "error": "`version_id` must be a string, `publication_sequence` a number and `sha256` a string."
                    })),
                )
                    .into_response();
            }
        }
    };
    let guard = |candidate: &CatalogManifest, _: &[Value], _: &[Value]| -> Result<(), GuardRefusal> {
        match &reviewed {
            Some(request) if !request.names(candidate) => Err(GuardRefusal {
                reason: HoldReason::Superseded,
                models: Vec::new(),
                surfaces: Vec::new(),
            }),
            _ => Ok(()),
        }
    };

    let result = refresher
        .refresh_guarded(&state.catalog, &guard)
        .await;
    if matches!(&result, Err(failure) if matches!(failure.kind, RefreshFailureKind::Superseded))
        && let Err(failure) = refresher
            .check_for_update(&state.catalog)
            .await
    {
        tracing::warn!(error = %failure.message, "Pending model list not updated after a superseded install");
    }
    if let Ok(outcome) = &result {
        let post_install = state.post_install.clone();
        let outcome = outcome.clone();
        tokio::spawn(async move {
            post_install
                .run(&outcome, false)
                .await;
        });
    }
    match result {
        Ok(RefreshOutcome::Updated { manifest, refresh, .. }) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "outcome": "updated",
                "providers": refresh.providers,
                "added": refresh.added,
                "skipped": refresh.skipped,
                "refused": refresh.refused,
                "version": manifest.version,
                "publication_sequence": manifest.publication_sequence,
                "backup": true,
            })),
        )
            .into_response(),
        Ok(RefreshOutcome::Unchanged { manifest }) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "outcome": "unchanged",
                "version": manifest.version,
                "publication_sequence": manifest.publication_sequence,
            })),
        )
            .into_response(),
        Err(failure) => refresh_failure_response(failure),
    }
}

/// POST /api/v1/llm-providers/refresh/rollback
///
/// Restore the previous built-in catalog from `llm.json.bak` (the recovery path
/// if a refreshed catalog is problematic) and reload the in-memory catalog. The
/// next refresh installs the accepted publication again, but no older one.
pub async fn rollback_builtin(State(state): State<LlmCatalogState>) -> impl IntoResponse {
    match rollback_catalog(&state.catalog).await {
        Ok(count) => {
            info!(providers = count, "Built-in LLM catalog rolled back from llm.json.bak");
            (StatusCode::OK, Json(serde_json::json!({ "providers": count, "restored": true }))).into_response()
        }
        Err(e) => catalog_error_response(e),
    }
}

#[derive(Deserialize)]
pub struct ResetSequenceRequest {
    publication_sequence: u64,
}

/// POST /api/v1/llm-providers/refresh/reset
///
/// Lower the accepted publication sequence for an appliance a wrong or hostile
/// publication pinned, so the next refresh accepts a new publication from
/// `publication_sequence` up. Publications already seen stay refused. Every
/// attempt, refused or not, is a `security_audit` event with the caller.
pub async fn reset_refresh_sequence(
    State(state): State<LlmCatalogState>,
    caller: Option<Extension<AuthGuardOk>>,
    Json(request): Json<ResetSequenceRequest>,
) -> impl IntoResponse {
    let actor_id = caller
        .as_ref()
        .map(|Extension(AuthGuardOk(user_id))| user_id.as_str())
        .unwrap_or("unknown");
    match reset_sequence(&state.catalog, request.publication_sequence).await {
        Ok(previous) => {
            tracing::warn!(
                target: "security_audit",
                event = "llm_catalog_sequence_reset",
                outcome = "reset",
                actor_id,
                previous_sequence = previous,
                publication_sequence = request.publication_sequence,
                "Built-in LLM catalog refresh sequence reset"
            );
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "previous_sequence": previous,
                    "publication_sequence": request.publication_sequence,
                })),
            )
                .into_response()
        }
        Err(e) => {
            tracing::warn!(
                target: "security_audit",
                event = "llm_catalog_sequence_reset",
                outcome = "refused",
                actor_id,
                publication_sequence = request.publication_sequence,
                reason = %e,
                "Built-in LLM catalog refresh sequence reset refused"
            );
            catalog_error_response(e)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::storage::PasskeyStorage;
    use crate::llm_catalog::review::tests::{catalog, manifest, write_publications};
    use crate::rbac::RbacConfig;
    use serde_json::json;

    async fn body(response: axum::response::Response) -> Value {
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[tokio::test]
    async fn refresh_refusals_from_the_source_are_bad_gateway() {
        for kind in [
            RefreshFailureKind::Transport,
            RefreshFailureKind::Validation,
            RefreshFailureKind::Rollback,
            RefreshFailureKind::HashMismatch,
        ] {
            let response = refresh_failure_response(RefreshFailure::new(kind, "upstream detail"));
            assert_eq!(response.status(), StatusCode::BAD_GATEWAY, "{kind:?}");
            assert_eq!(body(response).await["error"], "upstream detail", "{kind:?}");
        }
    }

    #[tokio::test]
    async fn a_refusal_caused_by_the_stored_catalog_is_a_conflict() {
        let refresh = refresh_failure_response(RefreshFailure::new(
            RefreshFailureKind::Conflict,
            "the built-in LLM catalog changed during the refresh; try again",
        ));
        assert_eq!(refresh.status(), StatusCode::CONFLICT);
        assert_eq!(body(refresh).await["error"], "the built-in LLM catalog changed during the refresh; try again");

        let crud = catalog_error_response(CatalogError::Conflict("custom_llm.json is not valid JSON".to_string()));
        assert_eq!(crud.status(), StatusCode::CONFLICT);
        assert_eq!(body(crud).await["error"], "custom_llm.json is not valid JSON");
    }

    #[tokio::test]
    async fn storage_failures_do_not_name_files() {
        let refresh = refresh_failure_response(RefreshFailure::new(
            RefreshFailureKind::Storage,
            "failed to read /data/_storage/llm_catalog_refresh.json: denied",
        ));
        assert_eq!(refresh.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(body(refresh).await["error"], STORAGE_ERROR);

        let crud = catalog_error_response(CatalogError::Io(
            "failed to write LLM catalog /data/_storage/llm.json: denied".to_string(),
        ));
        assert_eq!(crud.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(body(crud).await["error"], STORAGE_ERROR);
    }

    const MANIFEST_URL: &str = "https://well.example/llm/v1/current.json";

    async fn state(
        directory: &tempfile::TempDir,
        refresh_url: Option<&str>,
    ) -> LlmCatalogState {
        state_with_pipes(directory, refresh_url, None).await
    }

    async fn state_with_pipes(
        directory: &tempfile::TempDir,
        refresh_url: Option<&str>,
        pipe_store: Option<Arc<crate::pipes::FileSystemPipeStore>>,
    ) -> LlmCatalogState {
        let path = |name: &str| {
            directory
                .path()
                .join(name)
                .to_string_lossy()
                .into_owned()
        };
        let catalog = Arc::new(catalog(directory));
        let users = PasskeyStorage::new(path("users"), path("avatars"))
            .await
            .unwrap();
        crate::llm_catalog::notifications::tests::add_user(
            &users,
            ADMIN,
            crate::auth::types::UserRole::Administrator,
            crate::auth::types::UserStatus::Approved,
        )
        .await;
        LlmCatalogState {
            refresher: refresh_url.map(|url| Arc::new(CatalogRefresher::new(url.to_string(), true, &catalog))),
            post_install: Arc::new(PostInstall {
                catalog: catalog.clone(),
                notifications: None,
                users: Arc::new(users),
                rbac: Arc::new(RbacConfig::default()),
                pipe_store,
            }),
            catalog,
            reviewed: Arc::default(),
        }
    }

    /// An approved Administrator.
    const ADMIN: &str = "admin";

    async fn review(
        state: &LlmCatalogState,
        context: Option<PatTenantContext>,
    ) -> (StatusCode, Value) {
        review_as(state, Some(ADMIN), None, context).await
    }

    async fn review_as(
        state: &LlmCatalogState,
        caller: Option<&str>,
        pat: Option<PatContext>,
        context: Option<PatTenantContext>,
    ) -> (StatusCode, Value) {
        let response = review_update(
            State(state.clone()),
            caller.map(|caller| Extension(AuthGuardOk(caller.to_string()))),
            pat.map(Extension),
            context.map(Extension),
            None,
        )
        .await
        .into_response();
        (response.status(), body(response).await)
    }

    /// Record the publication `well` serves as pending.
    async fn check(state: &LlmCatalogState) {
        state
            .refresher
            .as_ref()
            .unwrap()
            .check_for_update(&state.catalog)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn test_the_review_lists_new_and_deprecated_models_and_the_affected_surfaces() {
        use crate::llm_catalog::update_check::tests::{Well, pipes_using_gpt_4o};
        let well = Well::start().await;
        let _allowed = well.allow();
        well.publish_document(
            2,
            &json!({ "providers": [{
                "enum_value": "openai",
                "name": "OpenAI",
                "default_base_url": "https://api.openai.com/v1",
                "models": [
                    { "name": "gpt-4o", "value": "gpt-4o", "status": "deprecated", "retires_at": "2027-01-15T00:00:00Z", "replacement": "gpt-5" },
                    { "name": "gpt-5", "value": "gpt-5" },
                ],
            }] }),
        );
        let directory = tempfile::tempdir().unwrap();
        let pipes = tempfile::tempdir().unwrap();
        let state =
            state_with_pipes(&directory, Some(&well.manifest_url()), Some(pipes_using_gpt_4o(&pipes).await)).await;
        check(&state).await;

        let (status, answer) = review(&state, None).await;

        assert_eq!(status, StatusCode::OK, "{answer}");
        assert_eq!(answer["version"], "1.0.2");
        assert_eq!(answer["version_id"], "agent-stream:2");
        assert_eq!(answer["new_model_count"], 1);
        assert_eq!(
            answer["providers"],
            json!([{
                "enum_value": "openai",
                "name": "OPENAI",
                "installed": true,
                "switched_on": true,
                "models": [{ "value": "gpt-5", "name": "gpt-5", "status": "active" }],
            }])
        );
        assert_eq!(
            answer["removed_models"],
            json!([{
                "provider": "openai",
                "provider_name": "OPENAI",
                "value": "gpt-4o",
                "name": "gpt-4o name",
                "status": "deprecated",
                "retires_at": "2027-01-15T00:00:00Z",
                "replacement": "gpt-5",
            }])
        );
        assert_eq!(answer["affected_pipes"][0]["pipe_id"], "alpha");
        assert_eq!(
            answer["affected_pipes"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(status_of(&state).await["installed_version"], Value::Null, "the review installs nothing");
    }

    #[tokio::test]
    async fn test_the_review_names_no_surfaces_to_a_caller_without_pipes_view() {
        use crate::llm_catalog::update_check::tests::{Well, gpt_4o_retiring_soon, pipes_using_gpt_4o};
        let well = Well::start().await;
        let _allowed = well.allow();
        well.publish_models(2, gpt_4o_retiring_soon());
        let directory = tempfile::tempdir().unwrap();
        let pipes = tempfile::tempdir().unwrap();
        let state =
            state_with_pipes(&directory, Some(&well.manifest_url()), Some(pipes_using_gpt_4o(&pipes).await)).await;
        check(&state).await;
        let catalog_only = PatContext(Some(vec![
            Feature::LlmCatalogEdit
                .as_str()
                .to_string(),
        ]));
        let with_pipes = PatContext(Some(vec![
            Feature::LlmCatalogEdit
                .as_str()
                .to_string(),
            Feature::PipesView
                .as_str()
                .to_string(),
        ]));

        let (status, scoped) = review_as(&state, Some(ADMIN), Some(catalog_only), None).await;
        let (_, unknown) = review_as(&state, Some("nobody"), None, None).await;
        let (_, anonymous) = review_as(&state, None, None, None).await;
        let (_, allowed) = review_as(&state, Some(ADMIN), Some(with_pipes), None).await;

        assert_eq!(status, StatusCode::OK, "{scoped}");
        assert_eq!(scoped["removed_models"][0]["value"], "gpt-4o");
        assert_eq!(scoped["affected_pipes"], json!([]));
        assert_eq!(unknown["affected_pipes"], json!([]));
        assert_eq!(anonymous["affected_pipes"], json!([]));
        assert_eq!(allowed["affected_pipes"][0]["pipe_id"], "alpha");
    }

    /// Review a publication deprecating OpenAI `gpt-4o`, with a Surface whose
    /// semantic cache embedder names `gpt-4o` without a provider. With
    /// `also_azure`, an Azure provider lists `gpt-4o` too.
    async fn review_of_a_provider_less_reference(also_azure: bool) -> Value {
        use crate::llm_catalog::review::tests::provider;
        use crate::llm_catalog::update_check::tests::Well;
        let well = Well::start().await;
        let _allowed = well.allow();
        let mut openai = provider("openai", &["gpt-4o", "gpt-5"], json!({}));
        openai["models"][0]["status"] = json!("deprecated");
        openai["models"][0]["retires_at"] = json!(chrono::Utc::now() + chrono::Duration::days(3));
        let mut stored = vec![provider("openai", &["gpt-4o", "gpt-5"], json!({}))];
        let mut published = vec![openai];
        if also_azure {
            stored.push(provider("azure", &["gpt-4o"], json!({})));
            published.push(provider("azure", &["gpt-4o"], json!({})));
        }
        well.publish_document(2, &json!({ "providers": published }));
        let directory = tempfile::tempdir().unwrap();
        let pipes_directory = tempfile::tempdir().unwrap();
        let pipe_store = crate::pipes::FileSystemPipeStore::new(
            pipes_directory
                .path()
                .to_string_lossy()
                .into_owned(),
        )
        .await
        .unwrap();
        let mut surface = crate::llm_catalog::guards::tests::surface_using("alpha", "gpt-5");
        surface.cache = Some(
            serde_json::from_value(json!({
                "enabled": true,
                "mode": "semantic",
                "embedder": { "endpoint_url": "https://api.openai.com/v1/embeddings", "model": "gpt-4o" },
            }))
            .unwrap(),
        );
        pipe_store
            .save(surface)
            .await
            .unwrap();
        let state = state_with_pipes(&directory, Some(&well.manifest_url()), Some(Arc::new(pipe_store))).await;
        std::fs::write(
            directory
                .path()
                .join("llm.json"),
            json!({ "providers": stored }).to_string(),
        )
        .unwrap();
        check(&state).await;

        let (status, answer) = review(&state, None).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert_eq!(answer["removed_models"][0]["value"], "gpt-4o");
        answer
    }

    #[tokio::test]
    async fn test_a_reference_without_a_provider_matches_a_model_only_one_provider_lists() {
        let answer = review_of_a_provider_less_reference(false).await;

        assert_eq!(answer["affected_pipes"][0]["pipe_id"], "alpha");
    }

    #[tokio::test]
    async fn test_a_reference_without_a_provider_matches_no_model_another_provider_also_lists() {
        let answer = review_of_a_provider_less_reference(true).await;

        assert_eq!(answer["affected_pipes"], json!([]));
    }

    #[tokio::test]
    async fn test_a_review_opened_again_checks_a_new_providers_address_again() {
        use crate::llm_catalog::review::tests::provider;
        use crate::llm_catalog::update_check::tests::Well;
        let well = Well::start().await;
        let _allowed = well.allow();
        well.publish_document(
            2,
            &json!({ "providers": [
                provider("openai", &["gpt-4o", "gpt-5"], json!({})),
                provider("acme", &["a1"], json!({ "default_base_url": "https://llm.acme.test/v1" })),
            ] }),
        );
        let directory = tempfile::tempdir().unwrap();
        let state = state(&directory, Some(&well.manifest_url())).await;
        check(&state).await;
        let lists_acme = |answer: &Value| {
            answer["providers"]
                .as_array()
                .is_some_and(|providers| {
                    providers
                        .iter()
                        .any(|provider| provider["enum_value"] == "acme")
                })
        };

        let sinkholed = crate::url_validation::test_dns::answer("llm.acme.test", &[[10, 0, 0, 7].into()]);
        let (status, first) = review(&state, None).await;
        assert_eq!(status, StatusCode::OK, "{first}");
        assert!(!lists_acme(&first), "a provider the install would leave out is not reviewed: {first}");
        drop(sinkholed);

        let _public = crate::url_validation::test_dns::answer("llm.acme.test", &[[93, 184, 216, 34].into()]);
        let (status, second) = review(&state, None).await;
        assert_eq!(status, StatusCode::OK, "{second}");
        assert!(lists_acme(&second), "the same publication, reviewed again, lists what an install now adds: {second}");
        assert_eq!(second["version_id"], first["version_id"]);
    }

    #[tokio::test]
    async fn test_a_review_the_install_would_refuse_is_a_bad_gateway() {
        use crate::llm_catalog::update_check::tests::Well;
        let well = Well::start().await;
        let _allowed = well.allow();
        well.publish_document(
            2,
            &json!({ "providers": [{
                "enum_value": "openai",
                "name": "OpenAI",
                "default_base_url": "https://api.openai.com/v1",
            }] }),
        );
        let directory = tempfile::tempdir().unwrap();
        let state = state(&directory, Some(&well.manifest_url())).await;
        check(&state).await;

        let (status, answer) = review(&state, None).await;

        assert_eq!(status, StatusCode::BAD_GATEWAY, "{answer}");
    }

    #[tokio::test]
    async fn test_the_review_lists_only_affected_surfaces_the_caller_may_list() {
        use crate::llm_catalog::update_check::tests::{Well, gpt_4o_retiring_soon};
        let well = Well::start().await;
        let _allowed = well.allow();
        well.publish_models(2, gpt_4o_retiring_soon());
        let directory = tempfile::tempdir().unwrap();
        let pipes_directory = tempfile::tempdir().unwrap();
        let pipe_store = crate::pipes::FileSystemPipeStore::new(
            pipes_directory
                .path()
                .to_string_lossy()
                .into_owned(),
        )
        .await
        .unwrap();
        for (id, tenant) in [("own", "tenant-a"), ("foreign", "tenant-b")] {
            let mut pipe = crate::llm_catalog::guards::tests::surface_using(id, "gpt-4o");
            pipe.tenant_id = Some(tenant.to_string());
            pipe_store
                .save(pipe)
                .await
                .unwrap();
        }
        let state = state_with_pipes(&directory, Some(&well.manifest_url()), Some(Arc::new(pipe_store))).await;
        check(&state).await;
        let pipe_ids = |answer: &Value| -> Vec<String> {
            let mut ids: Vec<String> = answer["affected_pipes"]
                .as_array()
                .unwrap()
                .iter()
                .map(|pipe| {
                    pipe["pipe_id"]
                        .as_str()
                        .unwrap()
                        .to_string()
                })
                .collect();
            ids.sort();
            ids
        };

        let (status, appliance) = review(&state, None).await;
        let (_, scoped) = review(
            &state,
            Some(PatTenantContext {
                token_id: "token-a".to_string(),
                tenant_id: "tenant-a".to_string(),
            }),
        )
        .await;

        assert_eq!(status, StatusCode::OK, "{appliance}");
        assert_eq!(pipe_ids(&appliance), vec!["foreign".to_string(), "own".to_string()]);
        assert_eq!(pipe_ids(&scoped), vec!["own".to_string()]);
    }

    #[tokio::test]
    async fn test_the_review_answers_not_found_while_nothing_is_pending() {
        let directory = tempfile::tempdir().unwrap();
        let state = state(&directory, Some(MANIFEST_URL)).await;
        write_publications(&state.catalog, Some(&manifest(1, "https://well.example/c1.json", b"1")), None, false);

        let (status, answer) = review(&state, None).await;

        assert_eq!(status, StatusCode::NOT_FOUND, "{answer}");
        assert_eq!(answer["error"], "No model list update is pending.");
    }

    #[tokio::test]
    async fn test_without_a_refresh_source_there_is_no_review() {
        let directory = tempfile::tempdir().unwrap();
        let state = state(&directory, None).await;
        write_publications(&state.catalog, None, Some(&manifest(2, "https://well.example/c2.json", b"2")), false);

        assert_eq!(review(&state, None).await.0, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn test_a_review_the_source_refuses_is_a_bad_gateway() {
        use crate::llm_catalog::update_check::tests::Well;
        let well = Well::start().await;
        let _allowed = well.allow();
        well.publish(2, 0.001);
        let directory = tempfile::tempdir().unwrap();
        let state = state(&directory, Some(&well.manifest_url())).await;
        let catalog_url = well
            .manifest_url()
            .replace("current.json", "catalogues/2.json");
        write_publications(&state.catalog, None, Some(&manifest(2, &catalog_url, b"not the served catalog")), false);

        let (status, answer) = review(&state, None).await;

        assert_eq!(status, StatusCode::BAD_GATEWAY, "{answer}");
    }

    #[tokio::test]
    async fn test_a_manual_install_of_a_list_retiring_a_used_model_succeeds() {
        use crate::llm_catalog::update_check::tests::{Well, gpt_4o_retiring_soon, pipes_using_gpt_4o};
        let well = Well::start().await;
        let _allowed = well.allow();
        well.publish_models(2, gpt_4o_retiring_soon());
        let directory = tempfile::tempdir().unwrap();
        let pipes = tempfile::tempdir().unwrap();
        let state =
            state_with_pipes(&directory, Some(&well.manifest_url()), Some(pipes_using_gpt_4o(&pipes).await)).await;
        check(&state).await;
        let (_, drawer) = review(&state, None).await;
        assert_eq!(drawer["affected_pipes"][0]["pipe_id"], "alpha");

        let response = refresh_builtin(State(state.clone()), axum::body::Bytes::new())
            .await
            .into_response();

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(body(response).await["outcome"], "updated");
        let status = status_of(&state).await;
        assert_eq!(status["installed_version"], "1.0.2");
        assert_eq!(status["pending"], Value::Null);
    }

    #[tokio::test]
    async fn test_an_install_names_the_new_provider_it_leaves_out_and_installs_the_rest() {
        use crate::llm_catalog::review::tests::provider;
        use crate::llm_catalog::update_check::tests::Well;
        let well = Well::start().await;
        let _allowed = well.allow();
        well.publish_document(
            2,
            &json!({ "providers": [
                provider("openai", &["gpt-4o", "gpt-5"], json!({})),
                provider("acme", &["a1"], json!({ "default_base_url": "http://10.0.0.5:8000" })),
            ] }),
        );
        let directory = tempfile::tempdir().unwrap();
        let state = state(&directory, Some(&well.manifest_url())).await;

        let response = refresh_builtin(State(state.clone()), axum::body::Bytes::new())
            .await
            .into_response();

        assert_eq!(response.status(), StatusCode::OK);
        let answer = body(response).await;
        assert_eq!(answer["outcome"], "updated", "{answer}");
        assert_eq!(answer["refused"], json!(["acme"]));
        assert_eq!(answer["skipped"], json!([]));
        assert_eq!((&answer["providers"], &answer["added"]), (&json!(1), &json!(0)));
        let stored = state
            .catalog
            .list_providers()
            .unwrap();
        assert_eq!(stored.len(), 1);
        let models: Vec<&str> = stored[0]["models"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|model| model["value"].as_str())
            .collect();
        assert_eq!(models, vec!["gpt-4o", "gpt-5"]);
        assert_eq!(status_of(&state).await["installed_version"], "1.0.2");
    }

    #[tokio::test]
    async fn test_a_switch_to_automatic_installs_the_pending_publication() {
        use crate::llm_catalog::update_check::tests::Well;
        let well = Well::start().await;
        let _allowed = well.allow();
        well.publish(2, 0.001);
        let directory = tempfile::tempdir().unwrap();
        let state = state(&directory, Some(&well.manifest_url())).await;
        check(&state).await;

        let (status, answer) = put_mode(&state, r#"{"update_mode":"automatic"}"#).await;
        assert_eq!(status, StatusCode::OK, "{answer}");

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        while status_of(&state).await["installed_version"] != "1.0.2" {
            assert!(tokio::time::Instant::now() < deadline, "the pending publication was not installed");
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert_eq!(status_of(&state).await["pending"], Value::Null);
    }

    async fn status_of(state: &LlmCatalogState) -> Value {
        body(
            refresh_status(State(state.clone()))
                .await
                .into_response(),
        )
        .await
    }

    #[tokio::test]
    async fn the_status_reports_the_installed_and_pending_lists_the_last_check_and_the_mode() {
        let directory = tempfile::tempdir().unwrap();
        let state = state(&directory, Some(MANIFEST_URL)).await;
        write_publications(
            &state.catalog,
            Some(&manifest(1, "https://well.example/c1.json", b"1")),
            Some(&manifest(2, "https://well.example/c2.json", b"2")),
            false,
        );

        assert_eq!(
            status_of(&state).await,
            json!({
                "available": true,
                "rollback_available": false,
                "installed_version": "1.0.1",
                "last_checked_at": null,
                "update_mode": "manual",
                "pending": {
                    "version": "1.0.2",
                    "version_id": "agent-stream:2",
                    "published_at": "2026-11-19T00:00:00Z",
                },
            })
        );

        write_publications(&state.catalog, Some(&manifest(1, "https://well.example/c1.json", b"1")), None, false);
        assert_eq!(status_of(&state).await["pending"], Value::Null);
    }

    async fn put_mode(
        state: &LlmCatalogState,
        payload: &str,
    ) -> (StatusCode, Value) {
        use tower::ServiceExt;
        let app = axum::Router::new()
            .route("/mode", axum::routing::put(set_refresh_mode))
            .with_state(state.clone())
            .layer(axum::middleware::from_fn(
                |mut request: axum::extract::Request, next: axum::middleware::Next| async move {
                    request
                        .extensions_mut()
                        .insert(AuthGuardOk("user-1".into()));
                    next.run(request).await
                },
            ));
        let request = axum::http::Request::builder()
            .method(axum::http::Method::PUT)
            .uri("/mode")
            .header("content-type", "application/json")
            .body(axum::body::Body::from(payload.to_string()))
            .unwrap();
        let response = app
            .oneshot(request)
            .await
            .unwrap();
        let status = response.status();
        (status, body(response).await)
    }

    #[tokio::test]
    async fn test_a_mode_change_answers_the_new_status_and_writes_one_audit_event() {
        use crate::llm_catalog::router::tests::security_audit_events;
        let directory = tempfile::tempdir().unwrap();
        let state = state(&directory, Some(MANIFEST_URL)).await;

        let ((status, answer), events) =
            security_audit_events(put_mode(&state, r#"{"update_mode":"automatic"}"#)).await;

        assert_eq!(status, StatusCode::OK, "{answer}");
        assert_eq!(answer["update_mode"], "automatic");
        assert_eq!(answer["available"], true);
        assert_eq!(status_of(&state).await["update_mode"], "automatic");
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(events[0]["event"], "llm_catalog_update_mode");
        assert_eq!(events[0]["outcome"], "changed");
        assert_eq!(events[0]["actor_id"], "user-1");
        assert_eq!(events[0]["previous_mode"], "manual");
        assert_eq!(events[0]["update_mode"], "automatic");

        let ((status, answer), events) = security_audit_events(put_mode(&state, r#"{"update_mode":"manual"}"#)).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert_eq!(answer["update_mode"], "manual");
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(events[0]["previous_mode"], "automatic");
        assert_eq!(events[0]["update_mode"], "manual");
    }

    #[tokio::test]
    async fn test_an_unknown_mode_is_a_bad_request_and_changes_nothing() {
        use crate::llm_catalog::router::tests::security_audit_events;
        let directory = tempfile::tempdir().unwrap();
        let state = state(&directory, Some(MANIFEST_URL)).await;

        for payload in [r#"{"update_mode":"sometimes"}"#, r#"{"update_mode":null}"#, "{}", "not json"] {
            let ((status, answer), events) = security_audit_events(put_mode(&state, payload)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{payload}: {answer}");
            assert!(events.is_empty(), "{payload}: {events:?}");
        }
        assert_eq!(status_of(&state).await["update_mode"], "manual");
    }

    #[tokio::test]
    async fn test_without_a_refresh_source_the_mode_cannot_change() {
        let directory = tempfile::tempdir().unwrap();
        let state = state(&directory, None).await;

        let (status, answer) = put_mode(&state, r#"{"update_mode":"automatic"}"#).await;

        assert_eq!(status, StatusCode::BAD_REQUEST, "{answer}");
        assert_eq!(status_of(&state).await["update_mode"], "manual");
    }

    #[tokio::test]
    async fn test_an_install_clears_the_pending_publication() {
        use crate::llm_catalog::update_check::tests::Well;
        let well = Well::start().await;
        let _allowed = well.allow();
        well.publish(2, 0.001);
        let directory = tempfile::tempdir().unwrap();
        let manifest_url = well.manifest_url();
        let state = state(&directory, Some(&manifest_url)).await;
        state
            .refresher
            .as_ref()
            .unwrap()
            .check_for_update(&state.catalog)
            .await
            .unwrap();
        assert_eq!(status_of(&state).await["pending"]["version"], "1.0.2");

        let response = refresh_builtin(State(state.clone()), axum::body::Bytes::new())
            .await
            .into_response();

        assert_eq!(response.status(), StatusCode::OK);
        let status = status_of(&state).await;
        assert_eq!(status["pending"], Value::Null);
        assert_eq!(status["installed_version"], "1.0.2");
    }

    #[tokio::test]
    async fn without_a_refresh_source_the_refresh_is_unavailable() {
        let directory = tempfile::tempdir().unwrap();
        let state = state(&directory, None).await;

        assert_eq!(status_of(&state).await["available"], false);
        let response = refresh_builtin(State(state), axum::body::Bytes::new())
            .await
            .into_response();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    async fn install_reviewed(
        state: &LlmCatalogState,
        payload: &str,
    ) -> (StatusCode, Value) {
        let response = refresh_builtin(State(state.clone()), axum::body::Bytes::from(payload.to_owned()))
            .await
            .into_response();
        let status = response.status();
        (status, body(response).await)
    }

    #[tokio::test]
    async fn test_an_install_of_the_reviewed_publication_succeeds() {
        use crate::llm_catalog::update_check::tests::Well;
        let well = Well::start().await;
        let _allowed = well.allow();
        well.publish(2, 0.001);
        let directory = tempfile::tempdir().unwrap();
        let state = state(&directory, Some(&well.manifest_url())).await;
        check(&state).await;

        let (status, answer) = install_reviewed(&state, r#"{"version_id":"agent-stream:2"}"#).await;

        assert_eq!(status, StatusCode::OK, "{answer}");
        assert_eq!(answer["outcome"], "updated");
        assert_eq!(status_of(&state).await["installed_version"], "1.0.2");
    }

    #[tokio::test]
    async fn test_an_install_of_the_reviewed_sequence_and_digest_succeeds() {
        use crate::llm_catalog::update_check::tests::Well;
        let well = Well::start().await;
        let _allowed = well.allow();
        well.publish(2, 0.001);
        let directory = tempfile::tempdir().unwrap();
        let state = state(&directory, Some(&well.manifest_url())).await;
        check(&state).await;
        let (_, reviewed) = review(&state, None).await;
        assert_eq!(reviewed["publication_sequence"], 2);
        assert_eq!(
            reviewed["sha256"]
                .as_str()
                .map(str::len),
            Some(64)
        );

        let payload = json!({
            "version_id": reviewed["version_id"],
            "publication_sequence": reviewed["publication_sequence"],
            "sha256": reviewed["sha256"],
        })
        .to_string();
        let (status, answer) = install_reviewed(&state, &payload).await;

        assert_eq!(status, StatusCode::OK, "{answer}");
        assert_eq!(status_of(&state).await["installed_version"], "1.0.2");
    }

    #[tokio::test]
    async fn test_an_install_refuses_other_content_under_the_reviewed_version_id() {
        use crate::llm_catalog::update_check::tests::Well;
        let well = Well::start().await;
        let _allowed = well.allow();
        well.publish(2, 0.001);
        let directory = tempfile::tempdir().unwrap();
        let state = state(&directory, Some(&well.manifest_url())).await;
        check(&state).await;
        let before = status_of(&state).await["installed_version"].clone();
        let (_, reviewed) = review(&state, None).await;

        for payload in [
            json!({ "version_id": "agent-stream:2", "sha256": "0".repeat(64) }),
            json!({ "version_id": "agent-stream:2", "publication_sequence": 3 }),
            json!({ "version_id": "agent-stream:2", "publication_sequence": 3, "sha256": reviewed["sha256"] }),
        ] {
            let (status, answer) = install_reviewed(&state, &payload.to_string()).await;
            assert_eq!(status, StatusCode::CONFLICT, "{payload}: {answer}");
        }
        assert_eq!(status_of(&state).await["installed_version"], before);
    }

    #[tokio::test]
    async fn test_an_install_refuses_a_publication_other_than_the_reviewed_one() {
        use crate::llm_catalog::update_check::tests::Well;
        let well = Well::start().await;
        let _allowed = well.allow();
        well.publish(2, 0.001);
        let directory = tempfile::tempdir().unwrap();
        let state = state(&directory, Some(&well.manifest_url())).await;
        check(&state).await;
        let before = status_of(&state).await["installed_version"].clone();
        well.publish(3, 0.002);

        let (status, answer) = install_reviewed(&state, r#"{"version_id":"agent-stream:2"}"#).await;

        assert_eq!(status, StatusCode::CONFLICT, "{answer}");
        assert_eq!(answer["error"], "the source now serves publication 3, not the pending one");
        assert_eq!(status_of(&state).await["installed_version"], before);
    }

    #[tokio::test]
    async fn test_a_superseded_install_records_the_publication_the_source_now_serves() {
        use crate::llm_catalog::update_check::tests::Well;
        let well = Well::start().await;
        let _allowed = well.allow();
        well.publish(2, 0.001);
        let directory = tempfile::tempdir().unwrap();
        let state = state(&directory, Some(&well.manifest_url())).await;
        check(&state).await;
        assert_eq!(status_of(&state).await["pending"]["version_id"], "agent-stream:2");
        well.publish(3, 0.002);

        let (status, answer) = install_reviewed(&state, r#"{"version_id":"agent-stream:2"}"#).await;

        assert_eq!(status, StatusCode::CONFLICT, "{answer}");
        let pending = status_of(&state).await["pending"].clone();
        assert_eq!(pending["version_id"], "agent-stream:3", "{pending}");
        assert_eq!(pending["version"], "1.0.3", "{pending}");
        let (status, reviewed) = review(&state, None).await;
        assert_eq!(status, StatusCode::OK, "{reviewed}");
        assert_eq!(reviewed["version_id"], "agent-stream:3");
    }

    #[tokio::test]
    async fn test_an_install_body_without_a_version_id_is_a_bad_request() {
        let directory = tempfile::tempdir().unwrap();
        let state = state(&directory, Some(MANIFEST_URL)).await;

        for payload in [
            "{}",
            r#"{"version_id":2}"#,
            r#"{"version_id":"agent-stream:2","publication_sequence":"2"}"#,
            r#"{"version_id":"agent-stream:2","sha256":2}"#,
            "not json",
        ] {
            let (status, answer) = install_reviewed(&state, payload).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{payload}: {answer}");
        }
    }

    #[tokio::test]
    async fn other_catalog_errors_keep_their_message() {
        let response = catalog_error_response(CatalogError::NotFound("openai".to_string()));
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert_eq!(body(response).await["error"], CatalogError::NotFound("openai".to_string()).to_string());
    }
}
