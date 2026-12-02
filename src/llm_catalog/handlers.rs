//! API handlers for LLM provider catalog CRUD operations.

use std::sync::Arc;

use axum::{
    Extension, Json,
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
};
use serde::Deserialize;
use serde_json::Value;
use tracing::info;

use super::notifications::mark_update_notifications_read;
use super::refresh::{
    CatalogManifest, CatalogRefresher, Publications, RefreshFailure, RefreshFailureKind, RefreshOutcome, publications,
    reset_sequence, rollback_catalog,
};
use super::review::{
    RemovedModel, counted_new_models, fetch_published, lifecycle_providers, new_models, put_off, read_record,
    removed_models,
};
use super::store::{CatalogError, LlmProviderCatalog};
use crate::auth::storage::PasskeyStorage;
use crate::auth_manager::middleware::AuthGuardOk;
use crate::auth_manager::pat::PatResourceScope;
use crate::integrations::FileSystemNotificationStore;
use crate::pipes::FileSystemPipeStore;
use crate::tenancy::PatTenantContext;

#[derive(Clone)]
pub struct LlmCatalogState {
    pub catalog: Arc<LlmProviderCatalog>,
    /// Refresh from the manifest at `llm_catalog.refresh_url`, run from a
    /// model list update notification. `None` disables the refresh action.
    pub(crate) refresher: Option<Arc<CatalogRefresher>>,
    pub(crate) users: Arc<PasskeyStorage>,
    /// Where model list update notifications are marked read once a refresh
    /// accepts their publication. `None` skips that step.
    pub(crate) notifications: Option<Arc<FileSystemNotificationStore>>,
    /// `llm_catalog.allow_insecure_source`, for the review download.
    pub(crate) allow_insecure_source: bool,
    /// The providers of the last waiting publication reviewed, so a review
    /// downloads each publication once.
    pub(crate) reviewed: Arc<tokio::sync::Mutex<Option<ReviewedPublication>>>,
    /// The Surfaces scanned for model usage once a refresh installs a
    /// publication. `None` skips the scan.
    pub(crate) pipe_store: Option<Arc<FileSystemPipeStore>>,
}

type ReviewedPublication = (CatalogManifest, Arc<Vec<Value>>);

/// Mark read the update notifications an accepted publication settles. A
/// failure leaves them unread and is logged; the refresh still succeeds.
async fn settle_update_notifications(
    state: &LlmCatalogState,
    accepted_sequence: u64,
) {
    let Some(store) = state.notifications.as_ref() else {
        return;
    };
    match mark_update_notifications_read(store.as_ref(), accepted_sequence).await {
        Ok(marked) => info!(marked, accepted_sequence, "Model list update notifications marked read"),
        Err(e) => tracing::warn!(error = %e, "Model list update notifications could not be marked read"),
    }
}

/// Scan the Surfaces' model usage against `installed` and give the model
/// lifecycle notices now due, in the background, so the refresh response
/// neither waits for nor fails with them.
fn spawn_model_usage_scan(
    state: &LlmCatalogState,
    installed: &CatalogManifest,
) {
    let Some(pipe_store) = state.pipe_store.clone() else {
        return;
    };
    let catalog_version = installed.version_id.clone();
    let catalog = state.catalog.clone();
    let notifications = state.notifications.clone();
    let users = state.users.clone();
    tokio::spawn(async move {
        crate::pipes::model_usage::scan_after_catalog_publish(&pipe_store, &catalog_version).await;
        if let Some(notifications) = notifications {
            super::lifecycle_notices::run_lifecycle_notices(&catalog, &pipe_store, &notifications, &users).await;
        }
    });
}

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
/// [`CatalogRefresher::refresh`].
fn refresh_failure_response(failure: RefreshFailure) -> axum::response::Response {
    let (status, message) = match failure.kind {
        RefreshFailureKind::Storage => (StatusCode::INTERNAL_SERVER_ERROR, STORAGE_ERROR.to_string()),
        RefreshFailureKind::Conflict => (StatusCode::CONFLICT, failure.message),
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

/// The publication a refresh would install, while a refresh source is set.
fn waiting_publication(state: &LlmCatalogState) -> Option<CatalogManifest> {
    state
        .refresher
        .as_ref()
        .and(publications(&state.catalog).waiting)
}

/// GET /api/v1/llm-providers/refresh
///
/// Report whether a refresh is configured (a non-empty `llm_catalog.refresh_url`),
/// the publication the last update check found waiting to be installed and
/// whether it was put off with Later, the installed publication, when the
/// last update check succeeded, and whether `llm.json.bak` exists, so the
/// dashboard shows each action only when a click can succeed.
pub async fn refresh_status(State(state): State<LlmCatalogState>) -> impl IntoResponse {
    let record = read_record(&state.catalog).unwrap_or_else(|e| {
        tracing::warn!(error = %e, "Model list review record cannot be read");
        Default::default()
    });
    let Publications { installed, waiting } = publications(&state.catalog);
    let waiting = state
        .refresher
        .as_ref()
        .and(waiting);
    let later = waiting
        .as_ref()
        .is_some_and(|waiting| {
            record
                .later_version_id
                .as_deref()
                == Some(waiting.version_id.as_str())
        });
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "available": state.refresher.is_some(),
            "update_available": waiting.is_some(),
            "rollback_available": state.catalog.has_backup(),
            "installed_version": installed.map(|installed| installed.version),
            "last_checked_at": record.last_checked_at,
            "waiting": waiting.map(|waiting| serde_json::json!({
                "version": waiting.version,
                "version_id": waiting.version_id,
                "published_at": waiting.published_at,
            })),
            "later": later,
        })),
    )
        .into_response()
}

async fn published_providers(
    state: &LlmCatalogState,
    waiting: &CatalogManifest,
) -> Result<Arc<Vec<Value>>, RefreshFailure> {
    let mut reviewed = state.reviewed.lock().await;
    if let Some((manifest, providers)) = reviewed.as_ref()
        && manifest == waiting
    {
        return Ok(providers.clone());
    }
    let providers = Arc::new(fetch_published(waiting, state.allow_insecure_source).await?);
    *reviewed = Some((waiting.clone(), providers.clone()));
    Ok(providers)
}

/// The Surfaces the caller may list that use one of the `removed` models.
async fn affected_by(
    state: &LlmCatalogState,
    removed: &[RemovedModel],
    context: Option<&PatTenantContext>,
    scope: Option<&PatResourceScope>,
) -> Vec<crate::pipes::model_lifecycle::AffectedPipe> {
    let Some(pipe_store) = state.pipe_store.as_ref() else {
        return Vec::new();
    };
    if removed.is_empty() {
        return Vec::new();
    }
    let pipes = crate::pipes::model_usage::visible_pipes(pipe_store.list().await, context, scope);
    let index = crate::pipes::model_usage::scan(&pipes);
    crate::pipes::model_lifecycle::affected_pipes(&index, &lifecycle_providers(removed)).pipes
}

/// GET /api/v1/llm-providers/refresh/review
///
/// Download the waiting publication without installing it and list, per
/// provider, the models it adds and whether the provider is switched on.
/// `new_model_count` counts only switched-on providers: a refresh adds the
/// models of the others disabled. `removed_models` lists the installed models
/// the publication newly marks deprecated or retired, and `affected_pipes`
/// the Surfaces the caller may list that use them.
pub async fn review_update(
    State(state): State<LlmCatalogState>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
) -> impl IntoResponse {
    if state.refresher.is_none() {
        return no_refresh_source();
    }
    let Some(waiting) = waiting_publication(&state) else {
        return (StatusCode::NOT_FOUND, Json(serde_json::json!({ "error": "No model list update is waiting." })))
            .into_response();
    };
    let published = match published_providers(&state, &waiting).await {
        Ok(published) => published,
        Err(failure) => return refresh_failure_response(failure),
    };
    let stored = match state.catalog.list_providers() {
        Ok(stored) => stored,
        Err(e) => return catalog_error_response(e),
    };
    let providers = new_models(&stored, &published);
    let removed = removed_models(&stored, &published);
    let affected = affected_by(
        &state,
        &removed,
        context
            .as_ref()
            .map(|Extension(context)| context),
        scope
            .as_ref()
            .map(|Extension(scope)| scope),
    )
    .await;
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "version": waiting.version,
            "version_id": waiting.version_id,
            "new_model_count": counted_new_models(&providers),
            "providers": providers,
            "removed_models": removed,
            "affected_pipes": affected,
        })),
    )
        .into_response()
}

#[derive(Deserialize)]
pub struct LaterRequest {
    version_id: String,
}

/// POST /api/v1/llm-providers/refresh/later
///
/// Put off the waiting publication named by `version_id`, appliance-wide, so
/// the dashboard hides its update banner until a newer publication waits.
pub async fn put_off_update(
    State(state): State<LlmCatalogState>,
    caller: Option<Extension<AuthGuardOk>>,
    Json(request): Json<LaterRequest>,
) -> impl IntoResponse {
    let is_waiting = waiting_publication(&state).is_some_and(|waiting| waiting.version_id == request.version_id);
    if !is_waiting {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({ "error": "That model list is no longer the one waiting to be installed." })),
        )
            .into_response();
    }
    match put_off(&state.catalog, &request.version_id) {
        Ok(()) => {
            info!(
                actor_id = caller
                    .as_ref()
                    .map(|Extension(AuthGuardOk(user_id))| user_id.as_str())
                    .unwrap_or("unknown"),
                version_id = %request.version_id,
                "Model list update put off"
            );
            (StatusCode::OK, Json(serde_json::json!({ "later_version_id": request.version_id }))).into_response()
        }
        Err(e) => catalog_error_response(e),
    }
}

/// POST /api/v1/llm-providers/refresh
///
/// Read the manifest at `llm_catalog.refresh_url`, download the catalog it
/// names, check it against the manifest, and merge its model data into the
/// built-in catalog, keeping the previous file as `llm.json.bak`. A refused
/// publication or a failed download leaves the catalog untouched. Once a
/// publication is accepted, unread update notifications at or below its
/// sequence are marked read for every user.
pub async fn refresh_builtin(State(state): State<LlmCatalogState>) -> impl IntoResponse {
    let Some(refresher) = state.refresher.clone() else {
        return no_refresh_source();
    };

    let result = refresher
        .refresh(&state.catalog)
        .await;
    if let Ok(RefreshOutcome::Updated { manifest, .. } | RefreshOutcome::Unchanged { manifest }) = &result {
        settle_update_notifications(&state, manifest.publication_sequence).await;
    }
    if let Ok(RefreshOutcome::Updated { manifest, .. }) = &result {
        spawn_model_usage_scan(&state, manifest);
    }
    match result {
        Ok(RefreshOutcome::Updated { manifest, refresh }) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "outcome": "updated",
                "providers": refresh.providers,
                "added": refresh.added,
                "skipped": refresh.skipped,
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
    use crate::llm_catalog::review::tests::{Source, catalog, manifest, provider, write_publications};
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
            let response = refresh_failure_response(RefreshFailure {
                kind,
                message: "upstream detail".to_string(),
            });
            assert_eq!(response.status(), StatusCode::BAD_GATEWAY, "{kind:?}");
            assert_eq!(body(response).await["error"], "upstream detail", "{kind:?}");
        }
    }

    #[tokio::test]
    async fn a_refusal_caused_by_the_stored_catalog_is_a_conflict() {
        let refresh = refresh_failure_response(RefreshFailure {
            kind: RefreshFailureKind::Conflict,
            message: "the built-in LLM catalog changed during the refresh; try again".to_string(),
        });
        assert_eq!(refresh.status(), StatusCode::CONFLICT);
        assert_eq!(body(refresh).await["error"], "the built-in LLM catalog changed during the refresh; try again");

        let crud = catalog_error_response(CatalogError::Conflict("custom_llm.json is not valid JSON".to_string()));
        assert_eq!(crud.status(), StatusCode::CONFLICT);
        assert_eq!(body(crud).await["error"], "custom_llm.json is not valid JSON");
    }

    #[tokio::test]
    async fn storage_failures_do_not_name_files() {
        let refresh = refresh_failure_response(RefreshFailure {
            kind: RefreshFailureKind::Storage,
            message: "failed to read /data/_storage/llm_catalog_refresh.json: denied".to_string(),
        });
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
        catalog: LlmProviderCatalog,
        refresh_url: Option<&str>,
    ) -> LlmCatalogState {
        let path = |name: &str| {
            directory
                .path()
                .join(name)
                .to_string_lossy()
                .into_owned()
        };
        let catalog = Arc::new(catalog);
        LlmCatalogState {
            refresher: refresh_url.map(|url| Arc::new(CatalogRefresher::new(url.to_string(), true, &catalog))),
            catalog,
            users: Arc::new(
                PasskeyStorage::new(path("users"), path("avatars"))
                    .await
                    .unwrap(),
            ),
            notifications: None,
            allow_insecure_source: true,
            reviewed: Arc::default(),
            pipe_store: None,
        }
    }

    async fn status_of(state: &LlmCatalogState) -> Value {
        body(
            refresh_status(State(state.clone()))
                .await
                .into_response(),
        )
        .await
    }

    async fn later(
        state: &LlmCatalogState,
        version_id: &str,
    ) -> (StatusCode, Value) {
        let response = put_off_update(
            State(state.clone()),
            Some(Extension(AuthGuardOk("admin".into()))),
            Json(LaterRequest {
                version_id: version_id.to_string(),
            }),
        )
        .await
        .into_response();
        (response.status(), body(response).await)
    }

    async fn review(state: &LlmCatalogState) -> (StatusCode, Value) {
        review_as(state, None).await
    }

    async fn review_as(
        state: &LlmCatalogState,
        context: Option<PatTenantContext>,
    ) -> (StatusCode, Value) {
        let response = review_update(State(state.clone()), context.map(Extension), None)
            .await
            .into_response();
        (response.status(), body(response).await)
    }

    #[tokio::test]
    async fn later_hides_the_waiting_update_until_a_newer_one_waits() {
        let directory = tempfile::tempdir().unwrap();
        let state = state(&directory, catalog(&directory), Some(MANIFEST_URL)).await;
        let installed = manifest(1, "https://well.example/c1.json", b"1");
        write_publications(
            &state.catalog,
            Some(&installed),
            Some(&manifest(2, "https://well.example/c2.json", b"2")),
            false,
        );

        let before = status_of(&state).await;
        assert_eq!(before["update_available"], true);
        assert_eq!(before["later"], false);
        assert_eq!(before["installed_version"], "1.0.1");
        assert_eq!(before["waiting"]["version"], "1.0.2");
        assert_eq!(before["waiting"]["version_id"], "agent-stream:2");
        assert_eq!(before["last_checked_at"], Value::Null);

        for other in ["agent-stream:1", "agent-stream:3"] {
            let (status, body) = later(&state, other).await;
            assert_eq!(status, StatusCode::CONFLICT, "{other}: {body}");
        }
        assert_eq!(status_of(&state).await["later"], false);

        let (status, body) = later(&state, "agent-stream:2").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["later_version_id"], "agent-stream:2");
        let after = status_of(&state).await;
        assert_eq!(after["update_available"], true);
        assert_eq!(after["later"], true);

        write_publications(
            &state.catalog,
            Some(&installed),
            Some(&manifest(3, "https://well.example/c3.json", b"3")),
            false,
        );
        let newer = status_of(&state).await;
        assert_eq!(newer["later"], false);
        assert_eq!(newer["waiting"]["version"], "1.0.3");
    }

    #[tokio::test]
    async fn without_a_refresh_source_nothing_waits_or_is_put_off() {
        let directory = tempfile::tempdir().unwrap();
        let state = state(&directory, catalog(&directory), None).await;
        write_publications(&state.catalog, None, Some(&manifest(2, "https://well.example/c2.json", b"2")), false);

        let status = status_of(&state).await;
        assert_eq!(status["update_available"], false);
        assert_eq!(status["waiting"], Value::Null);
        assert_eq!(
            later(&state, "agent-stream:2")
                .await
                .0,
            StatusCode::CONFLICT
        );
        assert_eq!(review(&state).await.0, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn the_review_answers_not_found_while_nothing_waits() {
        let directory = tempfile::tempdir().unwrap();
        let state = state(&directory, catalog(&directory), Some(MANIFEST_URL)).await;

        let (status, body) = review(&state).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(body["error"], "No model list update is waiting.");
    }

    #[tokio::test]
    async fn switching_on_a_provider_from_the_review_counts_and_enables_its_models() {
        let source = Source::start().await;
        let _allowed = crate::url_validation::test_service_endpoints::allow(&[source.catalog_url()]);
        let directory = tempfile::tempdir().unwrap();
        let path = directory
            .path()
            .join("llm.json");
        let switched_off = json!({
            "enabled": false,
            "added_by_refresh": true,
            "models": [{ "name": "m1", "value": "m1", "enabled": false }],
        });
        std::fs::write(
            &path,
            json!({ "providers": [provider("openai", &["gpt-4o"], json!({})), provider("mistral", &[], switched_off)] })
                .to_string(),
        )
        .unwrap();
        let state = state(&directory, LlmProviderCatalog::new(path, None).unwrap(), Some(MANIFEST_URL)).await;
        let published = source.publish(
            2,
            &json!({ "providers": [
                provider("openai", &["gpt-4o", "gpt-5"], json!({})),
                provider("mistral", &["m1", "m2"], json!({})),
            ] }),
        );
        write_publications(&state.catalog, None, Some(&published), false);

        let (status, before) = review(&state).await;
        assert_eq!(status, StatusCode::OK, "{before}");
        assert_eq!(before["version"], "1.0.2");
        assert_eq!(before["new_model_count"], 1);
        assert_eq!(before["providers"][0]["enum_value"], "openai");
        assert_eq!(before["providers"][0]["switched_on"], true);
        assert_eq!(before["providers"][1]["enum_value"], "mistral");
        assert_eq!(before["providers"][1]["switched_on"], false);
        assert_eq!(before["providers"][1]["models"], json!([{ "value": "m2", "name": "m2 name" }]));
        assert_eq!(
            state
                .catalog
                .model_enabled("mistral", "m1"),
            Some(false)
        );

        let mut mistral = state
            .catalog
            .get_provider("mistral")
            .unwrap()
            .unwrap();
        mistral["enabled"] = json!(true);
        for model in mistral["models"]
            .as_array_mut()
            .unwrap()
        {
            model["enabled"] = json!(true);
        }
        state
            .catalog
            .update_provider("mistral", mistral)
            .await
            .unwrap();
        assert_eq!(
            state
                .catalog
                .model_enabled("mistral", "m1"),
            Some(true)
        );

        let (_, after) = review(&state).await;
        assert_eq!(after["new_model_count"], 2);
        assert_eq!(after["providers"][1]["switched_on"], true);
        assert_eq!(after["removed_models"], json!([]));
        assert_eq!(after["affected_pipes"], json!([]));
    }

    #[tokio::test]
    async fn the_review_lists_installed_models_the_publication_deprecates() {
        let source = Source::start().await;
        let _allowed = crate::url_validation::test_service_endpoints::allow(&[source.catalog_url()]);
        let directory = tempfile::tempdir().unwrap();
        let state = state(&directory, catalog(&directory), Some(MANIFEST_URL)).await;
        let mut openai = provider("openai", &["gpt-4o", "gpt-5"], json!({}));
        openai["models"][0]["status"] = json!("deprecated");
        openai["models"][0]["retires_at"] = json!("2027-01-15T00:00:00Z");
        openai["models"][0]["replacement"] = json!("gpt-5");
        let published = source.publish(2, &json!({ "providers": [openai] }));
        write_publications(&state.catalog, None, Some(&published), false);

        let (status, body) = review(&state).await;

        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            body["removed_models"],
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
        assert_eq!(body["affected_pipes"], json!([]));
        assert_eq!(body["providers"][0]["models"], json!([{ "value": "gpt-5", "name": "gpt-5 name" }]));
    }

    #[tokio::test]
    async fn the_review_lists_only_affected_surfaces_the_caller_may_list() {
        let source = Source::start().await;
        let _allowed = crate::url_validation::test_service_endpoints::allow(&[source.catalog_url()]);
        let directory = tempfile::tempdir().unwrap();
        let pipes_directory = tempfile::tempdir().unwrap();
        let mut state = state(&directory, catalog(&directory), Some(MANIFEST_URL)).await;
        let pipe_store = FileSystemPipeStore::new(
            pipes_directory
                .path()
                .to_string_lossy()
                .into_owned(),
        )
        .await
        .unwrap();
        for (id, tenant) in [("own", "tenant-a"), ("foreign", "tenant-b")] {
            let pipe: crate::pipes::PipeConfig = serde_json::from_value(json!({
                "id": id,
                "name": format!("Surface {id}"),
                "tenant_id": tenant,
                "pipe_type": { "type": "llm", "provider": { "provider_type": "openai", "model": "gpt-4o" } },
                "created_at": "2026-01-01T00:00:00Z",
            }))
            .unwrap();
            pipe_store
                .save(pipe)
                .await
                .unwrap();
        }
        state.pipe_store = Some(Arc::new(pipe_store));
        let mut openai = provider("openai", &["gpt-4o", "gpt-5"], json!({}));
        openai["models"][0]["status"] = json!("deprecated");
        openai["models"][0]["retires_at"] = json!("2027-01-15T00:00:00Z");
        openai["models"][0]["replacement"] = json!("gpt-5");
        let published = source.publish(2, &json!({ "providers": [openai] }));
        write_publications(&state.catalog, None, Some(&published), false);
        let pipe_ids = |body: &Value| -> Vec<String> {
            body["affected_pipes"]
                .as_array()
                .unwrap()
                .iter()
                .map(|pipe| {
                    pipe["pipe_id"]
                        .as_str()
                        .unwrap()
                        .to_string()
                })
                .collect()
        };

        let (status, appliance) = review_as(&state, None).await;
        let (_, scoped) = review_as(
            &state,
            Some(PatTenantContext {
                token_id: "token-a".to_string(),
                tenant_id: "tenant-a".to_string(),
            }),
        )
        .await;

        assert_eq!(status, StatusCode::OK, "{appliance}");
        assert_eq!(pipe_ids(&appliance), vec!["own".to_string(), "foreign".to_string()]);
        assert_eq!(pipe_ids(&scoped), vec!["own".to_string()]);
    }

    #[tokio::test]
    async fn other_catalog_errors_keep_their_message() {
        let response = catalog_error_response(CatalogError::NotFound("openai".to_string()));
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert_eq!(body(response).await["error"], CatalogError::NotFound("openai".to_string()).to_string());
    }
}
