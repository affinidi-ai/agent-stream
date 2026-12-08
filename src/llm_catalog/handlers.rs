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

use super::install::PostInstall;
use super::refresh::{
    CatalogRefresher, RefreshFailure, RefreshFailureKind, RefreshOutcome, installed_publication, pending_publication,
    reset_sequence, rollback_catalog,
};
use super::review::{UpdateMode, read_record, set_update_mode};
use super::store::{CatalogError, LlmProviderCatalog};
use crate::auth_manager::middleware::AuthGuardOk;

#[derive(Clone)]
pub struct LlmCatalogState {
    pub catalog: Arc<LlmProviderCatalog>,
    /// Install from the manifest at `llm_catalog.refresh_url`. `None`
    /// disables the refresh action.
    pub(crate) refresher: Option<Arc<CatalogRefresher>>,
    /// The steps after an install, shared with the daily check.
    pub(crate) post_install: Arc<PostInstall>,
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
        RefreshFailureKind::Conflict | RefreshFailureKind::RetirementGuard | RefreshFailureKind::ManualMode => {
            (StatusCode::CONFLICT, failure.message)
        }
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

/// PUT /api/v1/llm-providers/refresh/mode
///
/// Store whether the daily check installs a newer publication itself
/// (`automatic`) or waits for a catalog editor (`manual`), and answer the new
/// refresh status. A body without a known `update_mode` answers `400`, as does
/// an appliance without a refresh source. Waits for a running refresh, so an
/// automatic install that has not written yet sees the new mode. Every change
/// is a `security_audit` event with the caller and the old and new mode.
pub async fn set_refresh_mode(
    State(state): State<LlmCatalogState>,
    caller: Option<Extension<AuthGuardOk>>,
    request: Result<Json<UpdateModeRequest>, JsonRejection>,
) -> axum::response::Response {
    if state.refresher.is_none() {
        return no_refresh_source();
    }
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
            (StatusCode::OK, Json(status_body(&state))).into_response()
        }
        Err(e) => catalog_error_response(e),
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
/// cannot cancel them once `llm.json` is replaced.
pub async fn refresh_builtin(State(state): State<LlmCatalogState>) -> impl IntoResponse {
    let Some(refresher) = state.refresher.clone() else {
        return no_refresh_source();
    };

    let result = refresher
        .refresh(&state.catalog)
        .await;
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
        let path = |name: &str| {
            directory
                .path()
                .join(name)
                .to_string_lossy()
                .into_owned()
        };
        let catalog = Arc::new(catalog(directory));
        LlmCatalogState {
            refresher: refresh_url.map(|url| Arc::new(CatalogRefresher::new(url.to_string(), true, &catalog))),
            post_install: Arc::new(PostInstall {
                catalog: catalog.clone(),
                notifications: None,
                users: Arc::new(
                    PasskeyStorage::new(path("users"), path("avatars"))
                        .await
                        .unwrap(),
                ),
                rbac: Arc::new(RbacConfig::default()),
                pipe_store: None,
            }),
            catalog,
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

        let response = refresh_builtin(State(state.clone()))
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
        let response = refresh_builtin(State(state))
            .await
            .into_response();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn other_catalog_errors_keep_their_message() {
        let response = catalog_error_response(CatalogError::NotFound("openai".to_string()));
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert_eq!(body(response).await["error"], CatalogError::NotFound("openai".to_string()).to_string());
    }
}
