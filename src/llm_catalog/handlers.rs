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
    CatalogRefresher, RefreshFailure, RefreshFailureKind, RefreshOutcome, reset_sequence, rollback_catalog,
    update_available,
};
use super::store::{CatalogError, LlmProviderCatalog};
use crate::auth::storage::PasskeyStorage;
use crate::auth_manager::middleware::AuthGuardOk;
use crate::integrations::FileSystemNotificationStore;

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
}

/// Mark read the update notifications an accepted publication settles. A
/// failure leaves them unread and is logged; the refresh still succeeds.
async fn settle_update_notifications(
    state: &LlmCatalogState,
    accepted_sequence: u64,
) {
    let Some(store) = state.notifications.as_ref() else {
        return;
    };
    match mark_update_notifications_read(store.as_ref(), &state.users, accepted_sequence).await {
        Ok(marked) => info!(marked, accepted_sequence, "Model list update notifications marked read"),
        Err(e) => tracing::warn!(error = %e, "Model list update notifications could not be marked read"),
    }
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

/// GET /api/v1/llm-providers/refresh
///
/// Report whether a refresh is configured (a non-empty `llm_catalog.refresh_url`),
/// whether the last update check recorded a publication to install, and
/// whether `llm.json.bak` exists, so the dashboard shows each action only when
/// a click can succeed.
pub async fn refresh_status(State(state): State<LlmCatalogState>) -> impl IntoResponse {
    let available = state.refresher.is_some();
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "available": available,
            "update_available": available && update_available(&state.catalog),
            "rollback_available": state.catalog.has_backup(),
        })),
    )
        .into_response()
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
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "No refresh source configured. Set `llm_catalog.refresh_url` in agent-stream.json."
            })),
        )
            .into_response();
    };

    let result = refresher
        .refresh(&state.catalog)
        .await;
    if let Ok(RefreshOutcome::Updated { manifest, .. } | RefreshOutcome::Unchanged { manifest }) = &result {
        settle_update_notifications(&state, manifest.publication_sequence).await;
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

    #[tokio::test]
    async fn other_catalog_errors_keep_their_message() {
        let response = catalog_error_response(CatalogError::NotFound("openai".to_string()));
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert_eq!(body(response).await["error"], CatalogError::NotFound("openai".to_string()).to_string());
    }
}
