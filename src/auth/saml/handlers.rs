use axum::{
    Form, Json,
    extract::State,
    http::{HeaderMap, StatusCode, header::SET_COOKIE},
    response::{Html, IntoResponse, Redirect, Response},
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tracing::{error, info};

use super::service::{SamlService, assertion_attributes};
use super::user_provisioning::{RoleUnmapped, UserNotApproved, UsernameTaken, provision_user_from_saml};
use crate::auth::session::SessionManager;
use crate::auth::session_cookie::{
    SAML_CORRELATION_COOKIE_NAME, build_saml_correlation_cookie, clear_saml_correlation_cookie,
};
use crate::auth::session_finalizer::{
    AuthenticatedPrincipal, SessionFinalizationError, SessionFinalizer, SessionManagerFinalizer,
};
use crate::auth::sign_in_pages::{login_success_page, sign_in_error_page};
use crate::auth::storage::PasskeyStorage;

/// Lifetime of the SAML correlation cookie, matching the AuthnRequest TTL.
const SAML_CORRELATION_TTL_SECS: u64 = 5 * 60;

/// SAML state for authentication
#[derive(Clone)]
pub struct SamlState {
    /// SAML service instance
    pub saml_service: Arc<SamlService>,

    /// Storage for user data
    pub storage: Arc<PasskeyStorage>,

    /// Session manager
    pub session_manager: Arc<SessionManager>,

    /// Path to avatars storage
    pub avatars_storage_path: String,

    /// Optional notification store for sending notifications
    pub notification_store: Arc<tokio::sync::RwLock<Option<Arc<crate::integrations::FileSystemNotificationStore>>>>,

    /// Terms enforcement for human authentication.
    pub terms_manager: Arc<crate::terms::TermsManager>,
}

/// SAML login request (POST form from Azure AD)
#[derive(Debug, Deserialize)]
pub struct SamlLoginForm {
    #[serde(rename = "SAMLResponse")]
    pub saml_response: String,

    #[serde(rename = "RelayState")]
    #[allow(dead_code)]
    pub relay_state: Option<String>,
}

/// Response for successful SAML login
#[derive(Debug, Serialize)]
#[allow(dead_code)]
pub struct SamlLoginResponse {
    pub session_token: String,
    pub user: SamlUserInfo,
}

/// User information from SAML
#[derive(Debug, Serialize)]
#[allow(dead_code)]
pub struct SamlUserInfo {
    pub user_id: String,
    pub username: String,
    pub role: String,
}

/// Initiate SAML login (SP-initiated flow)
/// GET /saml/login
pub async fn saml_login(State(saml_state): State<Arc<SamlState>>) -> Result<Response, StatusCode> {
    info!("Initiating SAML login");

    // Create authentication request
    let (redirect_url, request_id) = saml_state
        .saml_service
        .create_authn_request()
        .map_err(|e| {
            error!("Failed to create SAML authn request: {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    // Bind this browser to the request via a correlation cookie, verified at
    // the ACS, so the response cannot be completed in a different browser.
    let cookie = build_saml_correlation_cookie(&request_id, SAML_CORRELATION_TTL_SECS);
    let mut headers = HeaderMap::new();
    headers.insert(
        SET_COOKIE,
        cookie.parse().map_err(|e| {
            error!("Failed to build SAML correlation cookie: {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?,
    );

    // Redirect to IdP, carrying the correlation cookie.
    Ok((headers, Redirect::to(&redirect_url)).into_response())
}

/// Assertion Consumer Service - receives SAML response from Azure AD
/// POST /saml/acs
pub async fn saml_acs(
    State(saml_state): State<Arc<SamlState>>,
    headers: HeaderMap,
    Form(form): Form<SamlLoginForm>,
) -> Result<Response, SessionFinalizationError> {
    info!("Processing SAML response at ACS endpoint");

    // The AuthnRequest id this browser started with (correlation cookie).
    // The id is `_<uuid-v4>` (URL-safe), compared against the raw id echoed
    // back in `Response@InResponseTo`.
    let expected_request_id = crate::auth::session_cookie::request_cookie(&headers, SAML_CORRELATION_COOKIE_NAME);

    // Validate SAML response and extract assertion
    let assertion = saml_state
        .saml_service
        .validate_response(&form.saml_response, expected_request_id.as_deref())
        .map_err(|e| {
            error!("SAML response validation failed: {}", e);
            StatusCode::UNAUTHORIZED
        })?;

    let attributes = assertion_attributes(&assertion);

    // Provision or update user
    let user = match provision_user_from_saml(
        &saml_state.storage,
        &attributes,
        saml_state
            .saml_service
            .config(),
        &saml_state.avatars_storage_path,
    )
    .await
    {
        Ok(user) => user,
        Err(e) => {
            error!("Failed to provision user from SAML: {}", e);
            end_sessions_of_unmapped_user(&saml_state.session_manager, &e).await;
            return match provisioning_refusal(&e) {
                Some(response) => Ok(response),
                None => Err(StatusCode::INTERNAL_SERVER_ERROR.into()),
            };
        }
    };

    let finalized_session = SessionManagerFinalizer::new(
        saml_state
            .session_manager
            .clone(),
        saml_state
            .terms_manager
            .clone(),
    )
    .finalize_session(AuthenticatedPrincipal::new(user.username.clone(), user.user_id.clone()))
    .await?;

    // Trigger user.login integration (async, non-blocking)
    let notif_store_guard = saml_state
        .notification_store
        .read()
        .await;
    if let Some(notif_store) = notif_store_guard.as_ref() {
        let notif = notif_store.clone();
        let user_clone = user.clone();
        crate::observability::spawn_traced_task("integration.user_login", async move {
            crate::integrations::trigger_user_login(notif.as_ref(), &user_clone).await;
        });
    }
    drop(notif_store_guard);

    info!("SAML login successful for user: {} (role: {:?})", user.username, user.role);

    tracing::info!("Setting SAML session cookie");

    let (csp, html) = login_success_page(&finalized_session.session_token, "/");

    // Clear the single-use correlation cookie now that login has completed.
    let mut headers = finalized_session.headers;
    if let Ok(clear) = clear_saml_correlation_cookie().parse() {
        headers.append(SET_COOKIE, clear);
    }
    headers.insert(axum::http::header::CONTENT_SECURITY_POLICY, csp);

    Ok((headers, Html(html)).into_response())
}

/// Serve SAML metadata
/// GET /saml/metadata
pub async fn saml_metadata(State(saml_state): State<Arc<SamlState>>) -> Result<Response, StatusCode> {
    info!("Serving SAML metadata");

    let metadata = saml_state
        .saml_service
        .generate_metadata()
        .map_err(|e| {
            error!("Failed to generate SAML metadata: {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    Ok(([(axum::http::header::CONTENT_TYPE, "application/xml")], metadata).into_response())
}

/// SAML logout endpoint
/// POST /saml/logout
pub async fn saml_logout(
    State(saml_state): State<Arc<SamlState>>,
    headers: axum::http::HeaderMap,
) -> impl IntoResponse {
    info!("Processing SAML logout");

    if let Some(token) = crate::auth_manager::middleware::extract_session_token_from_headers(&headers) {
        saml_state
            .session_manager
            .remove_session(&token)
            .await;
        info!("Session deleted");
    }

    let session_cookie =
        match axum::http::header::HeaderValue::from_str(&crate::auth::session_cookie::clear_session_cookie()) {
            Ok(value) => value,
            Err(err) => {
                error!("Failed to serialize session cookie header: {}", err);
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }
        };

    let mut response_headers = axum::http::header::HeaderMap::new();
    response_headers.insert(axum::http::header::SET_COOKIE, session_cookie);

    (response_headers, StatusCode::OK).into_response()
}

/// Check SAML authentication status
/// GET /auth/check
pub async fn saml_check_auth(
    headers: axum::http::HeaderMap,
    axum::Extension(session_manager): axum::Extension<Arc<SessionManager>>,
    axum::Extension(terms_manager): axum::Extension<Arc<crate::terms::TermsManager>>,
) -> Response {
    let Some(session_token) = crate::auth_manager::middleware::extract_session_token_from_headers(&headers) else {
        tracing::debug!("Auth check: No session token found in Authorization header or cookie");
        return StatusCode::UNAUTHORIZED.into_response();
    };

    tracing::debug!("Auth check: Validating session token");

    // Validate session
    match session_manager
        .validate_session_record(&session_token)
        .await
    {
        Some(session) => {
            let consent_required = if session.terms_gate == crate::auth::session::TermsSessionGate::ConsentPending {
                match terms_manager
                    .status(&session.user_id, crate::terms::AcceptanceContext::Login)
                    .await
                {
                    Ok(status) => status.consent_required,
                    Err(error) => return error.into_response(),
                }
            } else {
                false
            };
            tracing::info!("Auth check: Session valid for user {} ({})", session.username, session.user_id);
            Json(serde_json::json!({
                "authenticated": true,
                "username": session.username,
                "user_id": session.user_id,
                "consent_required": consent_required,
                "terms_enabled": terms_manager.is_enabled()
            }))
            .into_response()
        }
        None => {
            tracing::warn!("Auth check: Session validation failed");
            StatusCode::UNAUTHORIZED.into_response()
        }
    }
}

/// Generic logout endpoint for SAML (compatible with frontend)
/// POST /auth/logout
pub async fn saml_logout_generic(
    headers: axum::http::HeaderMap,
    axum::Extension(session_manager): axum::Extension<Arc<SessionManager>>,
) -> impl IntoResponse {
    info!("Processing generic SAML logout");

    if let Some(token) = crate::auth_manager::middleware::extract_session_token_from_headers(&headers) {
        session_manager
            .remove_session(&token)
            .await;
        info!("Session removed");
    }

    let session_cookie =
        match axum::http::header::HeaderValue::from_str(&crate::auth::session_cookie::clear_session_cookie()) {
            Ok(value) => value,
            Err(err) => {
                error!("Failed to serialize session cookie header: {}", err);
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }
        };

    let mut response_headers = axum::http::header::HeaderMap::new();
    response_headers.insert(axum::http::header::SET_COOKIE, session_cookie);

    (response_headers, StatusCode::OK).into_response()
}

/// End the dashboard sessions of an existing user whose sign-in was refused for having no mapped role.
async fn end_sessions_of_unmapped_user(
    session_manager: &SessionManager,
    error: &anyhow::Error,
) {
    let Some(user_id) = error
        .downcast_ref::<RoleUnmapped>()
        .and_then(|unmapped| {
            unmapped
                .existing_user_id
                .as_deref()
        })
    else {
        return;
    };
    let ended = session_manager
        .remove_sessions_for_user(user_id)
        .await;
    info!(user_id, ended, "Ended the sessions of a user whose SAML sign-in has no mapped role");
}

/// The readable page (403, no session cookie) that answers a sign-in refused
/// while provisioning, since the browser lands here straight from the IdP. An
/// unexpected failure has none.
fn provisioning_refusal(error: &anyhow::Error) -> Option<Response> {
    let message = if let Some(limit) = error.downcast_ref::<crate::config::LimitExceeded>() {
        limit.message()
    } else if error
        .downcast_ref::<UserNotApproved>()
        .is_some()
        || error
            .downcast_ref::<UsernameTaken>()
            .is_some()
        || error
            .downcast_ref::<RoleUnmapped>()
            .is_some()
    {
        "This account is not allowed to sign in.".to_string()
    } else {
        return None;
    };
    Some((StatusCode::FORBIDDEN, Html(sign_in_error_page(&message))).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_user_who_is_not_approved_has_a_taken_username_or_no_mapped_role_gets_a_403_page_and_no_session() {
        for refusal in [
            anyhow::Error::new(UserNotApproved),
            anyhow::Error::new(UsernameTaken),
            anyhow::Error::new(RoleUnmapped { existing_user_id: None }),
        ] {
            let response = provisioning_refusal(&refusal).expect("a refusal has a page");

            assert_eq!(response.status(), StatusCode::FORBIDDEN);
            assert!(
                response
                    .headers()
                    .get(SET_COOKIE)
                    .is_none()
            );
        }
    }

    #[tokio::test]
    async fn a_refused_returning_user_loses_their_sessions_and_others_keep_theirs() {
        let sessions = SessionManager::new();
        let refused = sessions
            .create_session("bob".into(), "user-b".into())
            .await;
        let other = sessions
            .create_session("carol".into(), "user-c".into())
            .await;

        end_sessions_of_unmapped_user(
            &sessions,
            &anyhow::Error::new(RoleUnmapped {
                existing_user_id: Some("user-b".into()),
            }),
        )
        .await;

        assert!(
            sessions
                .validate_session(&refused)
                .await
                .is_none()
        );
        assert!(
            sessions
                .validate_session(&other)
                .await
                .is_some()
        );
    }

    #[tokio::test]
    async fn a_refusal_with_no_existing_user_or_another_error_ends_no_session() {
        let sessions = SessionManager::new();
        let token = sessions
            .create_session("bob".into(), "user-b".into())
            .await;

        end_sessions_of_unmapped_user(&sessions, &anyhow::Error::new(RoleUnmapped { existing_user_id: None })).await;
        end_sessions_of_unmapped_user(&sessions, &anyhow::anyhow!("disk full")).await;

        assert!(
            sessions
                .validate_session(&token)
                .await
                .is_some()
        );
    }

    #[tokio::test]
    async fn an_auth_check_handler_logs_no_part_of_the_session_token() {
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            "Bearer tOkEnPrEfIx-unknown-session"
                .parse()
                .unwrap(),
        );

        let (logs, response) = crate::observability::log_capture::capture_logs(saml_check_auth(
            headers,
            axum::Extension(Arc::new(SessionManager::new())),
            axum::Extension(Arc::new(crate::terms::TermsManager::disabled())),
        ))
        .await;

        let handler_logs: Vec<&str> = logs
            .lines()
            .filter(|line| line.contains("auth::saml::handlers"))
            .collect();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(handler_logs.len(), 2, "the check and its failure are still logged: {logs}");
        assert!(
            handler_logs
                .iter()
                .all(|line| !line.contains("tOkEnPrE")),
            "a session token prefix reached the logs: {logs}"
        );
    }

    #[test]
    fn an_unexpected_provisioning_failure_has_no_refusal_page() {
        assert!(provisioning_refusal(&anyhow::anyhow!("disk full")).is_none());
    }
}
