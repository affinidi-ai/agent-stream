//! WebSocket support for real-time dashboard updates

use axum::{
    Extension,
    extract::{
        Query, State,
        ws::{Message, WebSocket, WebSocketUpgrade},
    },
    http::{
        HeaderMap, StatusCode,
        header::{AUTHORIZATION, COOKIE, ORIGIN},
    },
    response::{IntoResponse, Response},
};
use futures::{sink::SinkExt, stream::StreamExt};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use tokio::sync::{RwLock, broadcast};
use tracing::{debug, error, info, warn};

use crate::gate::Gate;

/// The largest message, and frame, the dashboard WebSocket reads from a
/// client. A client only ever sends a subscribe command of a few hundred
/// bytes; anything larger ends the connection before it is buffered whole or
/// parsed.
const MAX_CLIENT_MESSAGE_BYTES: usize = 64 * 1024;

/// Bound what the server reads from a dashboard WebSocket client.
fn bounded(ws: WebSocketUpgrade) -> WebSocketUpgrade {
    ws.max_message_size(MAX_CLIENT_MESSAGE_BYTES)
        .max_frame_size(MAX_CLIENT_MESSAGE_BYTES)
}

/// WebSocket update message types
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WsUpdate {
    /// New identity was created
    IdentityCreated { identity: serde_json::Value },
    /// Identity was updated (e.g., last_used timestamp)
    IdentityUpdated { identity: serde_json::Value },
    /// Metrics were updated
    MetricsUpdated { metrics: serde_json::Value },
    /// New log entry
    LogEntry { entry: String },
    /// Agent payload captured for a channel
    PayloadCaptured {
        channel: String,
        config_id: String,
        payload: serde_json::Value,
        response_payload: Option<serde_json::Value>,
        outbound_request: Box<Option<serde_json::Value>>,
        inbound_response: Box<Option<serde_json::Value>>,
        timestamp: String,
        validation_status: String,
        validation_error: Option<String>,
        derived_schema: Box<serde_json::Value>,
        /// Active surface variant alias resolved during request handling.
        /// `None` when the channel has no variants or the call site has no
        /// variant context.
        #[serde(skip_serializing_if = "Option::is_none")]
        variant_alias: Option<String>,
    },
    /// Temporary channel expired and was deleted
    ChannelExpired { config_id: String, channel_name: String },
    /// Onboarding attempt received
    OnboardingAttempt { session_id: String, payload: serde_json::Value, timestamp: String },
    /// Full dashboard refresh needed
    RefreshDashboard,
    /// Pre-computed dashboard delta pushed from server.
    /// Holds a pre-serialized JSON string wrapped in Arc so broadcast
    /// clones are cheap (pointer copy instead of deep-cloning the payload).
    #[serde(skip)]
    DashboardDelta { json: Arc<String> },
}

/// What one WebSocket connection may receive, decided from the user's role
/// when it connects and refreshed on each keep-alive ping ([`WsRecheck`]). Every connection gets the same broadcasts, so each
/// [`WsUpdate`] is checked against this before it is sent. A signed-in
/// session has no tenant, so delivery is scoped by permission, not tenant.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct WsAccess {
    /// `dashboard.view`: identities, metrics and dashboard deltas.
    dashboard: bool,
    /// `logs.view`: the log section of a delta and log-activity pings.
    logs: bool,
    /// `surfaces.capture`: captured request and response bodies of surface
    /// traffic, and onboarding payloads.
    captures: bool,
}

impl WsAccess {
    /// The access of `user_id` under `guard`; anything that cannot be
    /// checked counts as no access.
    pub(crate) async fn for_user(
        guard: Option<&crate::auth_manager::middleware::RbacGuard>,
        user_id: &str,
    ) -> Self {
        let Some(guard) = guard else {
            return Self::default();
        };
        let allows = |feature| async move {
            guard
                .allows(user_id, None, feature)
                .await
                .unwrap_or(false)
        };
        Self {
            dashboard: allows(crate::rbac::Feature::DashboardView).await,
            logs: allows(crate::rbac::Feature::LogsView).await,
            captures: allows(crate::rbac::Feature::SurfacesCapture).await,
        }
    }

    /// Whether this connection may receive `update`.
    fn admits(
        &self,
        update: &WsUpdate,
    ) -> bool {
        match update {
            WsUpdate::PayloadCaptured { .. } | WsUpdate::OnboardingAttempt { .. } => self.captures,
            WsUpdate::LogEntry { .. } => self.logs,
            WsUpdate::IdentityCreated { .. }
            | WsUpdate::IdentityUpdated { .. }
            | WsUpdate::MetricsUpdated { .. }
            | WsUpdate::ChannelExpired { .. }
            | WsUpdate::DashboardDelta { .. } => self.dashboard,
            WsUpdate::RefreshDashboard => true,
        }
    }
}

/// What an authenticated connection re-checks on each keep-alive ping, so an
/// open socket does not keep the permissions it had when it connected: its
/// session must still be valid (a role change, disable or logout revokes it),
/// and its access follows the user's current role.
pub(crate) struct WsRecheck {
    session_mgr: Arc<crate::auth::SessionManager>,
    token: String,
    guard: crate::auth_manager::middleware::RbacGuard,
}

impl WsRecheck {
    /// The connection's current access, or `None` once its session is gone.
    async fn current_access(&self) -> Option<WsAccess> {
        let session = self
            .session_mgr
            .validate_session_record(&self.token)
            .await?;
        Some(WsAccess::for_user(Some(&self.guard), &session.user_id).await)
    }
}

/// WebSocket state shared across connections
#[derive(Clone)]
pub struct WsState {
    tx: broadcast::Sender<WsUpdate>,
}

impl WsState {
    /// Create a new WebSocket state with a broadcast channel
    ///
    /// # Arguments
    /// * `buffer_size` - Capacity of the broadcast channel (default: 500)
    pub fn new(buffer_size: usize) -> Self {
        // Configurable buffer size to handle high-traffic scenarios
        // Prevents message drops during payload capture bursts
        let (tx, _rx) = broadcast::channel(buffer_size);
        Self { tx }
    }

    /// Broadcast an update to all connected WebSocket clients
    pub fn broadcast(
        &self,
        update: WsUpdate,
    ) {
        let _ = self.tx.send(update);
    }

    /// Get a receiver for updates
    pub fn subscribe(&self) -> broadcast::Receiver<WsUpdate> {
        self.tx.subscribe()
    }

    /// Number of active WebSocket subscribers
    pub fn receiver_count(&self) -> usize {
        self.tx.receiver_count()
    }
}

/// Per-connection subscription controlling which delta sections to receive.
/// When `sections` is empty, all sections are forwarded (backward compatible).
struct WsSubscription {
    sections: HashSet<String>,
}

impl WsSubscription {
    fn new() -> Self {
        Self { sections: HashSet::new() }
    }

    /// Returns true if the client is interested in `section`.
    /// An empty set means "all sections".
    fn wants(
        &self,
        section: &str,
    ) -> bool {
        self.sections.is_empty()
            || self
                .sections
                .contains(section)
    }

    /// Returns true when no filtering is needed (all sections wanted).
    fn wants_all(&self) -> bool {
        self.sections.is_empty()
    }
}

/// Filter a pre-serialized dashboard_delta JSON to only include the
/// sections the client subscribed to and may read: the `logs` section needs
/// `logs.view`, and each channel's `latest_payload` needs `surfaces.capture`.
/// Returns `None` if the filtered delta would have zero change sections
/// (nothing to send).
fn filter_delta_json(
    json: &str,
    sub: &WsSubscription,
    access: &WsAccess,
) -> Option<String> {
    let mut value: serde_json::Value = serde_json::from_str(json).ok()?;
    let changes = value
        .get_mut("delta")?
        .get_mut("changes")?
        .as_object_mut()?;

    changes.retain(|key, _| sub.wants(key) && (access.logs || key != "logs"));
    if !access.captures
        && let Some(channels) = changes.get_mut("channels")
    {
        for list in ["added", "updated"] {
            let Some(entries) = channels
                .get_mut(list)
                .and_then(serde_json::Value::as_array_mut)
            else {
                continue;
            };
            for entry in entries {
                if let Some(entry) = entry.as_object_mut() {
                    entry.remove("latest_payload");
                }
            }
        }
    }

    if changes.is_empty() {
        return None; // Nothing left after filtering
    }

    serde_json::to_string(&value).ok()
}

/// The dashboard delta to send one connection: the broadcast unchanged when
/// the connection wants every section and may read all of them, otherwise
/// [`filter_delta_json`]'s result.
fn delta_for_connection(
    json: &str,
    sub: &WsSubscription,
    access: &WsAccess,
) -> Option<String> {
    if sub.wants_all() && access.logs && access.captures {
        return Some(json.to_owned());
    }
    filter_delta_json(json, sub, access)
}

/// Message sent by a client to configure its subscription.
#[derive(Deserialize)]
struct SubscribeMessage {
    /// Delta sections the client wants.  Empty or absent = all.
    #[serde(default)]
    sections: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionTokenSource {
    AuthorizationHeader,
    Cookie,
    QueryParameter,
}

impl SessionTokenSource {
    fn requires_origin(self) -> bool {
        matches!(self, Self::Cookie)
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::AuthorizationHeader => "authorization_header",
            Self::Cookie => "session_cookie",
            Self::QueryParameter => "query_parameter",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SessionToken {
    token: String,
    source: SessionTokenSource,
}

/// WebSocket handler (unauthenticated - for backward compatibility). Its
/// clients know no user, so they receive only refresh notices and fetch
/// everything else over the authenticated HTTP API.
pub async fn ws_handler(
    ws: WebSocketUpgrade,
    State(state): State<crate::observability::DashboardState>,
) -> impl IntoResponse {
    let ws_state = state.ws_state.clone();
    bounded(ws).on_upgrade(move |socket| handle_socket(socket, ws_state, None, WsAccess::default(), None))
}

/// Authenticated WebSocket handler - requires valid session
pub async fn ws_handler_authenticated(
    ws: WebSocketUpgrade,
    State(state): State<crate::observability::DashboardState>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
    Extension(session_mgr): Extension<Arc<crate::auth::SessionManager>>,
    Extension(terms_manager): Extension<Arc<crate::terms::TermsManager>>,
    Extension(rbac_guard): Extension<crate::auth_manager::middleware::RbacGuard>,
) -> Response {
    debug!("WebSocket connection attempt received");

    let Some(session_token) = extract_session_token(&headers, &params) else {
        warn!("WebSocket auth failed: missing session token");
        return (StatusCode::UNAUTHORIZED, "Missing session token".to_string()).into_response();
    };

    if session_token.source == SessionTokenSource::QueryParameter {
        warn!("Rejected WebSocket query-string token authentication attempt");
        return (
            StatusCode::BAD_REQUEST,
            "Query-string token authentication is not supported for WebSocket connections".to_string(),
        )
            .into_response();
    }

    let allowed_origins = build_allowed_websocket_origins(state.network_config.as_ref());
    if let Err(rejection) = validate_websocket_origin(&headers, &allowed_origins, session_token.source) {
        return rejection.into_response();
    }

    let Some(session) = session_mgr
        .validate_session_record(&session_token.token)
        .await
    else {
        warn!("WebSocket auth failed: invalid or expired session via {}", session_token.source.as_str());
        return (StatusCode::UNAUTHORIZED, "Invalid or expired session".to_string()).into_response();
    };
    if let Gate::Deny(denial) = verify_websocket_terms(&session, &terms_manager).await {
        return denial.into_response();
    }

    let username = session.username;
    let user_id = session.user_id;

    info!(
        "WebSocket connection authenticated for user: {} ({}) via {}",
        username,
        user_id,
        session_token.source.as_str()
    );

    let access = WsAccess::for_user(Some(&rbac_guard), &user_id).await;
    let recheck = WsRecheck {
        session_mgr,
        token: session_token.token,
        guard: rbac_guard,
    };

    let ws_state = state.ws_state.clone();
    bounded(ws)
        .on_upgrade(move |socket| handle_socket(socket, ws_state, Some(username), access, Some(recheck)))
        .into_response()
}

/// Extract session token from Authorization header, rejected query parameters, or cookies.
/// Priority: Authorization Bearer header > rejected `token` query param > `session_token` cookie.
fn extract_session_token(
    headers: &HeaderMap,
    params: &HashMap<String, String>,
) -> Option<SessionToken> {
    if let Some(auth_header) = headers.get(AUTHORIZATION)
        && let Ok(auth_str) = auth_header.to_str()
        && let Some(token) = auth_str.strip_prefix("Bearer ")
    {
        let token = token.trim();
        if !token.is_empty() {
            return Some(SessionToken {
                token: token.to_string(),
                source: SessionTokenSource::AuthorizationHeader,
            });
        }
    }

    if let Some(token) = params.get("token") {
        let token = token.trim();
        if !token.is_empty() {
            return Some(SessionToken {
                token: token.to_string(),
                source: SessionTokenSource::QueryParameter,
            });
        }
    }

    if let Some(cookie_header) = headers.get(COOKIE)
        && let Ok(cookie_str) = cookie_header.to_str()
    {
        for cookie in cookie_str.split(';') {
            let parts: Vec<&str> = cookie
                .trim()
                .splitn(2, '=')
                .collect();
            if parts.len() == 2 && parts[0] == crate::auth::session_cookie::SESSION_COOKIE_NAME {
                let token = parts[1].trim();
                if !token.is_empty() {
                    return Some(SessionToken {
                        token: token.to_string(),
                        source: SessionTokenSource::Cookie,
                    });
                }
            }
        }
    }

    None
}

/// Why a dashboard WebSocket was refused at the Terms gate.
enum TermsDenial {
    /// The user's Terms acceptance could not be read.
    Status(crate::terms::TermsError),
    /// The user must accept the Terms before connecting.
    AcceptanceRequired,
}

impl IntoResponse for TermsDenial {
    fn into_response(self) -> Response {
        match self {
            Self::Status(error) => error.into_response(),
            Self::AcceptanceRequired => (
                StatusCode::FORBIDDEN,
                axum::Json(crate::terms::TermsErrorBody {
                    code: "TERMS_ACCEPTANCE_REQUIRED".to_string(),
                    required_terms: None,
                }),
            )
                .into_response(),
        }
    }
}

async fn verify_websocket_terms(
    session: &crate::auth::session::Session,
    manager: &crate::terms::TermsManager,
) -> Gate<TermsDenial> {
    if session.terms_gate != crate::auth::session::TermsSessionGate::ConsentPending {
        return Gate::Continue;
    }
    let status = match manager
        .status(&session.user_id, crate::terms::AcceptanceContext::Login)
        .await
    {
        Ok(status) => status,
        Err(error) => return Gate::Deny(TermsDenial::Status(error)),
    };
    if websocket_terms_required(session.terms_gate, status.consent_required) {
        return Gate::Deny(TermsDenial::AcceptanceRequired);
    }
    Gate::Continue
}

fn websocket_terms_required(
    gate: crate::auth::session::TermsSessionGate,
    consent_required: bool,
) -> bool {
    gate == crate::auth::session::TermsSessionGate::ConsentPending && consent_required
}

fn build_allowed_websocket_origins(network_config: &crate::config::NetworkConfig) -> HashSet<String> {
    let mut allowed_origins = HashSet::new();

    for origin in &network_config.cors {
        if let Some(origin) = normalize_origin(origin) {
            allowed_origins.insert(origin);
        }
    }

    if let Some(origin) = normalize_origin(
        &network_config
            .webauthn
            .external_origin,
    ) {
        allowed_origins.insert(origin);
    }

    allowed_origins
}

fn validate_websocket_origin(
    headers: &HeaderMap,
    allowed_origins: &HashSet<String>,
    token_source: SessionTokenSource,
) -> Result<(), (StatusCode, String)> {
    let origin = headers
        .get(ORIGIN)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty());

    if token_source.requires_origin() && origin.is_none() {
        warn!("Rejected WebSocket cookie-auth request without Origin header");
        return Err((StatusCode::FORBIDDEN, "Missing Origin header".to_string()));
    }

    let Some(origin) = origin else {
        return Ok(());
    };

    let origin = normalize_origin(origin).ok_or_else(|| {
        warn!("Rejected WebSocket request with invalid Origin header");
        (StatusCode::FORBIDDEN, "Invalid Origin header".to_string())
    })?;

    if allowed_origins.contains(&origin) {
        return Ok(());
    }

    warn!("Rejected WebSocket request from non-allowlisted origin: {}", origin);
    Err((StatusCode::FORBIDDEN, "Origin not allowed".to_string()))
}

fn normalize_origin(origin: &str) -> Option<String> {
    let parsed = url::Url::parse(origin).ok()?;
    match parsed.origin() {
        url::Origin::Opaque(_) => None,
        origin => Some(origin.ascii_serialization()),
    }
}

/// Handle a WebSocket connection
async fn handle_socket(
    socket: WebSocket,
    state: Arc<WsState>,
    username: Option<String>,
    mut access: WsAccess,
    recheck: Option<WsRecheck>,
) {
    let (mut sender, mut receiver) = socket.split();
    let mut rx = state.subscribe();

    // Per-connection subscription – shared between send & recv tasks.
    let subscription = Arc::new(RwLock::new(WsSubscription::new()));

    // Send initial connection confirmation
    if let Err(e) = sender
        .send(Message::Text(
            serde_json::json!({
                "type": "connected",
                "message": "WebSocket connection established"
            })
            .to_string()
            .into(),
        ))
        .await
    {
        error!("Failed to send connection confirmation: {}", e);
        return;
    }

    if let Some(ref user) = username {
        debug!("WebSocket client connected (user: {})", user);
    } else {
        debug!("WebSocket client connected (unauthenticated)");
    }

    // Spawn a task to handle outgoing messages and keep-alive pings
    let send_sub = Arc::clone(&subscription);
    let mut send_task = tokio::spawn(async move {
        let mut ping_interval = tokio::time::interval(tokio::time::Duration::from_secs(30));
        ping_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                // Handle broadcast updates
                update_result = rx.recv() => {
                    match update_result {
                        Ok(update) => {
                            if !access.admits(&update) {
                                continue;
                            }
                            // DashboardDelta is already serialized; apply per-client
                            // section filtering before forwarding.
                            let msg = match &update {
                                WsUpdate::DashboardDelta { json } => {
                                    let sub = send_sub.read().await;
                                    match delta_for_connection(json, &sub, &access) {
                                        Some(delta) => Message::Text(delta.into()),
                                        None => continue, // Nothing left after filtering
                                    }
                                }
                                other => match serde_json::to_string(other) {
                                    Ok(json) => Message::Text(json.into()),
                                    Err(e) => {
                                        error!("Failed to serialize update: {}", e);
                                        continue;
                                    }
                                },
                            };

                            if sender.send(msg).await.is_err() {
                                break;
                            }
                        }
                        Err(_) => break, // Channel closed
                    }
                }
                // Send periodic pings to keep connection alive
                _ = ping_interval.tick() => {
                    if let Some(recheck) = &recheck {
                        match recheck.current_access().await {
                            Some(current) => access = current,
                            None => {
                                debug!("Closing WebSocket: its session was revoked or expired");
                                break;
                            }
                        }
                    }
                    if sender.send(Message::Ping("ping".into())).await.is_err() {
                        break;
                    }
                    debug!("Sent WebSocket ping");
                }
            }
        }
    });

    // Handle incoming messages from client (ping/pong, close, and subscribe)
    let recv_sub = Arc::clone(&subscription);
    let recv_username = username.clone();
    let mut recv_task = tokio::spawn(async move {
        while let Some(Ok(msg)) = receiver.next().await {
            match msg {
                Message::Text(text) => {
                    // Try to parse as a subscribe command
                    if let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) {
                        if value
                            .get("type")
                            .and_then(|t| t.as_str())
                            == Some("subscribe")
                        {
                            if let Ok(sub_msg) = serde_json::from_value::<SubscribeMessage>(value) {
                                let sections: HashSet<String> = sub_msg
                                    .sections
                                    .into_iter()
                                    .collect();
                                let label = if sections.is_empty() {
                                    "all".to_string()
                                } else {
                                    sections
                                        .iter()
                                        .cloned()
                                        .collect::<Vec<_>>()
                                        .join(", ")
                                };
                                debug!(
                                    "WebSocket client {} subscribed to: [{}]",
                                    recv_username
                                        .as_deref()
                                        .unwrap_or("anon"),
                                    label,
                                );
                                recv_sub
                                    .write()
                                    .await
                                    .sections = sections;
                            } else {
                                info!(
                                    "WebSocket client {} sent subscribe but failed to parse sections",
                                    recv_username
                                        .as_deref()
                                        .unwrap_or("anon"),
                                );
                            }
                        } else {
                            debug!("Received non-subscribe text message: {}", text);
                        }
                    } else {
                        debug!("Received unparseable text message: {}", text);
                    }
                }
                Message::Ping(_) => {
                    debug!("Received WebSocket ping, responding with pong");
                }
                Message::Pong(_) => {
                    debug!("Received WebSocket pong");
                }
                Message::Close(_) => {
                    debug!("Client closed connection");
                    break;
                }
                _ => {}
            }
        }
    });

    // Wait for either task to finish
    tokio::select! {
        _ = (&mut send_task) => recv_task.abort(),
        _ = (&mut recv_task) => send_task.abort(),
    };

    if let Some(ref user) = username {
        debug!("WebSocket client disconnected (user: {})", user);
    } else {
        debug!("WebSocket client disconnected");
    }
}

#[cfg(test)]
mod tests {
    use super::verify_websocket_terms;
    use crate::gate::Gate;
    use axum::body::to_bytes;
    use axum::response::{IntoResponse, Response};

    /// The response a refused Terms gate renders.
    fn denied(gate: Gate<super::TermsDenial>) -> Response {
        match gate {
            Gate::Deny(denial) => denial.into_response(),
            Gate::Continue => panic!("expected the Terms gate to refuse the WebSocket"),
        }
    }
    use chrono::Utc;
    use tempfile::TempDir;
    fn session(terms_gate: crate::auth::session::TermsSessionGate) -> crate::auth::session::Session {
        crate::auth::session::Session {
            token: "token".to_string(),
            username: "user".to_string(),
            user_id: "user-1".to_string(),
            created_at: Utc::now(),
            expires_at: Utc::now() + chrono::Duration::minutes(5),
            terms_gate,
            oidc: None,
        }
    }

    #[tokio::test]
    async fn websocket_terms_gate_blocks_only_pending_sessions() {
        let directory = TempDir::new().unwrap();
        let manager = crate::terms::TermsManager::open(
            true,
            "did:web:gateway.example".to_string(),
            directory.path().to_path_buf(),
            Some(crate::terms::TermsVersion {
                terms_type: crate::terms::TermsType::Affinidi,
                document_id: crate::terms::AFFINIDI_TERMS_DOCUMENT_ID.to_string(),
                version_id: "v1".to_string(),
                version: "1".to_string(),
                title: "Affinidi Terms".to_string(),
                url: "https://example.com/terms".to_string(),
                requires_reconsent: true,
                published_at: Utc::now(),
                published_by: None,
            }),
        )
        .await
        .unwrap();

        let response = denied(
            verify_websocket_terms(&session(crate::auth::session::TermsSessionGate::ConsentPending), &manager).await,
        );
        assert_eq!(response.status(), axum::http::StatusCode::FORBIDDEN);
        assert!(matches!(
            verify_websocket_terms(&session(crate::auth::session::TermsSessionGate::AllowedAtLogin), &manager).await,
            Gate::Continue
        ));
    }

    #[tokio::test]
    async fn websocket_terms_gate_returns_stable_operational_failure_and_recovers() {
        let directory = TempDir::new().unwrap();
        let acceptance_dir = directory
            .path()
            .join("acceptances");
        tokio::fs::create_dir_all(&acceptance_dir)
            .await
            .unwrap();
        let corrupt_path = acceptance_dir.join("broken.json");
        tokio::fs::write(&corrupt_path, b"not json")
            .await
            .unwrap();
        let manager = crate::terms::TermsManager::open(
            true,
            "did:web:gateway.example".to_string(),
            directory.path().to_path_buf(),
            None,
        )
        .await
        .unwrap();

        for gate in [
            crate::auth::session::TermsSessionGate::AllowedAtLogin,
            crate::auth::session::TermsSessionGate::LegacyAllowed,
        ] {
            assert!(matches!(verify_websocket_terms(&session(gate), &manager).await, Gate::Continue));
        }
        let response = denied(
            verify_websocket_terms(&session(crate::auth::session::TermsSessionGate::ConsentPending), &manager).await,
        );
        assert_eq!(response.status(), axum::http::StatusCode::SERVICE_UNAVAILABLE);
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
            serde_json::json!({"code": "TERMS_OPERATIONAL_FAILURE"})
        );

        tokio::fs::remove_file(corrupt_path)
            .await
            .unwrap();
        assert!(matches!(
            verify_websocket_terms(&session(crate::auth::session::TermsSessionGate::ConsentPending), &manager).await,
            Gate::Continue
        ));
    }

    use super::{
        SessionTokenSource, build_allowed_websocket_origins, extract_session_token, normalize_origin,
        validate_websocket_origin, websocket_terms_required,
    };
    use axum::http::{
        HeaderMap, HeaderValue,
        header::{AUTHORIZATION, COOKIE, ORIGIN},
    };
    use std::collections::{HashMap, HashSet};

    #[test]
    fn websocket_terms_gate_blocks_only_outstanding_pending_sessions() {
        use crate::auth::session::TermsSessionGate;

        assert!(websocket_terms_required(TermsSessionGate::ConsentPending, true));
        assert!(!websocket_terms_required(TermsSessionGate::ConsentPending, false));
        assert!(!websocket_terms_required(TermsSessionGate::AllowedAtLogin, true));
        assert!(!websocket_terms_required(TermsSessionGate::LegacyAllowed, true));
    }

    #[test]
    fn test_extract_session_token_prefers_authorization_header() {
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, HeaderValue::from_static("Bearer bearer-token"));
        headers.insert(COOKIE, HeaderValue::from_static("session_token=cookie-token"));
        let params = HashMap::from([(String::from("token"), String::from("query-token"))]);

        let token = extract_session_token(&headers, &params).expect("token should be extracted");

        assert_eq!(token.token, "bearer-token");
        assert_eq!(token.source, SessionTokenSource::AuthorizationHeader);
    }

    #[test]
    fn test_extract_session_token_marks_query_parameter_source() {
        let headers = HeaderMap::new();
        let params = HashMap::from([(String::from("token"), String::from("query-token"))]);

        let token = extract_session_token(&headers, &params).expect("token should be extracted");

        assert_eq!(token.token, "query-token");
        assert_eq!(token.source, SessionTokenSource::QueryParameter);
    }

    #[test]
    fn test_extract_session_token_uses_cookie_when_present() {
        let mut headers = HeaderMap::new();
        headers.insert(COOKIE, HeaderValue::from_static("session_token=cookie-token"));

        let token = extract_session_token(&headers, &HashMap::new()).expect("token should be extracted");

        assert_eq!(token.token, "cookie-token");
        assert_eq!(token.source, SessionTokenSource::Cookie);
    }

    #[test]
    fn test_validate_websocket_origin_rejects_cookie_auth_without_origin() {
        let headers = HeaderMap::new();
        let err = validate_websocket_origin(&headers, &HashSet::new(), SessionTokenSource::Cookie)
            .expect_err("missing origin should be rejected");

        assert_eq!(err.0, axum::http::StatusCode::FORBIDDEN);
    }

    #[test]
    fn test_validate_websocket_origin_allows_allowlisted_cookie_origin() {
        let mut headers = HeaderMap::new();
        headers.insert(ORIGIN, HeaderValue::from_static("https://dashboard.example.com"));
        let allowed = HashSet::from([String::from("https://dashboard.example.com")]);

        let result = validate_websocket_origin(&headers, &allowed, SessionTokenSource::Cookie);

        assert!(result.is_ok());
    }

    #[test]
    fn test_validate_websocket_origin_rejects_disallowed_origin() {
        let mut headers = HeaderMap::new();
        headers.insert(ORIGIN, HeaderValue::from_static("https://evil.example.com"));
        let allowed = HashSet::from([String::from("https://dashboard.example.com")]);

        let err = validate_websocket_origin(&headers, &allowed, SessionTokenSource::Cookie)
            .expect_err("disallowed origin should be rejected");

        assert_eq!(err.0, axum::http::StatusCode::FORBIDDEN);
    }

    #[test]
    fn test_validate_websocket_origin_allows_bearer_without_origin() {
        let headers = HeaderMap::new();

        let result = validate_websocket_origin(
            &headers,
            &HashSet::from([String::from("https://dashboard.example.com")]),
            SessionTokenSource::AuthorizationHeader,
        );

        assert!(result.is_ok());
    }

    #[test]
    fn test_normalize_origin_strips_path_and_keeps_origin_only() {
        let origin = normalize_origin("https://dashboard.example.com/app/index.html").expect("origin should normalize");

        assert_eq!(origin, "https://dashboard.example.com");
    }

    #[test]
    fn test_build_allowed_websocket_origins_includes_cors_and_external_origin() {
        let network_config: crate::config::NetworkConfig = serde_json::from_value(serde_json::json!({
            "did": { "domain": "gateway.example.com" },
            "webauthn": {
                "rp_id": "gateway.example.com",
                "external_origin": "https://gateway.example.com/app"
            },
            "integration": {
                "categories": [],
                "types": []
            },
            "cors": ["https://dashboard.example.com", "https://ops.example.com/path"],
            "listeners": [],
            "routes": {}
        }))
        .expect("network config should deserialize");

        let origins = build_allowed_websocket_origins(&network_config);

        assert!(origins.contains("https://dashboard.example.com"));
        assert!(origins.contains("https://ops.example.com"));
        assert!(origins.contains("https://gateway.example.com"));
    }

    const DELTA_WITH_LOGS: &str = r#"{"type":"dashboard_delta","delta":{"timestamp":1,"changes":{"metrics":{"x":1},"logs":{"new_entries":[{"message":"secret line"}]},"channels":{"added":[{"config_id":"tenant-b-surface","latest_payload":{"prompt":"tenant B secret"}}],"updated":[{"config_id":"tenant-a-surface","latest_payload":{"prompt":"tenant A secret"}}],"removed":[]}}}}"#;

    const BASE_USER: super::WsAccess = super::WsAccess {
        dashboard: true,
        logs: false,
        captures: false,
    };
    const POWER_USER: super::WsAccess = super::WsAccess {
        dashboard: true,
        logs: false,
        captures: true,
    };
    const LOG_READER: super::WsAccess = super::WsAccess {
        dashboard: true,
        logs: true,
        captures: false,
    };

    fn changes(filtered: &str) -> serde_json::Value {
        let value: serde_json::Value = serde_json::from_str(filtered).unwrap();
        value["delta"]["changes"].clone()
    }

    #[test]
    fn a_client_without_logs_view_never_gets_the_log_section() {
        let all_sections = super::WsSubscription::new();

        let filtered = super::filter_delta_json(DELTA_WITH_LOGS, &all_sections, &POWER_USER).unwrap();

        let changes = changes(&filtered);
        assert!(changes.get("logs").is_none(), "{filtered}");
        assert_eq!(changes["metrics"]["x"], 1);
        assert!(!filtered.contains("secret line"));
    }

    #[test]
    fn a_delta_holding_only_logs_is_not_sent_to_a_client_without_logs_view() {
        let mut logs_only = super::WsSubscription::new();
        logs_only
            .sections
            .insert("logs".to_string());

        assert_eq!(super::filter_delta_json(DELTA_WITH_LOGS, &logs_only, &BASE_USER), None);
        let allowed = super::filter_delta_json(DELTA_WITH_LOGS, &logs_only, &LOG_READER).unwrap();
        assert!(allowed.contains("secret line"));
    }

    #[test]
    fn a_client_without_surfaces_capture_gets_channels_without_their_captured_payload() {
        let filtered = super::filter_delta_json(DELTA_WITH_LOGS, &super::WsSubscription::new(), &BASE_USER).unwrap();

        let changes = changes(&filtered);
        assert_eq!(changes["channels"]["added"][0]["config_id"], "tenant-b-surface");
        assert_eq!(changes["channels"]["updated"][0]["config_id"], "tenant-a-surface");
        for list in ["added", "updated"] {
            assert!(
                changes["channels"][list][0]
                    .get("latest_payload")
                    .is_none(),
                "{filtered}"
            );
        }
        assert!(!filtered.contains("tenant B secret"));
        assert!(!filtered.contains("tenant A secret"));
    }

    #[test]
    fn a_log_reader_without_surfaces_capture_never_gets_the_unfiltered_delta() {
        let sent = super::delta_for_connection(DELTA_WITH_LOGS, &super::WsSubscription::new(), &LOG_READER).unwrap();

        assert!(sent.contains("secret line"));
        assert!(!sent.contains("tenant B secret"), "{sent}");
        assert!(!sent.contains("tenant A secret"), "{sent}");
    }

    #[test]
    fn a_connection_that_may_read_everything_gets_the_delta_unchanged() {
        let everything = super::WsAccess {
            dashboard: true,
            logs: true,
            captures: true,
        };

        let sent = super::delta_for_connection(DELTA_WITH_LOGS, &super::WsSubscription::new(), &everything);

        assert_eq!(sent.as_deref(), Some(DELTA_WITH_LOGS));
    }

    #[test]
    fn a_client_with_surfaces_capture_keeps_the_captured_payload() {
        let filtered = super::filter_delta_json(DELTA_WITH_LOGS, &super::WsSubscription::new(), &POWER_USER).unwrap();

        let changes = changes(&filtered);
        assert_eq!(changes["channels"]["added"][0]["latest_payload"]["prompt"], "tenant B secret");
        assert_eq!(changes["channels"]["updated"][0]["latest_payload"]["prompt"], "tenant A secret");
    }

    async fn access_for(role: crate::auth::types::UserRole) -> super::WsAccess {
        let (guard, _temp) = guard_for(role).await;
        super::WsAccess::for_user(Some(&guard), "user-1").await
    }

    async fn guard_for(role: crate::auth::types::UserRole) -> (crate::auth_manager::middleware::RbacGuard, TempDir) {
        let temp = TempDir::new().unwrap();
        let storage = crate::auth::storage::PasskeyStorage::new(
            temp.path()
                .join("users")
                .to_string_lossy()
                .into_owned(),
            temp.path()
                .join("avatars")
                .to_string_lossy()
                .into_owned(),
        )
        .await
        .unwrap();
        let now = Utc::now();
        storage
            .save_user(&crate::auth::storage::UserData {
                user_id: "user-1".to_string(),
                username: "user".to_string(),
                passkeys: Vec::new(),
                role,
                status: crate::auth::types::UserStatus::Approved,
                is_primary: false,
                first_name: None,
                last_name: None,
                email: None,
                department: None,
                job_title: None,
                avatar_path: None,
                created_at: now,
                updated_at: now,
                last_logged_in: None,
                saml_id: None,
                oidc: None,
                deleted_at: None,
            })
            .await
            .unwrap();
        let guard = crate::auth_manager::middleware::RbacGuard::new(
            std::sync::Arc::new(storage),
            std::sync::Arc::new(crate::rbac::RbacConfig::default()),
        );
        (guard, temp)
    }

    fn captured(config_id: &str) -> super::WsUpdate {
        super::WsUpdate::PayloadCaptured {
            channel: "tenant-b-surface".to_string(),
            config_id: config_id.to_string(),
            payload: serde_json::json!({ "prompt": "tenant B secret" }),
            response_payload: None,
            outbound_request: Box::new(None),
            inbound_response: Box::new(None),
            timestamp: Utc::now().to_rfc3339(),
            validation_status: "valid".to_string(),
            validation_error: None,
            derived_schema: Box::new(serde_json::json!({})),
            variant_alias: None,
        }
    }

    fn other_updates() -> Vec<super::WsUpdate> {
        vec![
            super::WsUpdate::OnboardingAttempt {
                session_id: "s".to_string(),
                payload: serde_json::json!({}),
                timestamp: Utc::now().to_rfc3339(),
            },
            super::WsUpdate::LogEntry { entry: String::new() },
            super::WsUpdate::IdentityCreated {
                identity: serde_json::json!({}),
            },
            super::WsUpdate::MetricsUpdated { metrics: serde_json::json!({}) },
            super::WsUpdate::DashboardDelta {
                json: std::sync::Arc::new(DELTA_WITH_LOGS.to_string()),
            },
        ]
    }

    #[tokio::test]
    async fn a_base_user_connection_gets_no_captured_traffic_or_log_pings() {
        let access = access_for(crate::auth::types::UserRole::User).await;

        for config_id in ["tenant-a-surface", "tenant-b-surface"] {
            assert!(!access.admits(&captured(config_id)), "{config_id}");
        }
        let admitted: Vec<bool> = other_updates()
            .iter()
            .map(|update| access.admits(update))
            .collect();
        assert_eq!(admitted, [false, false, true, true, true]);
        assert!(access.admits(&super::WsUpdate::RefreshDashboard));
    }

    #[tokio::test]
    async fn surfaces_capture_is_what_lets_a_connection_receive_captured_traffic() {
        let power_user = access_for(crate::auth::types::UserRole::PowerUser).await;
        assert!(power_user.admits(&captured("tenant-b-surface")));
        assert!(!power_user.admits(&super::WsUpdate::LogEntry { entry: String::new() }));

        let administrator = access_for(crate::auth::types::UserRole::Administrator).await;
        assert!(
            other_updates()
                .iter()
                .all(|update| administrator.admits(update))
        );
    }

    #[test]
    fn a_connection_with_no_known_user_gets_only_refresh_notices() {
        let access = super::WsAccess::default();

        assert!(!access.admits(&captured("tenant-a-surface")));
        assert!(
            other_updates()
                .iter()
                .all(|update| !access.admits(update))
        );
        assert!(access.admits(&super::WsUpdate::RefreshDashboard));
    }

    #[tokio::test]
    async fn an_open_socket_loses_its_access_once_its_session_is_revoked() {
        let (guard, _temp) = guard_for(crate::auth::types::UserRole::PowerUser).await;
        let sessions = std::sync::Arc::new(crate::auth::session::SessionManager::new());
        let token = sessions
            .create_session("user".to_string(), "user-1".to_string())
            .await;
        let recheck = super::WsRecheck {
            session_mgr: sessions.clone(),
            token: token.clone(),
            guard,
        };

        let current = recheck
            .current_access()
            .await
            .expect("a live session keeps its access");
        assert!(current.admits(&captured("tenant-b-surface")));

        sessions
            .remove_session(&token)
            .await;
        assert_eq!(recheck.current_access().await, None, "a revoked session closes the socket");
    }
}
