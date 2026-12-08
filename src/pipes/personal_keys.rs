//! Personal keys: an IDE Surface that turns them on (see
//! [`crate::pipes::catalog::PersonalKeysConfig`]) issues a developer who signs
//! in through its client sign-in a managed API key of their own, at
//! `POST {route}/v1/personal-key`. The key is kept under the surface's
//! `api_key_provider` caller authentication and authenticates as the identity
//! the sign-in token named, so the developer's Member, Teams and project
//! attribution apply without an operator handing keys out. A developer holds
//! at most two valid keys on a surface: each new key removes all but the
//! newest earlier one, so a client that is still using it keeps working. See
//! `docs/IDE_SURFACES.md#personal-keys`.

use std::sync::Arc;

use axum::Json;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Duration, Utc};
use serde::Serialize;
use tracing::{error, info, warn};

use crate::api_keys::traits::ApiKeyStore;
use crate::api_keys::{ApiKeyCreated, ApiKeyError, ApiKeyMeta, ApiKeyResult, ApiKeyStatus};
use crate::members::types::normalize_identifier;
use crate::members::{FileSystemMemberStore, Member};
use crate::pipes::catalog::{PERSONAL_KEY_PATH, PersonalKeysConfig, ProjectAttributionConfig};
use crate::pipes::{PipeConfig, PipeType};
use crate::source_auth::errors::SourceAuthError;
use crate::source_auth::models::SourceAuthConfig;
use crate::source_auth::{AuthenticatedIdentity, SourceAuthMiddleware};
use crate::teams::types::Team;

/// Whether a surface-relative path is the personal key endpoint.
pub fn is_personal_key_path(path_suffix: &str) -> bool {
    path_suffix.trim_end_matches('/') == PERSONAL_KEY_PATH
}

/// Where a surface's personal keys are kept and travel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyFrontDoor<'a> {
    /// The `api_key_provider` agent id the keys are kept under.
    pub agent_id: &'a str,
    /// The request header a client sends its key in.
    pub header: &'a str,
}

/// Where `pipe` keeps the personal keys it issues, or why it cannot take
/// them: its caller authentication must read a managed API key, kept under the
/// surface's own id so the key opens no other surface, from a request header.
pub fn key_front_door(pipe: &PipeConfig) -> Result<KeyFrontDoor<'_>, &'static str> {
    let Some(source_auth @ SourceAuthConfig::ApiKeyProvider(provider)) = pipe.source_auth.as_ref() else {
        return Err("its caller authentication must be managed API keys (api_key_provider)");
    };
    if provider.agent_id != pipe.id {
        return Err("its managed API keys must be kept under this IDE Surface's own id");
    }
    let header = source_auth
        .credential_header_name()
        .ok_or("its managed API keys must be read from a request header")?;
    Ok(KeyFrontDoor {
        agent_id: &provider.agent_id,
        header,
    })
}

/// Whether `claims` grant `scope`: it is one of the space-separated names in
/// the `scp` or `scope` claim, or one of its entries when the claim is a list.
fn grants_scope(
    claims: &serde_json::Value,
    scope: &str,
) -> bool {
    ["scp", "scope"]
        .iter()
        .filter_map(|claim| claims.get(claim))
        .any(|granted| match granted {
            serde_json::Value::String(names) => names
                .split_ascii_whitespace()
                .any(|name| name == scope),
            serde_json::Value::Array(names) => names
                .iter()
                .any(|name| name.as_str() == Some(scope)),
            _ => false,
        })
}

/// The developer a verified sign-in token names in `claim`, normalised as
/// Member identifiers are, or `None` when the claim is absent or blank, when
/// it is `email` and the token does not say the address is verified, or when
/// it has the shape of a managed API key id, which operator keys authenticate
/// as.
pub fn signed_in_identity(
    claims: &serde_json::Value,
    claim: &str,
) -> Option<String> {
    if claim == "email"
        && !claims
            .get("email_verified")
            .is_some_and(|verified| matches!(verified, serde_json::Value::Bool(true)) || verified == "true")
    {
        return None;
    }
    claims
        .get(claim)
        .and_then(|value| value.as_str())
        .map(normalize_identifier)
        .filter(|identity| !identity.is_empty() && !is_key_id(identity))
}

/// Whether `identity` has the shape of a managed API key id, which an
/// operator's key authenticates as and a personal key never does.
fn is_key_id(identity: &str) -> bool {
    identity.starts_with(crate::api_keys::KEY_ID_PREFIX) || identity.starts_with(crate::api_keys::LEGACY_KEY_ID_PREFIX)
}

fn still_valid(
    key: &ApiKeyMeta,
    now: DateTime<Utc>,
) -> bool {
    key.status == ApiKeyStatus::Active
        && key
            .expires_at
            .is_none_or(|expiry| expiry > now)
}

/// The ids of the personal keys among `keys` to remove before issuing
/// `identity` another: every one of theirs but the newest that is still
/// valid, and anyone's that has expired. A revoked key stays, as the
/// operator's record, until an operator deletes it.
pub fn superseded_keys(
    keys: &[ApiKeyMeta],
    identity: &str,
    now: DateTime<Utc>,
) -> Vec<String> {
    let mut own: Vec<&ApiKeyMeta> = keys
        .iter()
        .filter(|key| key.is_personal_key() && key.client_id == identity)
        .collect();
    own.sort_by_key(|key| std::cmp::Reverse(key.created_at));
    let kept = own
        .iter()
        .find(|key| still_valid(key, now))
        .map(|key| key.key_id.as_str());
    keys.iter()
        .filter(|key| key.is_personal_key() && key.status == ApiKeyStatus::Active)
        .filter(|key| Some(key.key_id.as_str()) != kept)
        .filter(|key| key.client_id == identity || !still_valid(key, now))
        .map(|key| key.key_id.clone())
        .collect()
}

type IssuingLock = Arc<tokio::sync::Mutex<()>>;

/// One lock per surface, so two sign-ins at once can neither both keep the
/// same earlier key nor both remove the same expired one.
fn issuing_lock(agent_id: &str) -> IssuingLock {
    static LOCKS: std::sync::LazyLock<dashmap::DashMap<String, IssuingLock>> =
        std::sync::LazyLock::new(dashmap::DashMap::new);
    LOCKS
        .entry(agent_id.to_string())
        .or_default()
        .clone()
}

/// Issue `identity` a personal key under `agent_id` that stays valid for
/// `lifetime_days`, first removing the keys it supersedes. `room_for_one`
/// checks the API key limit; it runs after those keys are gone, so a key
/// that expired never blocks its own replacement. Returns the key and how
/// many keys it superseded.
pub async fn issue(
    store: &dyn ApiKeyStore,
    agent_id: &str,
    identity: &str,
    lifetime_days: u32,
    now: DateTime<Utc>,
    room_for_one: impl Future<Output = Result<(), String>>,
) -> ApiKeyResult<(ApiKeyCreated, usize)> {
    let lock = issuing_lock(agent_id);
    let _issuing = lock.lock().await;
    let existing = store.list(agent_id).await?;
    let superseded = superseded_keys(&existing, identity, now);
    for key_id in &superseded {
        match store
            .delete(agent_id, key_id)
            .await
        {
            Ok(()) | Err(ApiKeyError::KeyNotFound { .. }) => {}
            Err(e) => return Err(e),
        }
    }
    room_for_one
        .await
        .map_err(ApiKeyError::validation)?;
    let created = store
        .create_personal_key(agent_id, identity, now + Duration::days(i64::from(lifetime_days)))
        .await?;
    let own_superseded = existing
        .iter()
        .filter(|key| key.client_id == identity && superseded.contains(&key.key_id))
        .count();
    Ok((created, own_superseded))
}

/// The answer to a developer who signed in: their key, shown once.
#[derive(Serialize)]
pub struct IssuedPersonalKey {
    pub key: String,
    pub key_id: String,
    /// The request header the key travels in.
    pub header: String,
    /// The identity the key authenticates as.
    pub identity: String,
    pub expires_at: Option<DateTime<Utc>>,
    /// The developer's Teams, which a request may name as its project, when
    /// the surface attributes usage to projects; empty when they are in none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub projects: Option<Vec<PersonalKeyProject>>,
    /// Whether the surface refuses a request that names no project.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub project_required: bool,
}

/// A Team a request may name as its project. A request names it by `id`,
/// which is unique and survives a rename.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PersonalKeyProject {
    pub id: String,
    pub name: String,
}

impl From<Team> for PersonalKeyProject {
    fn from(team: Team) -> Self {
        Self { id: team.id, name: team.name }
    }
}

impl std::fmt::Debug for IssuedPersonalKey {
    fn fmt(
        &self,
        f: &mut std::fmt::Formatter<'_>,
    ) -> std::fmt::Result {
        f.debug_struct("IssuedPersonalKey")
            .field("key", &"[REDACTED]")
            .field("key_id", &self.key_id)
            .field("header", &self.header)
            .field("identity", &self.identity)
            .field("expires_at", &self.expires_at)
            .field("projects", &self.projects)
            .field("project_required", &self.project_required)
            .finish()
    }
}

/// What a developer's personal key may do now, read afresh on each request:
/// the answer to `GET {route}/v1/personal-key`. It never carries the key.
#[derive(Debug, Serialize)]
pub struct PersonalKeyStatus {
    /// The identity the key authenticates as.
    pub identity: String,
    /// As [`IssuedPersonalKey::projects`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub projects: Option<Vec<PersonalKeyProject>>,
    /// As [`IssuedPersonalKey::project_required`].
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub project_required: bool,
}

/// Why a personal key was not issued or described.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// The surface issues no personal keys.
    NotOffered,
    /// The sign-in token is missing or does not verify.
    SignInFailed,
    /// The sign-in verified, but names no developer or one whose Member is
    /// disabled.
    SignInRefused(&'static str),
    /// The surface cannot issue keys now.
    Unavailable,
    /// The presented key is missing, unknown, revoked, expired, or not a
    /// personal key.
    KeyNotAccepted,
    /// The client asked for too many keys; it may ask again after this long.
    Throttled(std::time::Duration),
}

impl IntoResponse for Refusal {
    fn into_response(self) -> Response {
        let retry_after = match &self {
            Refusal::Throttled(retry_after) => Some(crate::auth::throttle::retry_after_secs(*retry_after)),
            _ => None,
        };
        let (status, error_type, code, message) = match self {
            Refusal::NotOffered => (
                StatusCode::NOT_FOUND,
                "invalid_request_error",
                "not_found",
                "This IDE Surface does not issue personal keys",
            ),
            Refusal::SignInFailed => (
                StatusCode::UNAUTHORIZED,
                "authentication_error",
                "sign_in_failed",
                "Sign in again: the sign-in token was missing or not accepted",
            ),
            Refusal::SignInRefused(message) => (StatusCode::FORBIDDEN, "permission_error", "sign_in_refused", message),
            Refusal::Unavailable => (
                StatusCode::SERVICE_UNAVAILABLE,
                "api_error",
                "personal_keys_unavailable",
                "Personal keys are unavailable; try again later, and ask your Agent Stream administrator if it persists",
            ),
            Refusal::KeyNotAccepted => (
                StatusCode::UNAUTHORIZED,
                "authentication_error",
                "key_not_accepted",
                "This personal key is not accepted; sign in again for a new one",
            ),
            Refusal::Throttled(_) => (
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limit_error",
                "too_many_requests",
                "Too many personal key requests; try again later",
            ),
        };
        let mut response = (
            status,
            Json(serde_json::json!({
                "error": { "message": message, "type": error_type, "code": code }
            })),
        )
            .into_response();
        if let Some(seconds) = retry_after {
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from(seconds));
        }
        response
    }
}

fn issuing_config(pipe: &PipeConfig) -> Option<&PersonalKeysConfig> {
    match &pipe.pipe_type {
        PipeType::IDECatalog { config } if pipe.status.is_enabled() => config.personal_keys(),
        _ => None,
    }
}

fn project_attribution(pipe: &PipeConfig) -> Option<&ProjectAttributionConfig> {
    match &pipe.pipe_type {
        PipeType::IDECatalog { config } => config.project_attribution(),
        _ => None,
    }
}

/// The developer's Teams a request may name as its project, and whether one
/// must be named, when `pipe` attributes usage to projects.
async fn project_choices(
    pipe: &PipeConfig,
    member: Option<&Member>,
) -> (Option<Vec<PersonalKeyProject>>, bool) {
    let Some(attribution) = project_attribution(pipe) else {
        return (None, false);
    };
    let projects = match (member, crate::teams::store::global_team_store()) {
        (Some(member), Some(teams)) => teams
            .teams_for_member(&member.id)
            .await
            .into_iter()
            .filter(|team| crate::tenancy::visible_on_surface(pipe.tenant_id.as_deref(), team.tenant_id.as_deref()))
            .map(PersonalKeyProject::from)
            .collect(),
        _ => Vec::new(),
    };
    (Some(projects), attribution.required)
}

/// The developer's Member, refusing one that is disabled. A Member another
/// tenant owns is treated as absent, so a tenant's IDE Surface never reveals
/// it.
async fn enabled_member(
    pipe: &PipeConfig,
    members: &FileSystemMemberStore,
    identity: &str,
) -> Result<Option<Member>, Refusal> {
    let member = members
        .find_for_gate(identity)
        .await
        .filter(|member| crate::tenancy::visible_on_surface(pipe.tenant_id.as_deref(), member.tenant_id.as_deref()));
    if member
        .as_ref()
        .is_some_and(|member| !member.status.is_enabled())
    {
        warn!(target: "security_audit", event = "personal_key_refused", pipe_id = %pipe.id, identity = %identity, "Personal key refused to a disabled member");
        return Err(Refusal::SignInRefused(
            "Your access to this IDE Surface is disabled; ask your Agent Stream administrator",
        ));
    }
    Ok(member)
}

fn no_store(body: impl Serialize) -> Response {
    let mut response = (StatusCode::OK, Json(body)).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// Answer `GET {route}/v1/personal-key` on `pipe`: check the personal key the
/// request carries in the IDE Surface's key header and say whom it names and
/// which projects they may name now, so a client holding a cached key learns
/// both without issuing another.
pub async fn describe(
    pipe: Option<PipeConfig>,
    middleware: Option<&SourceAuthMiddleware>,
    members: Option<Arc<FileSystemMemberStore>>,
    headers: &HeaderMap,
) -> Response {
    match status_for(pipe, middleware, members, headers).await {
        Ok(status) => no_store(status),
        Err(refusal) => refusal.into_response(),
    }
}

async fn status_for(
    pipe: Option<PipeConfig>,
    middleware: Option<&SourceAuthMiddleware>,
    members: Option<Arc<FileSystemMemberStore>>,
    headers: &HeaderMap,
) -> Result<PersonalKeyStatus, Refusal> {
    let pipe = pipe.ok_or(Refusal::NotOffered)?;
    issuing_config(&pipe).ok_or(Refusal::NotOffered)?;
    key_front_door(&pipe).map_err(|reason| {
        error!(pipe_id = %pipe.id, reason, "IDE Surface turns personal keys on but cannot take them");
        Refusal::Unavailable
    })?;
    let (Some(middleware), Some(members), Some(source_auth)) = (middleware, members, pipe.source_auth.as_ref()) else {
        error!(pipe_id = %pipe.id, "Personal key check requested but caller authentication or the Member store is unavailable");
        return Err(Refusal::Unavailable);
    };
    let identity = match middleware
        .authenticate(source_auth, headers, &pipe.name, pipe.tenant_id.as_deref(), None)
        .await
    {
        Ok(AuthenticatedIdentity::ApiKey { key_name }) if !is_key_id(&key_name) => key_name,
        Ok(_) => return Err(Refusal::KeyNotAccepted),
        Err(e @ (SourceAuthError::Internal { .. } | SourceAuthError::ConfigNotFound { .. })) => {
            error!(pipe_id = %pipe.id, error = %e, "Personal key could not be checked");
            return Err(Refusal::Unavailable);
        }
        Err(_) => return Err(Refusal::KeyNotAccepted),
    };
    let member = enabled_member(&pipe, &members, &identity).await?;
    let (projects, project_required) = project_choices(&pipe, member.as_ref()).await;
    Ok(PersonalKeyStatus {
        identity,
        projects,
        project_required,
    })
}

/// Answer `POST {route}/v1/personal-key` on `pipe`: verify the sign-in token
/// the request carries and issue its developer a personal key.
pub async fn serve(
    pipe: Option<PipeConfig>,
    middleware: Option<&SourceAuthMiddleware>,
    store: Option<Arc<dyn ApiKeyStore>>,
    members: Option<Arc<FileSystemMemberStore>>,
    headers: &HeaderMap,
) -> Response {
    match issue_for(pipe, middleware, store, members, headers).await {
        Ok(issued) => no_store(issued),
        Err(refusal) => refusal.into_response(),
    }
}

async fn issue_for(
    pipe: Option<PipeConfig>,
    middleware: Option<&SourceAuthMiddleware>,
    store: Option<Arc<dyn ApiKeyStore>>,
    members: Option<Arc<FileSystemMemberStore>>,
    headers: &HeaderMap,
) -> Result<IssuedPersonalKey, Refusal> {
    let pipe = pipe.ok_or(Refusal::NotOffered)?;
    let config = issuing_config(&pipe).ok_or(Refusal::NotOffered)?;
    config
        .validate()
        .map_err(|reason| {
            error!(pipe_id = %pipe.id, reason = %reason, "IDE Surface's personal key settings are not valid");
            Refusal::Unavailable
        })?;
    let front_door = key_front_door(&pipe).map_err(|reason| {
        error!(pipe_id = %pipe.id, reason, "IDE Surface turns personal keys on but cannot take them");
        Refusal::Unavailable
    })?;
    let (Some(middleware), Some(store), Some(members)) = (middleware, store, members) else {
        error!(
            pipe_id = %pipe.id,
            "Personal keys requested but caller authentication, the API key store or the Member store is unavailable"
        );
        return Err(Refusal::Unavailable);
    };

    let sign_in = SourceAuthConfig::JwtBearer(config.sign_in.clone());
    let claims = match middleware
        .authenticate(&sign_in, headers, &pipe.name, pipe.tenant_id.as_deref(), None)
        .await
    {
        Ok(AuthenticatedIdentity::JwtBearer { claims, .. }) => claims,
        Ok(_) => return Err(Refusal::SignInFailed),
        Err(e @ (SourceAuthError::Internal { .. } | SourceAuthError::ConfigNotFound { .. })) => {
            error!(pipe_id = %pipe.id, error = %e, "Personal key sign-in could not be checked");
            return Err(Refusal::Unavailable);
        }
        Err(e) => {
            warn!(target: "security_audit", event = "personal_key_refused", pipe_id = %pipe.id, reason = %e, "Personal key sign-in failed");
            return Err(Refusal::SignInFailed);
        }
    };
    if let Some(scope) = config
        .required_scope
        .as_deref()
        && !grants_scope(&claims, scope)
    {
        warn!(
            target: "security_audit",
            event = "personal_key_refused",
            pipe_id = %pipe.id,
            scope = %scope,
            "Personal key sign-in does not grant the required scope"
        );
        return Err(Refusal::SignInRefused(
            "The sign-in does not grant the scope this IDE Surface needs to issue you a key; ask your Agent Stream administrator",
        ));
    }
    let Some(identity) = signed_in_identity(&claims, &config.identity_claim) else {
        warn!(
            target: "security_audit",
            event = "personal_key_refused",
            pipe_id = %pipe.id,
            claim = %config.identity_claim,
            "Personal key sign-in names no developer"
        );
        return Err(Refusal::SignInRefused(
            "The sign-in does not identify you in the claim this IDE Surface reads; ask your Agent Stream administrator",
        ));
    };

    let member = enabled_member(&pipe, &members, &identity).await?;

    let room_for_one = async {
        crate::config::enforce_add("secrets.apikeys")
            .await
            .map_err(|e| e.message())
    };
    let (created, superseded) =
        issue(store.as_ref(), front_door.agent_id, &identity, config.lifetime_days, Utc::now(), room_for_one)
            .await
            .map_err(|e| {
                error!(pipe_id = %pipe.id, error = %e, "Personal key could not be issued");
                Refusal::Unavailable
            })?;
    info!(
        target: "security_audit",
        event = "personal_key_issued",
        pipe_id = %pipe.id,
        key_id = %created.key_id,
        identity = %identity,
        superseded,
        "Personal key issued"
    );

    let (projects, project_required) = project_choices(&pipe, member.as_ref()).await;
    Ok(IssuedPersonalKey {
        key: created.secret,
        key_id: created.key_id,
        header: front_door.header.to_string(),
        identity,
        expires_at: created.expires_at,
        projects,
        project_required,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api_keys::{ApiKeyIssuer, ApiKeyValidator, FsApiKeyStore, PERSONAL_KEY_METHOD};
    use crate::jwt_bearer::models::JwtBearerAuthConfig;
    use crate::pipes::catalog::IdeCatalogConfig;
    use crate::source_auth::models::{ApiKeyProviderAuthConfig, CredentialExtraction};

    fn meta(
        key_id: &str,
        client_id: &str,
        method: &str,
        created_minutes_ago: i64,
        status: ApiKeyStatus,
        expires_in_minutes: i64,
    ) -> ApiKeyMeta {
        let now = Utc::now();
        ApiKeyMeta {
            key_id: key_id.to_string(),
            agent_id: "ide".to_string(),
            client_id: client_id.to_string(),
            status,
            created_at: now - Duration::minutes(created_minutes_ago),
            expires_at: Some(now + Duration::minutes(expires_in_minutes)),
            revoked_at: None,
            last_used_at: None,
            labels: Default::default(),
            issuer: ApiKeyIssuer::new(client_id, method),
            rotated_from: None,
            needs_rotation: false,
        }
    }

    fn personal(
        key_id: &str,
        created_minutes_ago: i64,
    ) -> ApiKeyMeta {
        meta(key_id, "dana@example.com", PERSONAL_KEY_METHOD, created_minutes_ago, ApiKeyStatus::Active, 600)
    }

    fn ide_pipe(source_auth: Option<SourceAuthConfig>) -> PipeConfig {
        let mut pipe = PipeConfig::new(
            "claude-code".to_string(),
            "Claude Code".to_string(),
            PipeType::IDECatalog {
                config: IdeCatalogConfig::default(),
            },
        );
        pipe.route = Some("/llm/claude-code".to_string());
        pipe.source_auth = source_auth;
        pipe
    }

    fn managed_keys(
        agent_id: &str,
        extraction: CredentialExtraction,
    ) -> Option<SourceAuthConfig> {
        Some(SourceAuthConfig::ApiKeyProvider(ApiKeyProviderAuthConfig {
            extraction,
            agent_id: agent_id.to_string(),
        }))
    }

    fn in_header(field: &str) -> CredentialExtraction {
        CredentialExtraction::HttpHeader { field: field.to_string() }
    }

    #[test]
    fn recognises_only_the_personal_key_path() {
        assert!(is_personal_key_path("/v1/personal-key"));
        assert!(is_personal_key_path("/v1/personal-key/"));
        for suffix in ["/v1/personal-keys", "/v1/messages", "/personal-key", "/v1/personal-key/x"] {
            assert!(!is_personal_key_path(suffix), "{suffix}");
        }
    }

    #[test]
    fn the_identity_is_the_claim_normalised() {
        let claims =
            serde_json::json!({ "email": "  Dana@Example.COM ", "email_verified": true, "oid": 7, "blank": " " });
        assert_eq!(signed_in_identity(&claims, "email"), Some("dana@example.com".to_string()));
        assert_eq!(signed_in_identity(&claims, "oid"), None, "a claim that is not text names no one");
        assert_eq!(signed_in_identity(&claims, "blank"), None);
        assert_eq!(signed_in_identity(&claims, "preferred_username"), None);
    }

    #[test]
    fn an_unverified_email_or_a_key_id_names_no_one() {
        let email = |verified: serde_json::Value| serde_json::json!({ "email": "dana@example.com", "email_verified": verified });
        for verified in [serde_json::json!(true), serde_json::json!("true")] {
            assert_eq!(signed_in_identity(&email(verified), "email"), Some("dana@example.com".to_string()));
        }
        for unverified in [serde_json::json!(false), serde_json::json!("false"), serde_json::Value::Null] {
            assert_eq!(signed_in_identity(&email(unverified.clone()), "email"), None, "{unverified}");
        }
        let no_verified_claim = serde_json::json!({ "email": "dana@example.com" });
        assert_eq!(signed_in_identity(&no_verified_claim, "email"), None, "an email the token does not vouch for");
        let unverified_but_other_claim = serde_json::json!({ "email_verified": false, "oid": "0b5c-dana" });
        assert_eq!(signed_in_identity(&unverified_but_other_claim, "oid"), Some("0b5c-dana".to_string()));
        for key_id in ["askey_0f1e2d", "ATGK_0f1e2d"] {
            let claims = serde_json::json!({ "preferred_username": key_id });
            assert_eq!(signed_in_identity(&claims, "preferred_username"), None, "{key_id}");
        }
    }

    #[test]
    fn keeps_only_the_newest_valid_key_of_the_same_developer() {
        let keys = vec![
            personal("oldest", 30),
            personal("newest", 10),
            personal("middle", 20),
            meta("revoked-newer", "dana@example.com", PERSONAL_KEY_METHOD, 5, ApiKeyStatus::Revoked, 600),
            meta("expired-newer", "dana@example.com", PERSONAL_KEY_METHOD, 4, ApiKeyStatus::Active, -1),
            meta("someone-else", "erin@example.com", PERSONAL_KEY_METHOD, 50, ApiKeyStatus::Active, 600),
            meta("someone-else-expired", "erin@example.com", PERSONAL_KEY_METHOD, 50, ApiKeyStatus::Active, -1),
            meta("someone-else-revoked", "erin@example.com", PERSONAL_KEY_METHOD, 50, ApiKeyStatus::Revoked, -1),
            meta("operator-key", "dana@example.com", "api", 50, ApiKeyStatus::Active, 600),
            meta("operator-expired", "ci-runner", "api", 50, ApiKeyStatus::Active, -1),
        ];
        let mut superseded = superseded_keys(&keys, "dana@example.com", Utc::now());
        superseded.sort();
        assert_eq!(
            superseded,
            vec!["expired-newer", "middle", "oldest", "someone-else-expired"],
            "revoked keys stay as the operator's record, and operator keys are never touched"
        );
    }

    #[test]
    fn supersedes_nothing_for_a_first_key() {
        assert!(superseded_keys(&[], "dana@example.com", Utc::now()).is_empty());
        let keys = vec![meta("expired", "dana@example.com", PERSONAL_KEY_METHOD, 9, ApiKeyStatus::Active, -1)];
        assert_eq!(superseded_keys(&keys, "dana@example.com", Utc::now()), vec!["expired"]);
    }

    #[test]
    fn the_front_door_must_be_this_surfaces_managed_keys_in_a_header() {
        let pipe = ide_pipe(managed_keys("claude-code", in_header("X-Agent-Stream-Key")));
        assert_eq!(
            key_front_door(&pipe),
            Ok(KeyFrontDoor {
                agent_id: "claude-code",
                header: "X-Agent-Stream-Key"
            })
        );

        let elsewhere = ide_pipe(managed_keys("another-surface", in_header("X-Agent-Stream-Key")));
        assert!(
            key_front_door(&elsewhere)
                .unwrap_err()
                .contains("own id")
        );
        let not_in_a_header = ide_pipe(managed_keys("claude-code", CredentialExtraction::McpMeta));
        assert!(
            key_front_door(&not_in_a_header)
                .unwrap_err()
                .contains("header")
        );
        let jwt = ide_pipe(Some(SourceAuthConfig::JwtBearer(JwtBearerAuthConfig::default())));
        assert!(
            key_front_door(&jwt)
                .unwrap_err()
                .contains("api_key_provider")
        );
        assert!(key_front_door(&ide_pipe(None)).is_err());
    }

    fn no_limit() -> std::future::Ready<Result<(), String>> {
        std::future::ready(Ok(()))
    }

    /// The API key limit as `enforce_add` applies it: room for one more key
    /// while the store holds fewer than `limit`.
    async fn within(
        store: &FsApiKeyStore,
        limit: usize,
    ) -> Result<(), String> {
        let held = store
            .list("claude-code")
            .await
            .unwrap()
            .len();
        if held < limit {
            Ok(())
        } else {
            Err(format!("API key limit of {limit} reached"))
        }
    }

    #[tokio::test]
    async fn an_expired_key_does_not_hold_the_api_key_limit_against_its_replacement() {
        let (_dir, store) = key_store().await;
        let issued_at = Utc::now() - Duration::days(31);
        let (expired, _) = issue(store.as_ref(), "claude-code", "dana@example.com", 30, issued_at, no_limit())
            .await
            .unwrap();

        let (renewed, superseded) =
            issue(store.as_ref(), "claude-code", "dana@example.com", 30, Utc::now(), within(store.as_ref(), 1))
                .await
                .expect("the expired key makes room for its replacement");

        assert_eq!(superseded, 1);
        let held: Vec<String> = store
            .list("claude-code")
            .await
            .unwrap()
            .into_iter()
            .map(|key| key.key_id)
            .collect();
        assert_eq!(held, vec![renewed.key_id.clone()]);
        assert_ne!(renewed.key_id, expired.key_id);
    }

    #[tokio::test]
    async fn a_new_key_that_would_pass_the_api_key_limit_is_refused() {
        let (_dir, store) = key_store().await;
        let now = Utc::now();
        let (erins, _) = issue(store.as_ref(), "claude-code", "erin@example.com", 30, now, no_limit())
            .await
            .unwrap();

        let refused = issue(store.as_ref(), "claude-code", "dana@example.com", 30, now, within(store.as_ref(), 1))
            .await
            .unwrap_err();

        assert!(
            refused
                .to_string()
                .contains("limit"),
            "{refused}"
        );
        let held: Vec<String> = store
            .list("claude-code")
            .await
            .unwrap()
            .into_iter()
            .map(|key| key.key_id)
            .collect();
        assert_eq!(held, vec![erins.key_id], "another developer's key is never reclaimed");
    }

    async fn key_store() -> (tempfile::TempDir, Arc<FsApiKeyStore>) {
        let dir = tempfile::tempdir().unwrap();
        let store = FsApiKeyStore::new(dir.path().to_str().unwrap())
            .await
            .unwrap();
        (dir, Arc::new(store))
    }

    async fn member_store() -> (tempfile::TempDir, Arc<FileSystemMemberStore>) {
        let dir = tempfile::tempdir().unwrap();
        let store = FileSystemMemberStore::new(
            dir.path()
                .to_string_lossy()
                .to_string(),
        )
        .await
        .unwrap();
        (dir, Arc::new(store))
    }

    #[tokio::test]
    async fn an_issued_key_authenticates_as_its_developer_until_it_expires() {
        let (_dir, store) = key_store().await;
        let now = Utc::now();
        let (created, superseded) = issue(store.as_ref(), "claude-code", "dana@example.com", 30, now, no_limit())
            .await
            .unwrap();
        assert_eq!(superseded, 0);
        assert_eq!(created.expires_at, Some(now + Duration::days(30)));

        let meta = store
            .validate("claude-code", &created.secret)
            .await
            .unwrap()
            .expect("the new key authenticates");
        assert!(meta.is_personal_key());
        assert_eq!(meta.caller_name(), "dana@example.com");
        assert!(
            store
                .validate("another-surface", &created.secret)
                .await
                .unwrap()
                .is_none(),
            "a personal key opens only the surface it was issued for"
        );

        let (lapsed, _) =
            issue(store.as_ref(), "claude-code", "erin@example.com", 30, now - Duration::days(31), no_limit())
                .await
                .unwrap();
        assert!(
            store
                .validate("claude-code", &lapsed.secret)
                .await
                .unwrap()
                .is_none(),
            "a key past its lifetime no longer authenticates"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn developers_signing_in_at_once_all_get_keys_while_reclaiming_an_expired_one() {
        let (_dir, store) = key_store().await;
        let now = Utc::now();
        issue(store.as_ref(), "claude-code", "erin@example.com", 30, now - Duration::days(31), no_limit())
            .await
            .unwrap();
        let sign_ins: Vec<_> = (0..8)
            .map(|developer| {
                let store = store.clone();
                tokio::spawn(async move {
                    issue(store.as_ref(), "claude-code", &format!("dev-{developer}@example.com"), 30, now, no_limit())
                        .await
                })
            })
            .collect();
        for sign_in in sign_ins {
            let (_, superseded) = sign_in
                .await
                .unwrap()
                .expect("a key that another sign-in already removed does not stop this one");
            assert_eq!(superseded, 0, "only the developer's own keys count as superseded");
        }
        let keys = store
            .list("claude-code")
            .await
            .unwrap();
        assert_eq!(keys.len(), 8);
        assert!(
            keys.iter()
                .all(|key| key.client_id != "erin@example.com"),
            "the expired key is reclaimed"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn sign_ins_at_once_still_leave_at_most_two_valid_keys() {
        let (_dir, store) = key_store().await;
        let now = Utc::now();
        let sign_ins: Vec<_> = (0..8)
            .map(|_| {
                let store = store.clone();
                tokio::spawn(async move {
                    issue(store.as_ref(), "claude-code", "dana@example.com", 30, now, no_limit())
                        .await
                        .unwrap()
                })
            })
            .collect();
        for sign_in in sign_ins {
            sign_in.await.unwrap();
        }

        let valid = store
            .list("claude-code")
            .await
            .unwrap()
            .into_iter()
            .filter(|key| key.is_personal_key() && key.client_id == "dana@example.com")
            .filter(|key| key.status == ApiKeyStatus::Active)
            .count();
        assert_eq!(valid, 2, "the newest key and one earlier key stay valid");
    }

    #[tokio::test]
    async fn a_developer_holds_at_most_two_valid_keys() {
        let (_dir, store) = key_store().await;
        let now = Utc::now();
        let mut issued = Vec::new();
        for minutes in 0..3 {
            let (created, _) = issue(
                store.as_ref(),
                "claude-code",
                "dana@example.com",
                30,
                now + Duration::minutes(minutes),
                no_limit(),
            )
            .await
            .unwrap();
            issued.push(created);
        }
        let (other, _) = issue(store.as_ref(), "claude-code", "erin@example.com", 30, now, no_limit())
            .await
            .unwrap();

        assert!(
            store
                .validate("claude-code", &issued[0].secret)
                .await
                .unwrap()
                .is_none(),
            "the oldest key is gone"
        );
        for kept in [&issued[1], &issued[2], &other] {
            assert!(
                store
                    .validate("claude-code", &kept.secret)
                    .await
                    .unwrap()
                    .is_some()
            );
        }
        let dana_keys = store
            .list("claude-code")
            .await
            .unwrap()
            .into_iter()
            .filter(|key| key.client_id == "dana@example.com")
            .count();
        assert_eq!(dana_keys, 2);
    }

    fn surface_issuing_keys(strategy_id: &str) -> PipeConfig {
        let mut pipe = ide_pipe(managed_keys("claude-code", in_header("X-Agent-Stream-Key")));
        pipe.pipe_type = PipeType::IDECatalog {
            config: IdeCatalogConfig {
                personal_keys: Some(Box::new(PersonalKeysConfig {
                    enabled: true,
                    sign_in: JwtBearerAuthConfig {
                        jwt_verification_strategy_id: strategy_id.to_string(),
                        audiences: vec!["api://agent-stream".to_string()],
                        ..Default::default()
                    },
                    identity_claim: "email".to_string(),
                    lifetime_days: 30,
                    required_scope: None,
                })),
                ..Default::default()
            },
        };
        pipe
    }

    async fn sign_in_middleware() -> (tempfile::TempDir, SourceAuthMiddleware, String) {
        use crate::jwt_bearer::models::{JwksSource, JwtVerificationStrategy};
        use crate::jwt_bearer::{FileSystemJwtVerificationStrategyStore, JwksClient, JwtVerificationStrategyStorage};

        let dir = tempfile::tempdir().unwrap();
        let strategies = FileSystemJwtVerificationStrategyStore::new(dir.path().join("strategies"))
            .await
            .unwrap();
        let strategy = strategies
            .create(JwtVerificationStrategy {
                id: String::new(),
                name: "Entra".to_string(),
                expected_issuer: "https://issuer.example.com".to_string(),
                jwks_source: JwksSource::Static {
                    jwks: vec![crate::jwt_bearer::test_utils::ed25519_jwk("sign-in-key")],
                },
                tenant_id: None,
                created_at: Utc::now(),
                updated_at: Utc::now(),
            })
            .await
            .unwrap();
        let middleware = SourceAuthMiddleware::new(
            Arc::new(strategies),
            Arc::new(JwksClient::new(reqwest::Client::new())),
            None,
            Arc::new(dashmap::DashMap::new()),
            None,
            None,
        );
        (dir, middleware, strategy.id)
    }

    fn signed_in(claims: serde_json::Value) -> HeaderMap {
        let token = crate::jwt_bearer::test_utils::sign_ed25519(&claims, "sign-in-key");
        let mut headers = HeaderMap::new();
        headers.insert(header::AUTHORIZATION, HeaderValue::from_str(&format!("Bearer {token}")).unwrap());
        headers
    }

    fn sign_in_claims(email: Option<&str>) -> serde_json::Value {
        let now = Utc::now().timestamp();
        let mut claims = serde_json::json!({
            "iss": "https://issuer.example.com",
            "aud": "api://agent-stream",
            "sub": "subject-1",
            "iat": now,
            "exp": now + 600,
        });
        if let Some(email) = email {
            claims["email"] = serde_json::json!(email);
            claims["email_verified"] = serde_json::json!(true);
        }
        claims
    }

    async fn body_of(response: Response) -> (StatusCode, serde_json::Value) {
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, serde_json::from_slice(&bytes).unwrap())
    }

    #[test]
    fn a_scope_is_granted_only_as_a_whole_name_in_scp_or_scope() {
        let granted = |claims: serde_json::Value| grants_scope(&claims, "personal_key.issue");
        assert!(granted(serde_json::json!({ "scp": "access_as_user personal_key.issue" })));
        assert!(granted(serde_json::json!({ "scope": "personal_key.issue" })));
        assert!(granted(serde_json::json!({ "scp": ["access_as_user", "personal_key.issue"] })));
        assert!(!granted(serde_json::json!({})));
        assert!(!granted(serde_json::json!({ "scp": "access_as_user" })));
        assert!(!granted(serde_json::json!({ "scp": "personal_key.issuer" })), "a longer name");
        assert!(!granted(serde_json::json!({ "scp": "x.personal_key.issue" })), "a longer name");
        assert!(!granted(serde_json::json!({ "roles": ["personal_key.issue"] })), "an app role is not a scope");
        assert!(!granted(serde_json::json!({ "scp": 7 })));
    }

    #[tokio::test]
    async fn a_key_is_issued_only_to_a_sign_in_that_grants_the_required_scope() {
        let (_strategies, middleware, strategy_id) = sign_in_middleware().await;
        let (_keys, store) = key_store().await;
        let (_members, members) = member_store().await;
        let mut surface = surface_issuing_keys(&strategy_id);
        if let PipeType::IDECatalog { config } = &mut surface.pipe_type {
            config
                .personal_keys
                .as_mut()
                .unwrap()
                .required_scope = Some("personal_key.issue".to_string());
        }
        let issue_with = |scp: Option<serde_json::Value>| {
            let mut claims = sign_in_claims(Some("dana@example.com"));
            if let Some(scp) = scp {
                claims["scp"] = scp;
            }
            let headers = signed_in(claims);
            let (surface, store, members, middleware) = (surface.clone(), store.clone(), members.clone(), &middleware);
            async move { serve(Some(surface), Some(middleware), Some(store), Some(members), &headers).await }
        };

        for scp in [None, Some(serde_json::json!("access_as_user")), Some(serde_json::json!("personal_key.issuer"))] {
            let (status, body) = body_of(issue_with(scp.clone()).await).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{scp:?}");
            assert_eq!(body["error"]["code"], "sign_in_refused");
            assert!(
                body["error"]["message"]
                    .as_str()
                    .unwrap()
                    .contains("ask your Agent Stream administrator")
            );
        }
        assert!(
            store
                .list("claude-code")
                .await
                .unwrap()
                .is_empty(),
            "a refused sign-in is issued no key"
        );

        let (status, body) =
            body_of(issue_with(Some(serde_json::json!("access_as_user personal_key.issue"))).await).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["identity"], "dana@example.com");
    }

    #[tokio::test]
    async fn a_developer_who_signs_in_receives_a_key_in_the_surfaces_header() {
        let (_strategies, middleware, strategy_id) = sign_in_middleware().await;
        let (_keys, store) = key_store().await;
        let (_members, members) = member_store().await;
        let response = serve(
            Some(surface_issuing_keys(&strategy_id)),
            Some(&middleware),
            Some(store.clone()),
            Some(members),
            &signed_in(sign_in_claims(Some("Dana@Example.com"))),
        )
        .await;
        assert_eq!(
            response
                .headers()
                .get(header::CACHE_CONTROL)
                .unwrap(),
            "no-store"
        );
        let (status, body) = body_of(response).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["identity"], "dana@example.com");
        assert_eq!(body["header"], "X-Agent-Stream-Key");
        assert!(body.get("projects").is_none(), "no projects without project attribution");
        assert!(
            body.get("project_required")
                .is_none(),
            "no project is required without project attribution"
        );
        let key = body["key"].as_str().unwrap();
        let meta = store
            .validate("claude-code", key)
            .await
            .unwrap()
            .expect("the key authenticates");
        assert_eq!(meta.caller_name(), "dana@example.com");
        assert_eq!(body["key_id"], meta.key_id.as_str());
    }

    #[tokio::test]
    async fn a_sign_in_that_does_not_verify_or_names_no_one_gets_no_key() {
        let (_strategies, middleware, strategy_id) = sign_in_middleware().await;
        let (_keys, store) = key_store().await;
        let (_members, members) = member_store().await;
        let surface = surface_issuing_keys(&strategy_id);

        let mut wrong_audience = sign_in_claims(Some("dana@example.com"));
        wrong_audience["aud"] = serde_json::json!("api://someone-else");
        let cases = [
            (HeaderMap::new(), StatusCode::UNAUTHORIZED, "sign_in_failed"),
            (signed_in(wrong_audience), StatusCode::UNAUTHORIZED, "sign_in_failed"),
            (signed_in(sign_in_claims(None)), StatusCode::FORBIDDEN, "sign_in_refused"),
        ];
        for (headers, expected_status, expected_code) in cases {
            let (status, body) = body_of(
                serve(Some(surface.clone()), Some(&middleware), Some(store.clone()), Some(members.clone()), &headers)
                    .await,
            )
            .await;
            assert_eq!(status, expected_status);
            assert_eq!(body["error"]["code"], expected_code);
        }
        assert!(
            store
                .list("claude-code")
                .await
                .unwrap()
                .is_empty(),
            "no key was issued"
        );
    }

    async fn key_middleware(store: Arc<FsApiKeyStore>) -> (tempfile::TempDir, SourceAuthMiddleware) {
        use crate::jwt_bearer::{FileSystemJwtVerificationStrategyStore, JwksClient};

        let dir = tempfile::tempdir().unwrap();
        let strategies = FileSystemJwtVerificationStrategyStore::new(dir.path().join("strategies"))
            .await
            .unwrap();
        let middleware = SourceAuthMiddleware::new(
            Arc::new(strategies),
            Arc::new(JwksClient::new(reqwest::Client::new())),
            None,
            Arc::new(dashmap::DashMap::new()),
            Some(store),
            None,
        );
        (dir, middleware)
    }

    fn presenting(key: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert("X-Agent-Stream-Key", HeaderValue::from_str(key).unwrap());
        headers
    }

    fn requiring_a_project(mut surface: PipeConfig) -> PipeConfig {
        if let PipeType::IDECatalog { config } = &mut surface.pipe_type {
            config.project_attribution = Some(ProjectAttributionConfig { enabled: true, required: true });
        }
        surface
    }

    #[tokio::test]
    async fn a_personal_key_is_described_with_its_current_projects() {
        let (_keys, store) = key_store().await;
        let (_auth, middleware) = key_middleware(store.clone()).await;
        let (_members, members) = member_store().await;
        let (created, _) = issue(store.as_ref(), "claude-code", "dana@example.com", 30, Utc::now(), no_limit())
            .await
            .unwrap();

        let response = describe(
            Some(surface_issuing_keys("any-strategy")),
            Some(&middleware),
            Some(members.clone()),
            &presenting(&created.secret),
        )
        .await;
        assert_eq!(
            response
                .headers()
                .get(header::CACHE_CONTROL)
                .unwrap(),
            "no-store"
        );
        let (status, body) = body_of(response).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, serde_json::json!({ "identity": "dana@example.com" }), "no key and no projects");

        let (status, body) = body_of(
            describe(
                Some(requiring_a_project(surface_issuing_keys("any-strategy"))),
                Some(&middleware),
                Some(members),
                &presenting(&created.secret),
            )
            .await,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            body,
            serde_json::json!({ "identity": "dana@example.com", "projects": [], "project_required": true })
        );
    }

    #[tokio::test]
    async fn a_key_that_is_not_a_live_personal_key_is_not_accepted() {
        let (_keys, store) = key_store().await;
        let (_auth, middleware) = key_middleware(store.clone()).await;
        let (_members, members) = member_store().await;
        let (revoked, _) = issue(store.as_ref(), "claude-code", "dana@example.com", 30, Utc::now(), no_limit())
            .await
            .unwrap();
        store
            .revoke("claude-code", &revoked.key_id, "operator")
            .await
            .unwrap();
        let operator_key = store
            .create("claude-code", "ci-runner", None, "operator")
            .await
            .unwrap();

        for (case, headers) in [
            ("revoked", presenting(&revoked.secret)),
            ("operator key", presenting(&operator_key.secret)),
            ("unknown", presenting("assec_not-a-key")),
            ("missing", HeaderMap::new()),
        ] {
            let (status, body) = body_of(
                describe(
                    Some(surface_issuing_keys("any-strategy")),
                    Some(&middleware),
                    Some(members.clone()),
                    &headers,
                )
                .await,
            )
            .await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{case}");
            assert_eq!(body["error"]["code"], "key_not_accepted", "{case}");
        }

        let (status, body) = body_of(
            describe(
                Some(ide_pipe(managed_keys("claude-code", in_header("X-Agent-Stream-Key")))),
                Some(&middleware),
                Some(members),
                &presenting(&revoked.secret),
            )
            .await,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "a surface that issues no personal keys describes none");
        assert_eq!(body["error"]["code"], "not_found");
    }

    #[tokio::test]
    async fn a_developer_whose_member_is_disabled_gets_no_key() {
        use crate::entity_status::EntityStatus;
        use crate::members::types::{Member, MemberIdentifier};

        let (_strategies, middleware, strategy_id) = sign_in_middleware().await;
        let (_keys, store) = key_store().await;
        let (_members, members) = member_store().await;
        let now = Utc::now();
        members
            .save(Member {
                id: "m-dana".to_string(),
                name: None,
                description: None,
                status: EntityStatus::Disabled,
                system: false,
                tenant_id: None,
                test_fixture: false,
                auto_provisioned: false,
                identifiers: vec![MemberIdentifier::Email {
                    email: "dana@example.com".to_string(),
                }],
                monthly_budget_usd: None,
                monthly_token_cap: None,
                budget_period_anchor: None,
                requests_per_minute: None,
                tokens_per_minute: None,
                allowed_models: None,
                created_at: now,
                updated_at: now,
            })
            .await
            .unwrap();

        let (status, body) = body_of(
            serve(
                Some(surface_issuing_keys(&strategy_id)),
                Some(&middleware),
                Some(store.clone()),
                Some(members.clone()),
                &signed_in(sign_in_claims(Some("dana@example.com"))),
            )
            .await,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["error"]["code"], "sign_in_refused");
        assert!(
            store
                .list("claude-code")
                .await
                .unwrap()
                .is_empty(),
            "no key was issued"
        );

        let (held, _) = issue(store.as_ref(), "claude-code", "dana@example.com", 30, now, no_limit())
            .await
            .unwrap();
        let (_auth, key_middleware) = key_middleware(store.clone()).await;
        let (status, body) = body_of(
            describe(
                Some(surface_issuing_keys(&strategy_id)),
                Some(&key_middleware),
                Some(members),
                &presenting(&held.secret),
            )
            .await,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "a key issued before the Member was disabled is refused");
        assert_eq!(body["error"]["code"], "sign_in_refused");
    }

    #[tokio::test]
    async fn a_tenants_surface_treats_another_tenants_member_as_absent() {
        use crate::entity_status::EntityStatus;
        use crate::members::types::{Member, MemberIdentifier};

        let (_strategies, middleware, strategy_id) = sign_in_middleware().await;
        let (_keys, store) = key_store().await;
        let (_members, members) = member_store().await;
        let now = Utc::now();
        members
            .save(Member {
                id: "m-dana".to_string(),
                name: None,
                description: None,
                status: EntityStatus::Disabled,
                system: false,
                tenant_id: Some("tenant-b".to_string()),
                test_fixture: false,
                auto_provisioned: false,
                identifiers: vec![MemberIdentifier::Email {
                    email: "dana@example.com".to_string(),
                }],
                monthly_budget_usd: None,
                monthly_token_cap: None,
                budget_period_anchor: None,
                requests_per_minute: None,
                tokens_per_minute: None,
                allowed_models: None,
                created_at: now,
                updated_at: now,
            })
            .await
            .unwrap();
        let mut surface = requiring_a_project(surface_issuing_keys(&strategy_id));
        surface.tenant_id = Some("tenant-a".to_string());

        let (status, body) = body_of(
            serve(
                Some(surface.clone()),
                Some(&middleware),
                Some(store.clone()),
                Some(members.clone()),
                &signed_in(sign_in_claims(Some("dana@example.com"))),
            )
            .await,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "another tenant's disabled Member is not revealed: {body}");
        assert_eq!(body["projects"], serde_json::json!([]));

        let (_auth, key_middleware) = key_middleware(store.clone()).await;
        let (status, body) = body_of(
            describe(
                Some(surface),
                Some(&key_middleware),
                Some(members.clone()),
                &presenting(body["key"].as_str().unwrap()),
            )
            .await,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["projects"], serde_json::json!([]));

        let mut own = surface_issuing_keys(&strategy_id);
        own.tenant_id = Some("tenant-b".to_string());
        let (status, body) = body_of(
            serve(
                Some(own),
                Some(&middleware),
                Some(store),
                Some(members),
                &signed_in(sign_in_claims(Some("dana@example.com"))),
            )
            .await,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "the Member's own tenant still refuses them");
        assert_eq!(body["error"]["code"], "sign_in_refused");
    }

    #[tokio::test]
    async fn a_developer_in_no_team_is_told_the_surface_requires_a_project() {
        let (_strategies, middleware, strategy_id) = sign_in_middleware().await;
        let (_keys, store) = key_store().await;
        let (_members, members) = member_store().await;
        let response = serve(
            Some(requiring_a_project(surface_issuing_keys(&strategy_id))),
            Some(&middleware),
            Some(store),
            Some(members),
            &signed_in(sign_in_claims(Some("dana@example.com"))),
        )
        .await;
        let (status, body) = body_of(response).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["projects"], serde_json::json!([]), "a developer with no Member is in no Team");
        assert_eq!(body["project_required"], true);
    }

    #[tokio::test]
    async fn a_throttled_request_says_when_to_try_again() {
        let response = Refusal::Throttled(std::time::Duration::from_millis(12_400)).into_response();
        assert_eq!(
            response
                .headers()
                .get(header::RETRY_AFTER)
                .unwrap(),
            "13",
            "a part second is rounded up so the client does not retry too soon"
        );
        let (status, body) = body_of(response).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(body["error"]["code"], "too_many_requests");
        assert!(
            Refusal::Throttled(std::time::Duration::ZERO)
                .into_response()
                .headers()
                .get(header::RETRY_AFTER)
                .is_some_and(|value| value == "1")
        );
    }

    #[test]
    fn a_project_carries_its_team_id_and_name() {
        let team: Team = serde_json::from_value(
            serde_json::json!({ "id": "7d0c5a52-3f1e-4c55-9a43-4a3f8b0e2c11", "name": "Payments" }),
        )
        .unwrap();
        assert_eq!(
            serde_json::to_value(PersonalKeyProject::from(team)).unwrap(),
            serde_json::json!({ "id": "7d0c5a52-3f1e-4c55-9a43-4a3f8b0e2c11", "name": "Payments" })
        );
    }

    #[test]
    fn an_issued_key_never_shows_in_debug_output() {
        let issued = IssuedPersonalKey {
            key: "askey_secret-value".to_string(),
            key_id: "askey_0f1e2d".to_string(),
            header: "X-Agent-Stream-Key".to_string(),
            identity: "dana@example.com".to_string(),
            expires_at: None,
            projects: None,
            project_required: false,
        };
        let shown = format!("{issued:?}");
        assert!(!shown.contains("secret-value"), "{shown}");
        assert!(shown.contains("[REDACTED]") && shown.contains("askey_0f1e2d"), "{shown}");
    }

    #[tokio::test]
    async fn a_surface_that_issues_no_keys_answers_not_found() {
        let (_strategies, middleware, strategy_id) = sign_in_middleware().await;
        let (_keys, store) = key_store().await;
        let (_members, members) = member_store().await;
        let headers = signed_in(sign_in_claims(Some("dana@example.com")));

        let mut switched_off = surface_issuing_keys(&strategy_id);
        if let PipeType::IDECatalog { config } = &mut switched_off.pipe_type {
            config
                .personal_keys
                .as_mut()
                .unwrap()
                .enabled = false;
        }
        let mut disabled = surface_issuing_keys(&strategy_id);
        disabled.status = crate::entity_status::EntityStatus::Disabled;

        for pipe in [None, Some(ide_pipe(None)), Some(switched_off), Some(disabled)] {
            let (status, body) =
                body_of(serve(pipe, Some(&middleware), Some(store.clone()), Some(members.clone()), &headers).await)
                    .await;
            assert_eq!(status, StatusCode::NOT_FOUND);
            assert_eq!(body["error"]["code"], "not_found");
        }
    }

    #[tokio::test]
    async fn a_surface_that_cannot_keep_keys_is_unavailable() {
        let (_strategies, middleware, strategy_id) = sign_in_middleware().await;
        let (_keys, store) = key_store().await;
        let (_members, members) = member_store().await;
        let headers = signed_in(sign_in_claims(Some("dana@example.com")));

        let mut elsewhere = surface_issuing_keys(&strategy_id);
        elsewhere.source_auth = managed_keys("another-surface", in_header("X-Agent-Stream-Key"));
        let (status, _) = body_of(
            serve(Some(elsewhere), Some(&middleware), Some(store.clone()), Some(members.clone()), &headers).await,
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);

        let (status, body) = body_of(
            serve(Some(surface_issuing_keys(&strategy_id)), Some(&middleware), None, Some(members.clone()), &headers)
                .await,
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body["error"]["code"], "personal_keys_unavailable");

        let (status, body) = body_of(
            serve(Some(surface_issuing_keys(&strategy_id)), Some(&middleware), Some(store.clone()), None, &headers)
                .await,
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "a Member store that cannot be checked issues nothing");
        assert_eq!(body["error"]["code"], "personal_keys_unavailable");

        let mut no_lifetime = surface_issuing_keys(&strategy_id);
        if let PipeType::IDECatalog { config } = &mut no_lifetime.pipe_type {
            config
                .personal_keys
                .as_mut()
                .unwrap()
                .lifetime_days = 0;
        }
        for pipe in [no_lifetime, surface_issuing_keys("no-such-strategy")] {
            let (status, body) = body_of(
                serve(Some(pipe), Some(&middleware), Some(store.clone()), Some(members.clone()), &headers).await,
            )
            .await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(body["error"]["code"], "personal_keys_unavailable");
        }
        assert!(
            store
                .list("claude-code")
                .await
                .unwrap()
                .is_empty(),
            "no key was issued"
        );
    }
}
