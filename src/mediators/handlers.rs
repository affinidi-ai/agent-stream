use affinidi_secrets_resolver::secrets::Secret;
use axum::{Extension, Json, extract::Path, http::StatusCode};
use serde::{Deserialize, Serialize};

use crate::auth_manager::pat::{PatContext, PatResourceScope};
use crate::gateways::connection_points::ConnectionPointStore;
use crate::gateways::mediator_access::{AwaitedDid, ContinueError, DidRole, lock, require_admitted};
use crate::mediators::utils::extract_mediator_info;
use crate::tenancy::{PatTenantContext, ResourceKind, can_access, scope_allows_resource, tenant_for_create};

use super::MediatorStore;
use super::types::{Mediator, MediatorResponse, MediatorStatus};

// Trust pings and other mediator DIDComm operations go through a
// `DIDCommClient`, which owns the ATM/profile/TDK state and creates a fresh
// ephemeral session profile per ping (tearing its websocket down afterwards) so
// a reset mediator never wedges a stale cached socket.
use crate::comm::didcomm::client::DIDCommClient;

/// Request body for creating a mediator
#[derive(Debug, Deserialize)]
pub struct CreateMediatorRequest {
    #[serde(default)]
    pub tenant_id: Option<String>,
    pub name: String,
    pub description: String,
    pub did: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub did_document: Option<serde_json::Value>,
}

fn tenant_context(context: &Option<Extension<PatTenantContext>>) -> Option<&PatTenantContext> {
    context
        .as_ref()
        .map(|Extension(context)| context)
}

fn resource_scope(scope: &Option<Extension<PatResourceScope>>) -> Option<&PatResourceScope> {
    scope
        .as_ref()
        .map(|Extension(scope)| scope)
}

fn mediator_allowed(
    mediator: &Mediator,
    context: &Option<Extension<PatTenantContext>>,
    scope: &Option<Extension<PatResourceScope>>,
) -> bool {
    can_access(mediator.tenant_id.as_deref(), tenant_context(context))
        && scope_allows_resource(resource_scope(scope), tenant_context(context), ResourceKind::Mediators, &mediator.id)
}

/// Request body for updating a mediator
#[derive(Debug, Deserialize)]
pub struct UpdateMediatorRequest {
    pub name: Option<String>,
    pub description: Option<String>,
    pub did: Option<String>,
    pub status: Option<MediatorStatus>,
}

/// Request body for checking authentication compatibility
#[derive(Debug, Deserialize)]
pub struct CheckAuthRequest {
    pub did: String,
    pub did_document: serde_json::Value,
}

/// Response body for authentication compatibility check
#[derive(Debug, Serialize)]
pub struct CheckAuthResponse {
    pub compatible: bool,
    pub error: Option<String>,
    pub endpoint_url: Option<String>,
}

/// List all mediators
pub async fn list_mediators<S: MediatorStore>(
    Extension(store): Extension<std::sync::Arc<S>>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
) -> Result<Json<Vec<MediatorResponse>>, (StatusCode, String)> {
    let mut mediators = store
        .list_all()
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to list mediators: {}", e)))?;
    mediators.retain(|mediator| mediator_allowed(mediator, &context, &scope));

    Ok(Json(
        mediators
            .into_iter()
            .map(MediatorResponse::from)
            .collect(),
    ))
}

/// List mediators compatible with OOB invitation creation
/// All stored mediators are compatible (validated during addition)
pub async fn list_compatible_mediators<S: MediatorStore>(
    Extension(store): Extension<std::sync::Arc<S>>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
) -> Result<Json<Vec<MediatorResponse>>, (StatusCode, String)> {
    let mut mediators = store
        .list_all()
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to list mediators: {}", e)))?;
    mediators.retain(|mediator| mediator_allowed(mediator, &context, &scope));

    tracing::info!("Returning {} mediators (all are compatible)", mediators.len());

    Ok(Json(
        mediators
            .into_iter()
            .map(MediatorResponse::from)
            .collect(),
    ))
}

/// Get a mediator by ID
pub async fn get_mediator<S: MediatorStore>(
    Extension(store): Extension<std::sync::Arc<S>>,
    Path(id): Path<String>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
) -> Result<Json<MediatorResponse>, (StatusCode, String)> {
    let mediator = store
        .get(&id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to get mediator: {}", e)))?
        .ok_or_else(|| (StatusCode::NOT_FOUND, "Mediator not found".to_string()))?;
    if !mediator_allowed(&mediator, &context, &scope) {
        return Err((StatusCode::NOT_FOUND, "Mediator not found".to_string()));
    }

    Ok(Json(mediator.into()))
}

/// Create a new mediator
pub async fn create_mediator<S: MediatorStore>(
    Extension(store): Extension<std::sync::Arc<S>>,
    Extension(notification_store): Extension<Option<std::sync::Arc<crate::integrations::FileSystemNotificationStore>>>,
    pat: Option<Extension<PatContext>>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
    Json(mut req): Json<CreateMediatorRequest>,
) -> Result<Json<MediatorResponse>, (StatusCode, String)> {
    use did_peer::{
        DIDPeer, DIDPeerCreateKeys, DIDPeerKeys, DIDPeerService, PeerServiceEndPoint, PeerServiceEndPointShort,
    };

    req.tenant_id = tenant_for_create(req.tenant_id.take(), pat.is_some(), tenant_context(&context))
        .map_err(|message| (StatusCode::FORBIDDEN, message.to_string()))?;
    if let Err(e) = crate::config::enforce_add("connections.mediators").await {
        return Err((StatusCode::FORBIDDEN, e.message()));
    }

    // Generate did:peer for this mediator connection.
    // Key agreement uses X25519 (the DIDComm default curve required for
    // authentication/encryption with the mediator).
    let mut ed25519_secret = Secret::generate_ed25519(None, None);
    let mut x25519_secret = Secret::generate_x25519(None, None)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to generate X25519 key: {}", e)))?;

    // Extract public key multibase from secrets
    let ed25519_multibase = ed25519_secret
        .get_public_keymultibase()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to get Ed25519 multibase: {:?}", e)))?;
    let x25519_multibase = x25519_secret
        .get_public_keymultibase()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to get X25519 multibase: {:?}", e)))?;

    let keys = vec![
        DIDPeerCreateKeys {
            purpose: DIDPeerKeys::Verification,
            type_: None,
            public_key_multibase: Some(ed25519_multibase),
        },
        DIDPeerCreateKeys {
            purpose: DIDPeerKeys::Encryption,
            type_: None,
            public_key_multibase: Some(x25519_multibase),
        },
    ];

    // DIDComm service endpoint pointing at the mediator (by DID), so the
    // mediator recognises it routes for this DID during authentication.
    let services = vec![DIDPeerService {
        _type: "dm".into(),
        id: None,
        service_end_point: PeerServiceEndPoint::Short(PeerServiceEndPointShort::URI(req.did.clone())),
    }];

    let (our_did, _) = DIDPeer::create_peer_did(&keys, Some(&services))
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to create did:peer: {}", e)))?;

    tracing::info!("Generated did:peer {} for mediator connection", our_did);

    // Update secret IDs to match the did:peer.
    // #key-1 = Ed25519 (verification), #key-2 = X25519 (key agreement).
    ed25519_secret.id = format!("{}#key-1", our_did);
    x25519_secret.id = format!("{}#key-2", our_did);

    let secrets = vec![ed25519_secret, x25519_secret];
    let secrets_json = serde_json::to_value(&secrets)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to serialize secrets: {}", e)))?;

    // Fix malformed service endpoints in the DID document
    // Some mediators incorrectly use colons instead of slashes in URLs
    let fixed_did_document = req
        .did_document
        .map(|doc| fix_malformed_service_endpoints(doc, &req.did));
    crate::mediators::transport::resolve_and_validate_mediator_documents(&req.did, fixed_did_document.clone())
        .await
        .map_err(|error| (StatusCode::BAD_REQUEST, error))?;

    let mut mediator = Mediator::new(req.name, req.description, req.did, fixed_did_document);
    mediator.tenant_id = req.tenant_id;
    if !mediator_allowed(&mediator, &context, &scope) {
        return Err((StatusCode::FORBIDDEN, "Mediator is outside this token's permitted scope".into()));
    }
    mediator.our_did = Some(our_did);
    mediator.our_secrets = Some(secrets_json);

    store
        .create(&mediator)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to store mediator: {}", e)))?;

    // Trigger mediator created event
    if let Some(ref notif_store) = notification_store {
        let mediator_clone = mediator.clone();
        let notif = notif_store.clone();
        tokio::spawn(async move {
            let status_str = match mediator_clone.status {
                crate::mediators::types::MediatorStatus::Active => "Active".to_string(),
                crate::mediators::types::MediatorStatus::Disabled => "Inactive".to_string(),
            };
            let mediator_trigger = crate::integrations::mediator_integration_triggers::Mediator {
                id: mediator_clone.id.clone(),
                name: mediator_clone.name.clone(),
                description: mediator_clone
                    .description
                    .clone(),
                did: mediator_clone.did.clone(),
                status: status_str,
                our_did: mediator_clone.our_did.clone(),
                created_at: Some(
                    mediator_clone
                        .created_at
                        .to_rfc3339(),
                ),
                updated_at: Some(
                    mediator_clone
                        .updated_at
                        .to_rfc3339(),
                ),
            };
            crate::integrations::mediator_integration_triggers::trigger_mediator_created(&notif, &mediator_trigger)
                .await;
        });
    }

    Ok(Json(mediator.into()))
}

/// Fix malformed service endpoints in DID documents
/// Some mediators incorrectly generate serviceEndpoint URLs with colons instead of slashes
/// Example: https://domain:path:to -> https://domain/path/to
fn fix_malformed_service_endpoints(
    mut did_document: serde_json::Value,
    did: &str,
) -> serde_json::Value {
    // Extract the domain from the DID
    // did:web:domain:path:segments -> domain
    // did:webvh:scid:domain:path:segments -> domain
    let domain = if let Some(domain_part) = did.strip_prefix("did:web:") {
        domain_part
            .split(':')
            .next()
            .unwrap_or("")
    } else if let Some(domain_part) = did.strip_prefix("did:webvh:") {
        let parts: Vec<&str> = domain_part
            .split(':')
            .collect();
        if parts.is_empty() {
            return did_document;
        }
        let has_scid = parts.len() >= 2 && !parts[0].contains('.') && !parts[0].contains('%');
        let domain_idx = if has_scid { 1 } else { 0 };
        parts
            .get(domain_idx)
            .copied()
            .unwrap_or("")
    } else {
        return did_document; // Not a did:web, return as-is
    };

    // Process services array
    if let Some(services) = did_document
        .get_mut("service")
        .and_then(|v| v.as_array_mut())
    {
        for service in services.iter_mut() {
            if let Some(endpoint) = service.get_mut("serviceEndpoint")
                && let Some(url_str) = endpoint.as_str()
            {
                // Check if URL has malformed colons after the domain
                // Pattern: https://domain:something -> https://domain/something
                if let Some(fixed_url) = fix_malformed_url(url_str, domain) {
                    tracing::warn!("Fixed malformed service endpoint: {} -> {}", url_str, fixed_url);
                    *endpoint = serde_json::Value::String(fixed_url);
                }
            }
        }
    }

    did_document
}

/// Fix a malformed URL by replacing colons with slashes after the domain
fn fix_malformed_url(
    url: &str,
    domain: &str,
) -> Option<String> {
    // Check if URL contains the domain followed by colons
    if let Some(after_https) = url.strip_prefix("https://")
        && after_https.starts_with(domain)
        && after_https.len() > domain.len()
    {
        let rest = &after_https[domain.len()..];
        // If the character after domain is a colon (not part of port), it's malformed
        if rest.starts_with(':')
            && !rest[1..]
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_digit())
        {
            // Replace colons with slashes in the path portion
            let fixed_path = rest.replace(':', "/");
            return Some(format!("https://{}{}", domain, fixed_path));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{
        CheckAuthRequest, Mediator, PatResourceScope, PatTenantContext, fix_malformed_service_endpoints,
        mediator_allowed,
    };
    use axum::Extension;
    use serde_json::json;

    use crate::gateways::connection_points::test_mediator;
    use crate::gateways::mediator_access::ContinueError;
    use crate::mediators::{FileSystemMediatorStore, MediatorStore};

    use super::{check_mediator_access, check_stored_mediator};

    /// A stored mediator on a test mediator that admits every DID until told otherwise,
    /// with a did:peer of its own.
    async fn stored_mediator() -> (std::sync::Arc<FileSystemMediatorStore>, Mediator, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let store = std::sync::Arc::new(
            FileSystemMediatorStore::new(dir.path().to_path_buf())
                .await
                .unwrap(),
        );
        let mediator_did = format!("did:web:{}.mediators.example", uuid::Uuid::new_v4());
        test_mediator::install(&mediator_did, Err("unused".to_string()));
        let mut mediator = Mediator::new("Test".into(), String::new(), mediator_did, None);
        mediator.our_did = Some(format!("did:peer:2.{}", uuid::Uuid::new_v4()));
        mediator.our_secrets = Some(json!([]));
        store
            .create(&mediator)
            .await
            .unwrap();
        (store, mediator, dir)
    }

    async fn stored(
        store: &FileSystemMediatorStore,
        mediator: &Mediator,
    ) -> Mediator {
        store
            .get(&mediator.id)
            .await
            .unwrap()
            .unwrap()
    }

    #[tokio::test]
    async fn an_admitted_mediator_is_not_waiting() {
        let (store, mut mediator, _dir) = stored_mediator().await;

        check_stored_mediator(store.as_ref(), &mut mediator)
            .await
            .expect("an admitting mediator");

        assert!(
            !stored(&store, &mediator)
                .await
                .awaiting_mediator_access
        );
    }

    #[tokio::test]
    async fn a_refusal_is_a_pause_naming_the_did_not_an_error() {
        let (store, mut mediator, _dir) = stored_mediator().await;
        let our_did = mediator
            .our_did
            .clone()
            .unwrap();
        test_mediator::refuse(&our_did);

        let outcome = check_stored_mediator(store.as_ref(), &mut mediator).await;

        match outcome {
            Err(ContinueError::Refused(awaited)) => {
                assert_eq!(awaited.did, our_did);
                assert_eq!(awaited.mediator_did, mediator.did);
            }
            other => panic!("Expected a refusal, got {other:?}"),
        }
        assert!(
            stored(&store, &mediator)
                .await
                .awaiting_mediator_access
        );
    }

    #[tokio::test]
    async fn admission_after_a_refusal_clears_the_pause() {
        let (store, mut mediator, _dir) = stored_mediator().await;
        let our_did = mediator
            .our_did
            .clone()
            .unwrap();
        test_mediator::refuse(&our_did);
        let _ = check_stored_mediator(store.as_ref(), &mut mediator).await;
        test_mediator::admit(&our_did);

        check_stored_mediator(store.as_ref(), &mut mediator)
            .await
            .expect("the mediator now admits the DID");

        assert!(
            !stored(&store, &mediator)
                .await
                .awaiting_mediator_access
        );
    }

    #[tokio::test]
    async fn a_network_failure_is_an_error_and_leaves_the_pause_as_it_was() {
        let (store, mut mediator, _dir) = stored_mediator().await;
        let our_did = mediator
            .our_did
            .clone()
            .unwrap();
        test_mediator::unreachable(&our_did);

        let outcome = check_stored_mediator(store.as_ref(), &mut mediator).await;
        match outcome {
            Err(ContinueError::Failed(status, message)) => {
                assert_eq!(status, axum::http::StatusCode::BAD_GATEWAY);
                assert!(message.contains(&our_did), "{message}");
            }
            other => panic!("Expected a failure, got {other:?}"),
        }
        assert!(
            !stored(&store, &mediator)
                .await
                .awaiting_mediator_access
        );

        let mut waiting = mediator.clone();
        waiting.awaiting_mediator_access = true;
        store
            .update(&waiting)
            .await
            .unwrap();
        let _ = check_stored_mediator(store.as_ref(), &mut waiting).await;
        assert!(
            stored(&store, &mediator)
                .await
                .awaiting_mediator_access,
            "an unreachable mediator keeps the pause"
        );
    }

    #[tokio::test]
    async fn a_mediator_deleted_during_the_check_is_not_saved_back() {
        let (store, mut mediator, _dir) = stored_mediator().await;
        let our_did = mediator
            .our_did
            .clone()
            .unwrap();
        test_mediator::refuse(&our_did);
        store
            .delete(&mediator.id)
            .await
            .unwrap();

        let outcome = check_stored_mediator(store.as_ref(), &mut mediator).await;

        assert!(matches!(outcome, Err(ContinueError::Failed(axum::http::StatusCode::NOT_FOUND, _))));
        assert!(
            store
                .get(&mediator.id)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn an_edit_made_during_the_check_survives_it() {
        let (store, mut mediator, _dir) = stored_mediator().await;
        let our_did = mediator
            .our_did
            .clone()
            .unwrap();
        test_mediator::refuse(&our_did);
        let mut renamed = mediator.clone();
        renamed.name = "Renamed".into();
        store
            .update(&renamed)
            .await
            .unwrap();

        let _ = check_stored_mediator(store.as_ref(), &mut mediator).await;

        let saved = stored(&store, &mediator).await;
        assert_eq!(saved.name, "Renamed");
        assert!(saved.awaiting_mediator_access);
    }

    #[tokio::test]
    async fn a_mediator_without_a_did_peer_cannot_be_checked() {
        let (store, mut mediator, _dir) = stored_mediator().await;
        mediator.our_did = None;

        let outcome = check_stored_mediator(store.as_ref(), &mut mediator).await;

        assert!(matches!(outcome, Err(ContinueError::Failed(axum::http::StatusCode::INTERNAL_SERVER_ERROR, _))));
    }

    #[tokio::test]
    async fn the_check_route_answers_the_updated_mediator_or_a_refusal() {
        let (store, mediator, _dir) = stored_mediator().await;
        let our_did = mediator
            .our_did
            .clone()
            .unwrap();
        test_mediator::refuse(&our_did);

        let refused = check_mediator_access::<FileSystemMediatorStore>(
            axum::extract::Path(mediator.id.clone()),
            Extension(store.clone()),
            None,
            None,
        )
        .await;
        assert!(matches!(refused, Err(ContinueError::Refused(_))));

        test_mediator::admit(&our_did);
        let admitted = check_mediator_access::<FileSystemMediatorStore>(
            axum::extract::Path(mediator.id.clone()),
            Extension(store.clone()),
            None,
            None,
        )
        .await
        .expect("admitted");
        assert!(
            !admitted
                .0
                .awaiting_mediator_access
        );

        let missing = check_mediator_access::<FileSystemMediatorStore>(
            axum::extract::Path("missing".to_string()),
            Extension(store),
            None,
            None,
        )
        .await;
        assert!(matches!(missing, Err(ContinueError::Failed(axum::http::StatusCode::NOT_FOUND, _))));
    }

    #[tokio::test]
    async fn the_check_route_is_refused_outside_the_token_scope() {
        let (store, mediator, _dir) = stored_mediator().await;
        let context = Some(Extension(PatTenantContext {
            token_id: "asat_test".into(),
            tenant_id: "tenant-a".into(),
        }));

        let outcome = check_mediator_access::<FileSystemMediatorStore>(
            axum::extract::Path(mediator.id.clone()),
            Extension(store),
            context,
            None,
        )
        .await;

        assert!(matches!(outcome, Err(ContinueError::Failed(axum::http::StatusCode::FORBIDDEN, _))));
    }

    #[test]
    fn canonical_mediator_access_combines_tenant_kind_and_id() {
        let context = Some(Extension(PatTenantContext {
            token_id: "asat_test".into(),
            tenant_id: "tenant-a".into(),
        }));
        let scope = Some(Extension(PatResourceScope(std::sync::Arc::new(
            regex::Regex::new(r"\ATENANT:tenant-a:mediators:mediator-1\z").unwrap(),
        ))));
        let mut mediator = Mediator::new("Mediator".into(), String::new(), "did:web:mediator".into(), None);
        mediator.id = "mediator-1".into();

        mediator.tenant_id = Some("tenant-a".into());
        assert!(mediator_allowed(&mediator, &context, &scope));

        mediator.tenant_id = None;
        // Untenanted (legacy) record now denied to a tenant PAT (fail-closed hardening).
        assert!(!mediator_allowed(&mediator, &context, &scope));

        mediator.tenant_id = Some("tenant-b".into());
        assert!(!mediator_allowed(&mediator, &context, &scope));

        let wrong_kind = Some(Extension(PatResourceScope(std::sync::Arc::new(
            regex::Regex::new(r"\ATENANT:tenant-a:gateways:mediator-1\z").unwrap(),
        ))));
        mediator.tenant_id = Some("tenant-a".into());
        assert!(!mediator_allowed(&mediator, &context, &wrong_kind));
    }

    #[test]
    fn check_auth_requires_an_independent_mediator_did() {
        let document = json!({
            "id": "did:web:attacker.example",
            "service": []
        });
        let missing_did = serde_json::from_value::<CheckAuthRequest>(json!({
            "did_document": document.clone()
        }));
        assert!(missing_did.is_err(), "the DID must not be derived from the supplied document");

        let request = serde_json::from_value::<CheckAuthRequest>(json!({
            "did": "did:web:configured.example",
            "did_document": document
        }))
        .expect("an independently supplied DID is accepted");
        assert_eq!(request.did, "did:web:configured.example");
    }

    #[test]
    fn fix_malformed_service_endpoints_supports_didwebvh() {
        let doc = json!({
            "service": [{
                "serviceEndpoint": "https://mediator.example.com:mediator:v1"
            }]
        });

        let fixed = fix_malformed_service_endpoints(doc, "did:webvh:z6MkScid123:mediator.example.com:mediator:v1");

        assert_eq!(fixed["service"][0]["serviceEndpoint"], json!("https://mediator.example.com/mediator/v1"));
    }
}

/// Update a mediator
pub async fn update_mediator<S: MediatorStore>(
    Extension(store): Extension<std::sync::Arc<S>>,
    Extension(notification_store): Extension<Option<std::sync::Arc<crate::integrations::FileSystemNotificationStore>>>,
    Path(id): Path<String>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
    Json(req): Json<UpdateMediatorRequest>,
) -> Result<Json<MediatorResponse>, (StatusCode, String)> {
    // Waits for a running access check, which would otherwise save its older copy over this update.
    let _guard = lock(&format!("mediator-{id}")).await;
    let mut mediator = store
        .get(&id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to get mediator: {}", e)))?
        .ok_or_else(|| (StatusCode::NOT_FOUND, "Mediator not found".to_string()))?;
    if !mediator_allowed(&mediator, &context, &scope) {
        return Err((StatusCode::FORBIDDEN, "Mediator is outside this token's permitted scope".into()));
    }

    let old_mediator = mediator.clone();

    if let Some(name) = req.name {
        mediator.name = name;
    }
    if let Some(description) = req.description {
        mediator.description = description;
    }
    if let Some(did) = req.did
        && did != mediator.did
    {
        mediator.did = did;
        mediator.awaiting_mediator_access = false;
    }
    if let Some(status) = req.status {
        mediator.status = status;
    }

    crate::mediators::transport::resolve_and_validate_mediator_documents(&mediator.did, mediator.did_document.clone())
        .await
        .map_err(|error| (StatusCode::BAD_REQUEST, error))?;
    mediator.updated_at = chrono::Utc::now();

    store
        .update(&mediator)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to update mediator: {}", e)))?;

    // Trigger mediator updated event
    if let Some(ref notif_store) = notification_store {
        let old_mediator_clone = old_mediator.clone();
        let new_mediator_clone = mediator.clone();
        let notif = notif_store.clone();
        tokio::spawn(async move {
            let old_status_str = match old_mediator_clone.status {
                crate::mediators::types::MediatorStatus::Active => "Active".to_string(),
                crate::mediators::types::MediatorStatus::Disabled => "Inactive".to_string(),
            };
            let new_status_str = match new_mediator_clone.status {
                crate::mediators::types::MediatorStatus::Active => "Active".to_string(),
                crate::mediators::types::MediatorStatus::Disabled => "Inactive".to_string(),
            };
            let old_mediator_trigger = crate::integrations::mediator_integration_triggers::Mediator {
                id: old_mediator_clone.id.clone(),
                name: old_mediator_clone
                    .name
                    .clone(),
                description: old_mediator_clone
                    .description
                    .clone(),
                did: old_mediator_clone.did.clone(),
                status: old_status_str,
                our_did: old_mediator_clone
                    .our_did
                    .clone(),
                created_at: Some(
                    old_mediator_clone
                        .created_at
                        .to_rfc3339(),
                ),
                updated_at: Some(
                    old_mediator_clone
                        .updated_at
                        .to_rfc3339(),
                ),
            };
            let new_mediator_trigger = crate::integrations::mediator_integration_triggers::Mediator {
                id: new_mediator_clone.id.clone(),
                name: new_mediator_clone
                    .name
                    .clone(),
                description: new_mediator_clone
                    .description
                    .clone(),
                did: new_mediator_clone.did.clone(),
                status: new_status_str,
                our_did: new_mediator_clone
                    .our_did
                    .clone(),
                created_at: Some(
                    new_mediator_clone
                        .created_at
                        .to_rfc3339(),
                ),
                updated_at: Some(
                    new_mediator_clone
                        .updated_at
                        .to_rfc3339(),
                ),
            };
            crate::integrations::mediator_integration_triggers::trigger_mediator_updated(
                &notif,
                &old_mediator_trigger,
                &new_mediator_trigger,
            )
            .await;
        });
    }

    Ok(Json(mediator.into()))
}

/// Delete a mediator
pub async fn delete_mediator<S: MediatorStore>(
    Extension(store): Extension<std::sync::Arc<S>>,
    Extension(notification_store): Extension<Option<std::sync::Arc<crate::integrations::FileSystemNotificationStore>>>,
    Extension(cp_store): Extension<Option<std::sync::Arc<crate::gateways::FileSystemConnectionPointStore>>>,
    Extension(listener_manager): Extension<
        Option<std::sync::Arc<crate::gateways::connection_points::ws_listener::ConnectionPointListenerManager>>,
    >,
    Path(id): Path<String>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
) -> Result<StatusCode, (StatusCode, String)> {
    tracing::info!("Deleting mediator: {}", id);

    // Waits for a running access check, which would otherwise save the mediator back after it is gone.
    let _guard = lock(&format!("mediator-{id}")).await;

    // Get mediator before deletion for trigger
    let mediator = store
        .get(&id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to get mediator: {}", e)))?
        .ok_or_else(|| (StatusCode::NOT_FOUND, "Mediator not found".to_string()))?;
    if !mediator_allowed(&mediator, &context, &scope) {
        return Err((StatusCode::FORBIDDEN, "Mediator is outside this token's permitted scope".into()));
    }

    // Stop all connection point listeners using this mediator
    if let (Some(cp_store_ref), Some(listener_mgr)) = (cp_store.as_ref(), listener_manager.as_ref()) {
        tracing::info!("Finding connection points using mediator '{}'...", id);

        // Get all connection points
        match cp_store_ref.list_all().await {
            Ok(connection_points) => {
                // Filter to those using this mediator
                let affected_cps: Vec<_> = connection_points
                    .into_iter()
                    .filter(|cp| cp.mediator_id == id)
                    .collect();

                if !affected_cps.is_empty() {
                    tracing::info!("Found {} connection point(s) using this mediator", affected_cps.len());

                    // Stop listener for each affected connection point
                    for cp in affected_cps {
                        tracing::info!("  Stopping listener for connection point '{}'...", cp.id);
                        if let Err(e) = listener_mgr
                            .stop_listener(&cp.id)
                            .await
                        {
                            tracing::warn!("    Failed to stop listener for connection point '{}': {}", cp.id, e);
                        } else {
                            tracing::info!("    ✓ Listener stopped for connection point '{}'", cp.id);
                        }
                    }
                } else {
                    tracing::info!("No connection points using this mediator");
                }
            }
            Err(e) => {
                tracing::error!("Failed to list connection points: {}", e);
                // Continue with mediator deletion even if we can't clean up listeners
            }
        }
    } else {
        tracing::warn!("Cannot stop connection point listeners: store or listener manager not available");
    }

    store
        .delete(&id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to delete mediator: {}", e)))?;

    // Trigger mediator deleted event
    if let Some(ref notif_store) = notification_store {
        let mediator_clone = mediator.clone();
        let notif = notif_store.clone();
        tokio::spawn(async move {
            let status_str = match mediator_clone.status {
                crate::mediators::types::MediatorStatus::Active => "Active".to_string(),
                crate::mediators::types::MediatorStatus::Disabled => "Inactive".to_string(),
            };
            let mediator_trigger = crate::integrations::mediator_integration_triggers::Mediator {
                id: mediator_clone.id.clone(),
                name: mediator_clone.name.clone(),
                description: mediator_clone
                    .description
                    .clone(),
                did: mediator_clone.did.clone(),
                status: status_str,
                our_did: mediator_clone.our_did.clone(),
                created_at: Some(
                    mediator_clone
                        .created_at
                        .to_rfc3339(),
                ),
                updated_at: Some(
                    mediator_clone
                        .updated_at
                        .to_rfc3339(),
                ),
            };
            crate::integrations::mediator_integration_triggers::trigger_mediator_deleted(&notif, &mediator_trigger)
                .await;
        });
    }

    Ok(StatusCode::NO_CONTENT)
}

/// Check that a mediator's DID document names an endpoint Agent Stream can use.
///
/// Nothing signs in here: a mediator that admits only the DIDs it knows refuses any other
/// DID, so a sign-in with a DID chosen by the caller says nothing about the mediator.
/// Whether the mediator admits Agent Stream is checked with the mediator's own did:peer,
/// once the mediator is stored (see [`check_mediator_access`]).
pub async fn check_auth_compatibility(
    Json(req): Json<CheckAuthRequest>
) -> Result<Json<CheckAuthResponse>, (StatusCode, String)> {
    tracing::info!("Extracting mediator info from DID: {}", req.did);
    crate::mediators::transport::resolve_and_validate_mediator_documents(&req.did, Some(req.did_document.clone()))
        .await
        .map_err(|error| (StatusCode::BAD_REQUEST, error))?;

    let (mediator_url, _) = extract_mediator_info(&req.did_document)
        .await
        .map_err(|e| (StatusCode::BAD_REQUEST, e))?;

    Ok(Json(CheckAuthResponse {
        compatible: true,
        error: None,
        endpoint_url: Some(mediator_url),
    }))
}

/// The DID a stored mediator waits to have admitted: this Agent Stream's own did:peer.
fn awaited_did(mediator: &Mediator) -> Result<AwaitedDid, (StatusCode, String)> {
    let our_did = mediator
        .our_did
        .clone()
        .ok_or_else(missing_did_peer)?;
    Ok(AwaitedDid {
        role: DidRole::Mediator,
        did: our_did,
        mediator_did: mediator.did.clone(),
        mediator_name: mediator.name.clone(),
    })
}

fn missing_did_peer() -> (StatusCode, String) {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        "Mediator missing did:peer configuration. Please recreate the mediator.".to_string(),
    )
}

/// Signs in to the mediator with its own did:peer and records the answer on the mediator:
/// admitted clears the pause, a refusal sets it. Any other failure (the mediator cannot be
/// reached, answers `5xx`, or cannot resolve the DID) says nothing about admission, so it
/// changes nothing.
async fn check_stored_mediator<S: MediatorStore>(
    store: &S,
    mediator: &mut Mediator,
) -> Result<(), ContinueError> {
    let awaited = awaited_did(mediator)?;
    let secrets: Vec<Secret> = serde_json::from_value(
        mediator
            .our_secrets
            .clone()
            .ok_or_else(missing_did_peer)?,
    )
    .map_err(|e| {
        tracing::error!("Failed to deserialize the secrets of mediator {}: {}", mediator.id, e);
        ContinueError::Failed(StatusCode::INTERNAL_SERVER_ERROR, "Failed to load the mediator keys".to_string())
    })?;

    let outcome = require_admitted(&awaited, secrets, mediator.did_document.clone(), "").await;
    let waiting = match &outcome {
        Ok(()) => false,
        Err(ContinueError::Refused(_)) => true,
        Err(ContinueError::Failed(..)) => return outcome,
    };
    if mediator.awaiting_mediator_access != waiting {
        // The check took seconds: save onto the record as it is now, not the copy read
        // before, so an edit made meanwhile survives and a deleted mediator stays deleted.
        let mut fresh = store
            .get(&mediator.id)
            .await
            .map_err(|e| {
                ContinueError::Failed(StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to get mediator: {}", e))
            })?
            .ok_or_else(|| ContinueError::Failed(StatusCode::NOT_FOUND, "Mediator not found".to_string()))?;
        fresh.awaiting_mediator_access = waiting;
        fresh.updated_at = chrono::Utc::now();
        store
            .update(&fresh)
            .await
            .map_err(|e| {
                ContinueError::Failed(StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to update mediator: {}", e))
            })?;
        *mediator = fresh;
    }
    outcome
}

/// Check whether the mediator admits this Agent Stream's own did:peer for it.
///
/// Answers the mediator when it does (clearing a pause), `409 mediator_access_refused`
/// naming the DID to add when it refuses (setting the pause), and `502` when the answer
/// says nothing about admission, such as a mediator that cannot be reached.
pub async fn check_mediator_access<S: MediatorStore>(
    Path(id): Path<String>,
    Extension(store): Extension<std::sync::Arc<S>>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
) -> Result<Json<MediatorResponse>, ContinueError> {
    let _checking = lock(&format!("mediator-{id}")).await;
    let mut mediator = store
        .get(&id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to get mediator: {}", e)))?
        .ok_or_else(|| (StatusCode::NOT_FOUND, "Mediator not found".to_string()))?;
    if !mediator_allowed(&mediator, &context, &scope) {
        return Err((StatusCode::FORBIDDEN, "Mediator is outside this token's permitted scope".to_string()).into());
    }

    check_stored_mediator(store.as_ref(), &mut mediator).await?;
    Ok(Json(mediator.into()))
}

/// Extract the base URL from a DIDCommMessaging service endpoint
#[allow(dead_code)]
fn extract_didcomm_service_endpoint(did_document: &serde_json::Value) -> Option<String> {
    tracing::debug!(
        "Extracting DIDComm service endpoint from DID document: {}",
        serde_json::to_string_pretty(did_document).unwrap_or_default()
    );

    let services = did_document
        .get("service")?
        .as_array()?;
    tracing::debug!("Found {} services in DID document", services.len());

    // Find DIDCommMessaging service
    let didcomm_service = services
        .iter()
        .find(|service| {
            if let Some(service_type) = service.get("type") {
                tracing::debug!("Checking service type: {:?}", service_type);
                if let Some(type_str) = service_type.as_str() {
                    return type_str == "DIDCommMessaging";
                }
                if let Some(type_array) = service_type.as_array() {
                    return type_array
                        .iter()
                        .any(|t| t.as_str() == Some("DIDCommMessaging"));
                }
            }
            false
        })?;

    tracing::debug!(
        "Found DIDCommMessaging service: {}",
        serde_json::to_string_pretty(didcomm_service).unwrap_or_default()
    );

    // Extract serviceEndpoint
    let service_endpoint = didcomm_service.get("serviceEndpoint")?;

    let base_url = if let Some(url_str) = service_endpoint.as_str() {
        // Simple string endpoint
        // support for port:
        // url_str.replace("%3A", ":").to_string()
        url_str.to_string()
    } else if let Some(uri) = service_endpoint
        .get("uri")
        .and_then(|v| v.as_str())
    {
        // Object with uri field
        uri.to_string()
    } else if let Some(url) = service_endpoint
        .get("url")
        .and_then(|v| v.as_str())
    {
        // Object with url field
        url.to_string()
    } else if let Some(endpoint_array) = service_endpoint.as_array() {
        // Array of endpoint objects - find the first HTTPS endpoint
        endpoint_array
            .iter()
            .find_map(|ep| {
                if let Some(uri) = ep
                    .get("uri")
                    .and_then(|v| v.as_str())
                    && uri.starts_with("https://")
                {
                    return Some(uri.to_string());
                }
                None
            })
            .or_else(|| {
                // If no HTTPS found, try any URI
                endpoint_array
                    .first()
                    .and_then(|ep| ep.get("uri"))
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
            })?
    } else {
        tracing::warn!("Could not extract URL from serviceEndpoint: {:?}", service_endpoint);
        return None;
    };

    // Extract base URL (protocol + host)
    if let Ok(parsed_url) = url::Url::parse(&base_url) {
        Some(format!("{}://{}", parsed_url.scheme(), parsed_url.host_str()?))
    } else {
        // Try to extract with regex
        let re = regex::Regex::new(r"^(https?://[^/]+)").ok()?;
        re.captures(&base_url)
            .and_then(|cap| cap.get(1))
            .map(|m| m.as_str().to_string())
    }
}

/// Response body for trust ping
#[derive(Debug, Serialize)]
pub struct TrustPingResponse {
    pub success: bool,
    pub message: String,
    pub round_trip_ms: Option<u64>,
    /// The mediator refuses this Agent Stream's own DID until its administrator adds it,
    /// so the ping was not sent. The `message` names the DID to add.
    pub waiting_for_mediator_access: bool,
}

/// Send a trust ping to a mediator to test connectivity
pub async fn trust_ping_mediator<S: MediatorStore>(
    Path(id): Path<String>,
    Extension(store): Extension<std::sync::Arc<S>>,
    Extension(_vc_issuer): Extension<std::sync::Arc<crate::identity::vc_issuer::VCIssuer>>,
    _listener_manager: Option<Extension<std::sync::Arc<crate::gateways::ConnectionPointListenerManager>>>,
    context: Option<Extension<PatTenantContext>>,
    scope: Option<Extension<PatResourceScope>>,
) -> Result<Json<TrustPingResponse>, (StatusCode, String)> {
    use std::time::Instant;

    let total_start = Instant::now();
    let request_id = uuid::Uuid::new_v4().to_string()[..8].to_string();

    tracing::info!("[{request_id}] Trust ping requested for mediator: {}", id);

    // Get mediator from store
    let mut mediator = store
        .get(&id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to get mediator: {}", e)))?
        .ok_or_else(|| (StatusCode::NOT_FOUND, "Mediator not found".to_string()))?;
    if !mediator_allowed(&mediator, &context, &scope) {
        return Err((StatusCode::FORBIDDEN, "Mediator is outside this token's permitted scope".into()));
    }

    if mediator.awaiting_mediator_access {
        let checking = lock(&format!("mediator-{id}")).await;
        let checked = check_stored_mediator(store.as_ref(), &mut mediator).await;
        drop(checking);
        match checked {
            Ok(()) => {}
            Err(ContinueError::Refused(awaited)) => {
                return Ok(Json(TrustPingResponse {
                    success: false,
                    message: format!(
                        "Waiting for mediator access: ask the mediator's administrator to add {} to its allow list.",
                        awaited.did
                    ),
                    round_trip_ms: None,
                    waiting_for_mediator_access: true,
                }));
            }
            Err(ContinueError::Failed(status, message)) => return Err((status, message)),
        }
    }

    tracing::warn!("🆕 [{request_id}] Mediator: {} ({})", mediator.name, mediator.did);

    // Get our stored did:peer and secrets for this mediator.
    let (our_did, secrets) = if let (Some(did), Some(secrets_json)) = (&mediator.our_did, &mediator.our_secrets) {
        use affinidi_secrets_resolver::secrets::Secret;

        let secrets: Vec<Secret> = serde_json::from_value(secrets_json.clone())
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to deserialize secrets: {}", e)))?;

        tracing::info!("[{request_id}] Using stored did:peer {} for trust ping", did);
        (did.clone(), secrets)
    } else {
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            "Mediator missing did:peer configuration. Please recreate the mediator.".to_string(),
        ));
    };

    // Build a fresh DIDComm client for this ping. `new_with_mediator_document`
    // seeds the mediator DID document into the client's resolver cache so
    // authentication can find the mediator's #auth service; the client's
    // `trust_ping_mediator` then spins an ephemeral session profile per ping and
    // tears its websocket down afterwards, so a reset mediator can never wedge a
    // stale/dead socket the way the previous global profile cache did.
    let client = DIDCommClient::new_with_mediator_document(
        our_did,
        secrets,
        Some(mediator.did.clone()),
        mediator.did_document.clone(),
        Some("trust-ping".to_string()),
    )
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to build DIDComm client: {}", e)))?;
    let shutdown = client.shutdown_guard();

    tracing::info!("🔵 [{request_id}] Sending trust ping...");
    let ping = client
        .trust_ping_mediator(&mediator.did, std::time::Duration::from_secs(5))
        .await;
    shutdown.shutdown().await;
    let ping = ping.map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Trust ping failed: {}", e)))?;

    let total_elapsed = total_start.elapsed();
    tracing::warn!("🏁 [{request_id}] Trust ping operation COMPLETE - total time: {}ms", total_elapsed.as_millis());

    if ping.success {
        tracing::info!(
            "✓ [{request_id}] Trust ping successful to {} ({}ms RTT, {}ms total)",
            mediator.name,
            ping.round_trip_ms
                .unwrap_or(0),
            total_elapsed.as_millis()
        );
        Ok(Json(TrustPingResponse {
            success: true,
            message: format!(
                "Trust ping successful ({}ms)",
                ping.round_trip_ms
                    .unwrap_or(0)
            ),
            round_trip_ms: ping.round_trip_ms,
            waiting_for_mediator_access: false,
        }))
    } else {
        let message = ping
            .error
            .unwrap_or_else(|| "No pong response received".to_string());
        tracing::warn!("✗ [{request_id}] Trust ping unsuccessful for {}: {}", mediator.name, message);
        Ok(Json(TrustPingResponse {
            success: false,
            message,
            round_trip_ms: None,
            waiting_for_mediator_access: false,
        }))
    }
}
