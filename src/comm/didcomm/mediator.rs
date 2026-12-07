//! Mediator-facing DIDComm operations for [`DIDCommClient`]: DID-document
//! caching, authentication test, and trust ping. Each call uses a fresh session
//! profile, so a mediator reset never wedges a cached one: `test_authentication`
//! calls `stop_websocket()` on its profile afterwards, and `trust_ping` adds its
//! profile to the client's ATM and removes it afterwards, on timeout too.
#![allow(dead_code)]

use std::time::{Duration, Instant};

use affinidi_did_resolver_cache_sdk::DIDCacheClient;
use affinidi_messaging_sdk::profiles::ATMProfile;
use affinidi_tdk_common::TDKSharedState;

use super::client::DIDCommClient;

#[derive(Debug, Clone)]
pub struct MediatorAuthTestResult {
    pub compatible: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct MediatorTrustPingResult {
    pub success: bool,
    pub round_trip_ms: Option<u64>,
    pub error: Option<String>,
}

pub async fn cache_did_document(
    client: &DIDCommClient,
    did: &str,
    did_document: serde_json::Value,
) -> Result<(), String> {
    cache_did_document_in_tdk_state(client.tdk_state(), did, did_document).await
}

pub async fn cache_did_document_in_tdk_state(
    tdk_state: &TDKSharedState,
    did: &str,
    did_document: serde_json::Value,
) -> Result<(), String> {
    let document: affinidi_did_common::Document =
        serde_json::from_value(did_document).map_err(|e| format!("Failed to parse DID document: {:?}", e))?;

    tdk_state
        .did_resolver()
        .get_cache()
        .insert(DIDCacheClient::hash_did(did), document)
        .await;

    Ok(())
}

pub async fn test_authentication(
    client: &DIDCommClient,
    mediator_did: &str,
    timeout: Duration,
) -> Result<MediatorAuthTestResult, String> {
    let atm = client.atm().as_ref();
    let profile = client.profile();

    let alias = format!("auth-test-{}", uuid::Uuid::new_v4());

    let auth_future = ATMProfile::new(atm, Some(alias), profile.inner.did.to_string(), Some(mediator_did.to_string()));

    let result = match tokio::time::timeout(timeout, auth_future).await {
        Err(_) => Ok(MediatorAuthTestResult {
            compatible: false,
            error: Some("Authentication timed out".to_string()),
        }),
        Ok(Ok(_)) => Ok(MediatorAuthTestResult { compatible: true, error: None }),
        Ok(Err(e)) => {
            let error_msg = format!("{:?}", e);
            let mapped_error = if error_msg.contains("404") || error_msg.contains("Not Found") {
                "Authentication endpoint not found".to_string()
            } else if error_msg.contains("auth") || error_msg.contains("Auth") {
                format!("Authentication failed: {}", error_msg)
            } else {
                format!("Failed to authenticate with mediator: {}", error_msg)
            };

            Ok(MediatorAuthTestResult {
                compatible: false,
                error: Some(mapped_error),
            })
        }
    };

    if let Err(e) = profile.stop_websocket().await {
        tracing::warn!("Failed to stop websocket for did {}: {:?}", profile.inner.did, e);
    }

    result
}

pub async fn trust_ping(
    client: &DIDCommClient,
    mediator_did: &str,
    timeout: Duration,
) -> Result<MediatorTrustPingResult, String> {
    let atm = client.atm().as_ref();
    let profile = client.profile();
    let alias = format!("trust-ping-{}", uuid::Uuid::new_v4());

    let ping_future = async {
        let session_profile =
            ATMProfile::new(atm, Some(alias.clone()), profile.inner.did.to_string(), Some(mediator_did.to_string()))
                .await
                .map_err(|e| format!("Failed to create mediator profile for trust ping: {:?}", e))?;

        let session_profile = atm
            .profile_add(&session_profile, true)
            .await
            .map_err(|e| format!("Failed to enable mediator websocket: {:?}", e))?;

        let start = Instant::now();

        let ping_result = atm
            .trust_ping()
            .send_ping(&session_profile, mediator_did, true, true, false)
            .await
            .map_err(|e| format!("Failed to send trust ping: {:?}", e))?;

        let message_id = ping_result.message_id;
        let response = atm
            .message_pickup()
            .live_stream_get(&session_profile, &message_id, timeout, true)
            .await;

        let elapsed = start.elapsed().as_millis() as u64;

        match response {
            Ok(Some(_)) => Ok(MediatorTrustPingResult {
                success: true,
                round_trip_ms: Some(elapsed),
                error: None,
            }),
            Ok(None) => Ok(MediatorTrustPingResult {
                success: false,
                round_trip_ms: None,
                error: Some("No pong response received".to_string()),
            }),
            Err(e) => Ok(MediatorTrustPingResult {
                success: false,
                round_trip_ms: None,
                error: Some(format!("Trust ping error: {:?}", e)),
            }),
        }
    };

    let result = match tokio::time::timeout(timeout, ping_future).await {
        Err(_) => Ok(MediatorTrustPingResult {
            success: false,
            round_trip_ms: None,
            error: Some("Trust ping timed out".to_string()),
        }),
        Ok(result) => result,
    };

    match tokio::time::timeout(timeout, atm.profile_remove(&alias)).await {
        Ok(Ok(_)) => {}
        Ok(Err(e)) => tracing::warn!("Failed to stop websocket for did {}: {:?}", mediator_did, e),
        Err(_) => tracing::warn!("Timed out stopping websocket for did {}", mediator_did),
    }

    result
}
