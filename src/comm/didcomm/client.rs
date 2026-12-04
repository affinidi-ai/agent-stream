//! The `DIDCommClient` handle: owns `atm + profile + tdk_state` and exposes all
//! DIDComm operations for a single identity.
#![allow(dead_code)]

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use affinidi_messaging_didcomm::Message as DIDCommMessage;
use affinidi_messaging_sdk::{ATM, config::ATMConfig, messages::compat::UnpackMetadata, profiles::ATMProfile};
use affinidi_tdk_common::{TDKSharedState, profiles::TDKProfile, secrets_resolver::secrets::Secret};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

use super::mediator::{
    MediatorAuthTestResult, MediatorTrustPingResult, cache_did_document, cache_did_document_in_tdk_state,
    test_authentication, trust_ping,
};

fn decode_oob_invite(
    body: &[u8],
    now: u64,
) -> Result<DIDCommMessage, String> {
    let response: serde_json::Value =
        serde_json::from_slice(body).map_err(|_| "OOB invitation endpoint returned invalid JSON".to_string())?;
    let encoded = response
        .get("data")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| "OOB invitation response is missing data".to_string())?;
    let decoded = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| "OOB invitation data is not valid base64url".to_string())?;
    let invitation: DIDCommMessage = serde_json::from_slice(&decoded)
        .map_err(|_| "OOB invitation data is not a valid DIDComm message".to_string())?;
    if invitation
        .expires_time
        .is_some_and(|expires_at| expires_at <= now)
    {
        return Err("OOB invitation has expired".to_string());
    }
    Ok(invitation)
}

/// Centralized DIDComm client owning the ATM, its profile, and the shared TDK
/// state. All DIDComm operations for a given identity go through one of these,
/// so reconnect / refresh / health-check happen in one place.
#[derive(Clone)]
pub struct DIDCommClient {
    atm: Arc<ATM>,
    profile: Arc<ATMProfile>,
    tdk_state: Arc<TDKSharedState>,
}

impl DIDCommClient {
    pub async fn new(
        did: String,
        secrets: Vec<Secret>,
        mediator_did: Option<String>,
        alias: Option<String>,
    ) -> Result<Self, String> {
        Self::build(did, secrets, mediator_did, None, alias, None).await
    }

    pub async fn new_with_mediator_document(
        did: String,
        secrets: Vec<Secret>,
        mediator_did: Option<String>,
        mediator_did_document: Option<serde_json::Value>,
        alias: Option<String>,
    ) -> Result<Self, String> {
        Self::build(did, secrets, mediator_did, mediator_did_document, alias, None).await
    }

    pub async fn new_with_cache_config(
        did: String,
        secrets: Vec<Secret>,
        mediator_did: Option<String>,
        alias: Option<String>,
        cache_config: Option<&super::gateway::CacheConfig>,
    ) -> Result<Self, String> {
        Self::build(did, secrets, mediator_did, None, alias, cache_config).await
    }

    async fn build(
        did: String,
        secrets: Vec<Secret>,
        mediator_did: Option<String>,
        mediator_did_document: Option<serde_json::Value>,
        alias: Option<String>,
        cache_config: Option<&super::gateway::CacheConfig>,
    ) -> Result<Self, String> {
        let tdk_state = Arc::new(
            TDKSharedState::new(
                crate::gateways::did_cache::headless_tdk_config()
                    .map_err(|e| format!("Failed to build TDK config: {:?}", e))?,
            )
            .await
            .map_err(|e| format!("Failed to create TDK shared state: {:?}", e))?,
        );

        let tdk_profile = TDKProfile::new(
            alias
                .as_deref()
                .unwrap_or("didcomm-client"),
            &did,
            None,
            secrets,
        );

        tdk_state
            .add_profile(&tdk_profile)
            .await;

        let config = {
            let mut builder = ATMConfig::builder();
            if let Some(cfg) = cache_config {
                builder = builder
                    .with_fetch_cache_limit_count(cfg.inbound_cache_count)
                    .with_fetch_cache_limit_bytes(cfg.inbound_cache_bytes);
            }
            builder
                .build()
                .map_err(|e| format!("Failed to build ATM config: {}", e))?
        };

        if let Some(mediator_did) = mediator_did.as_deref() {
            let documents = crate::mediators::transport::resolve_and_validate_mediator_documents(
                mediator_did,
                mediator_did_document,
            )
            .await?;
            for (document_did, document) in documents {
                cache_did_document_in_tdk_state(&tdk_state, &document_did, document).await?;
            }
        }

        let atm = ATM::new(config, tdk_state.clone())
            .await
            .map_err(|e| format!("Failed to initialize ATM: {}", e))?;

        let shutdown = ShutdownGuard::new(&atm);
        let profile = match ATMProfile::new(&atm, alias, did, mediator_did).await {
            Ok(profile) => profile,
            Err(e) => {
                shutdown.shutdown().await;
                return Err(format!("Failed to create ATM profile: {:?}", e));
            }
        };
        shutdown.disarm();

        Ok(Self {
            atm: Arc::new(atm),
            profile: Arc::new(profile),
            tdk_state,
        })
    }

    pub async fn cache_did_document(
        &self,
        did: &str,
        did_document: serde_json::Value,
    ) -> Result<(), String> {
        cache_did_document(self, did, did_document).await
    }

    pub async fn test_mediator_authentication(
        &self,
        mediator_did: &str,
        timeout: Duration,
    ) -> Result<MediatorAuthTestResult, String> {
        test_authentication(self, mediator_did, timeout).await
    }

    pub async fn trust_ping_mediator(
        &self,
        mediator_did: &str,
        timeout: Duration,
    ) -> Result<MediatorTrustPingResult, String> {
        trust_ping(self, mediator_did, timeout).await
    }

    pub async fn enable_websocket(&mut self) -> Result<(), String> {
        let profile = self
            .atm
            .profile_add(&self.profile, true)
            .await
            .map_err(|e| format!("Failed to enable WebSocket: {:?}", e))?;
        self.profile = profile;
        Ok(())
    }

    /// Enables the WebSocket and hands the client back. When enabling fails, or
    /// this future is dropped first, the ATM is shut down, since no caller holds
    /// the client yet.
    pub async fn into_live_stream(mut self) -> Result<Self, String> {
        let shutdown = self.shutdown_guard();
        self.enable_websocket()
            .await?;
        shutdown.disarm();
        Ok(self)
    }

    pub async fn register_profile(&mut self) -> Result<(), String> {
        let profile = self
            .atm
            .profile_add(&self.profile, false)
            .await
            .map_err(|e| format!("Failed to register profile: {:?}", e))?;
        self.profile = profile;
        Ok(())
    }

    pub async fn pack_and_send_message(
        &self,
        message: &DIDCommMessage,
        to_did: &str,
        from_did: &str,
    ) -> Result<(), String> {
        let packed = self
            .atm
            .pack_encrypted(message, to_did, Some(from_did), Some(from_did))
            .await
            .map_err(|e| format!("Failed to pack message: {:?}", e))?;

        self.atm
            .send_message(&self.profile, &packed.0, &message.id, false, false)
            .await
            .map_err(|e| format!("Failed to send message: {:?}", e))?;

        Ok(())
    }

    pub async fn live_stream_next(
        &self,
        timeout: Duration,
        auto_delete: bool,
    ) -> Result<Option<(DIDCommMessage, Box<UnpackMetadata>)>, String> {
        self.atm
            .message_pickup()
            .live_stream_next(&self.profile, Some(timeout), auto_delete)
            .await
            .map_err(|e| format!("live_stream_next failed: {:?}", e))
    }

    pub async fn preflight_check(
        &self,
        timeout: Duration,
    ) -> Result<(), String> {
        let result = tokio::time::timeout(
            timeout,
            self.atm
                .message_pickup()
                .send_status_request(&self.profile, true, None),
        )
        .await;

        match result {
            Ok(Ok(_)) => Ok(()),
            Ok(Err(e)) => Err(format!("Pre-flight status check failed: {:?}", e)),
            Err(_elapsed) => Err(format!("Pre-flight timed out after {:?}", timeout)),
        }
    }

    pub fn atm(&self) -> &Arc<ATM> {
        &self.atm
    }

    /// Returns a guard that shuts this client's ATM down when dropped. The ATM
    /// runs background tasks that keep it alive after the client is dropped, so
    /// a client that is not handed on must be shut down on every return path.
    pub fn shutdown_guard(&self) -> ShutdownGuard {
        ShutdownGuard::new(&self.atm)
    }

    pub fn profile(&self) -> &Arc<ATMProfile> {
        &self.profile
    }

    pub fn tdk_state(&self) -> &Arc<TDKSharedState> {
        &self.tdk_state
    }

    pub async fn retrieve_oob_invite(url: &str) -> Result<DIDCommMessage, String> {
        let body = crate::outbound_fetch::fetch_public_bounded(url).await?;
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_err(|_| "System clock is before Unix epoch".to_string())?
            .as_secs();
        decode_oob_invite(&body, now)
    }
}

/// Shuts an ATM down when dropped, unless it was shut down in place with
/// [`ShutdownGuard::shutdown`] or released with [`ShutdownGuard::disarm`].
#[must_use]
pub struct ShutdownGuard {
    atm: Option<ATM>,
}

impl ShutdownGuard {
    pub(crate) fn new(atm: &ATM) -> Self {
        Self { atm: Some(atm.clone()) }
    }

    pub async fn shutdown(mut self) {
        if let Some(atm) = self.atm.take() {
            let _ = tokio::spawn(async move { atm.graceful_shutdown().await }).await;
        }
    }

    pub fn disarm(mut self) {
        self.atm = None;
    }
}

impl Drop for ShutdownGuard {
    fn drop(&mut self) {
        let Some(atm) = self.atm.take() else {
            return;
        };
        match tokio::runtime::Handle::try_current() {
            Ok(handle) => {
                handle.spawn(async move { atm.graceful_shutdown().await });
            }
            Err(_) => tracing::warn!("ATM dropped outside a Tokio runtime; it could not be shut down"),
        }
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use std::time::Duration;

    use super::DIDCommClient;

    pub(crate) async fn client() -> DIDCommClient {
        DIDCommClient::new("did:example:client".to_string(), Vec::new(), None, None)
            .await
            .unwrap()
    }

    pub(crate) fn alive_tasks() -> usize {
        tokio::runtime::Handle::current()
            .metrics()
            .num_alive_tasks()
    }

    pub(crate) async fn settled_alive_tasks() -> usize {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let before = alive_tasks();
                tokio::time::sleep(Duration::from_millis(20)).await;
                if alive_tasks() == before {
                    return before;
                }
            }
        })
        .await
        .expect("task count did not settle")
    }

    pub(crate) async fn alive_tasks_return_to(baseline: usize) -> bool {
        tokio::time::timeout(Duration::from_secs(10), async {
            while alive_tasks() > baseline {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .is_ok()
    }
}

#[cfg(test)]
mod tests {
    use futures::FutureExt;

    use super::test_support::{alive_tasks, alive_tasks_return_to, client, settled_alive_tasks};
    use super::*;

    fn response(expires_at: u64) -> Vec<u8> {
        let invitation = DIDCommMessage::build(
            "invitation-1".to_string(),
            "https://didcomm.org/out-of-band/2.0/invitation".to_string(),
            serde_json::json!({}),
        )
        .expires_time(expires_at)
        .finalize();
        let encoded = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&invitation).unwrap());
        serde_json::to_vec(&serde_json::json!({"data": encoded})).unwrap()
    }

    #[test]
    fn bounded_oob_response_parser_accepts_valid_and_rejects_expired_or_malformed() {
        assert_eq!(
            decode_oob_invite(&response(101), 100)
                .unwrap()
                .id,
            "invitation-1"
        );
        assert!(decode_oob_invite(&response(100), 100).is_err());
        assert!(decode_oob_invite(br#"{"data":"not-base64"}"#, 100).is_err());
        assert!(decode_oob_invite(br#"{"unexpected":true}"#, 100).is_err());
    }

    #[tokio::test]
    async fn shutting_a_guard_down_stops_the_client_background_tasks() {
        let baseline = settled_alive_tasks().await;
        let client = client().await;
        assert!(settled_alive_tasks().await > baseline);

        client
            .shutdown_guard()
            .shutdown()
            .await;
        drop(client);

        assert!(alive_tasks_return_to(baseline).await);
    }

    #[tokio::test]
    async fn dropping_a_guard_stops_the_client_background_tasks() {
        let baseline = settled_alive_tasks().await;
        let client = client().await;
        assert!(settled_alive_tasks().await > baseline);

        drop(client.shutdown_guard());
        drop(client);

        assert!(alive_tasks_return_to(baseline).await);
    }

    #[tokio::test]
    async fn a_shutdown_cancelled_after_its_first_poll_still_stops_the_client() {
        let baseline = settled_alive_tasks().await;
        let client = client().await;
        assert!(settled_alive_tasks().await > baseline);

        assert!(
            client
                .shutdown_guard()
                .shutdown()
                .now_or_never()
                .is_none()
        );
        drop(client);

        assert!(alive_tasks_return_to(baseline).await);
    }

    #[tokio::test]
    async fn repeated_failed_live_stream_attempts_leave_no_tasks_behind() {
        let baseline = settled_alive_tasks().await;

        for _ in 0..3 {
            let error = client()
                .await
                .into_live_stream()
                .await
                .err()
                .expect("a client without a mediator cannot enable its WebSocket");
            assert!(error.starts_with("Failed to enable WebSocket"));
        }

        assert!(alive_tasks_return_to(baseline).await);
    }

    #[tokio::test]
    async fn a_disarmed_guard_leaves_the_client_running() {
        let client = client().await;
        let running = settled_alive_tasks().await;

        client
            .shutdown_guard()
            .disarm();
        tokio::time::sleep(Duration::from_millis(100)).await;

        assert_eq!(alive_tasks(), running);
        client
            .shutdown_guard()
            .shutdown()
            .await;
    }
}
