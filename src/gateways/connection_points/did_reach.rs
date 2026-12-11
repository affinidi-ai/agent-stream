//! Whether a mediator can resolve the DIDs this appliance mints.
//!
//! A did:web or did:webvh names the host its DID document is served from, the DID
//! domain. A mediator fetches that document to authenticate the DID. On a loopback
//! DID domain (`localhost`, `127.0.0.1`) a mediator elsewhere can never fetch it, so
//! such a DID is refused. A did:web on a `localhost` name is refused for every
//! mediator: resolvers fetch it over HTTPS, while a local instance's DID domain names
//! its plain-HTTP listener. On a private, link-local, shared or `*.local` DID domain
//! a mediator on the same network might fetch it, so a new Connection Point only
//! defaults to did:peer there. A did:peer carries its keys inside the DID and needs
//! no fetch.

use axum::{Extension, Json, http::StatusCode, response::IntoResponse};
use serde::Serialize;

use super::types::ConnectionPointDidMethod;
use crate::url_validation::{
    is_local_did_domain, is_local_url, is_loopback_did_domain, is_loopback_name_did_domain, is_loopback_url,
};

/// A did:web or did:webvh on a loopback DID domain, refused because a mediator that
/// is not on this machine, hosted or on the private network, can't fetch its document,
/// or a did:web on a `localhost` name, which nothing can fetch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DidMethodUnreachable {
    /// `web` or `webvh`.
    pub did_method: &'static str,
    /// The DID domain, as configured.
    pub did_host: String,
    /// The `host[:port]` of the endpoint of the mediator on another machine; `None` for a did:web on a
    /// `localhost` name, which no mediator can resolve.
    pub mediator_host: Option<String>,
}

impl DidMethodUnreachable {
    pub fn message(&self) -> String {
        match &self.mediator_host {
            Some(mediator_host) => format!(
                "This gateway's DIDs are on {}, which the mediator at {} can't reach, so a did:{} can't sign in to it. \
                 Use did:peer, or run the gateway on a public domain.",
                self.did_host, mediator_host, self.did_method
            ),
            None => format!(
                "This gateway's DIDs are on {}, which serves them over plain HTTP, but a did:web is always fetched \
                 over HTTPS, so no mediator or gateway can resolve it. Use did:peer or did:webvh, or run the gateway \
                 on a public domain.",
                self.did_host
            ),
        }
    }

    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "code": "did_method_unreachable",
            "did_method": self.did_method,
            "did_host": self.did_host,
            "mediator_host": self.mediator_host,
            "message": self.message(),
        })
    }
}

impl IntoResponse for DidMethodUnreachable {
    fn into_response(self) -> axum::response::Response {
        (StatusCode::BAD_REQUEST, Json(self.to_json())).into_response()
    }
}

/// Why creating a Connection Point or accepting an invitation failed: a plain-text
/// answer, or the JSON answer for a DID method the mediator can't reach.
#[derive(Debug)]
pub enum PairingError {
    Failed(StatusCode, String),
    DidMethodUnreachable(DidMethodUnreachable),
}

impl From<(StatusCode, String)> for PairingError {
    fn from((status, message): (StatusCode, String)) -> Self {
        Self::Failed(status, message)
    }
}

impl From<DidMethodUnreachable> for PairingError {
    fn from(refusal: DidMethodUnreachable) -> Self {
        Self::DidMethodUnreachable(refusal)
    }
}

impl IntoResponse for PairingError {
    fn into_response(self) -> axum::response::Response {
        match self {
            Self::Failed(status, message) => (status, message).into_response(),
            Self::DidMethodUnreachable(refusal) => refusal.into_response(),
        }
    }
}

/// The `host[:port]` of `endpoint`, else the endpoint as given.
fn endpoint_host(endpoint: &str) -> String {
    url::Url::parse(endpoint)
        .ok()
        .and_then(|url| {
            let host = url.host_str()?.to_string();
            Some(match url.port() {
                Some(port) => format!("{host}:{port}"),
                None => host,
            })
        })
        .unwrap_or_else(|| endpoint.to_string())
}

/// Refuses a did:web on a `localhost` or `*.localhost` DID domain, which nothing can
/// fetch, and a did:web or did:webvh on a loopback DID domain when any of
/// `mediator_endpoints`, the mediators the new DIDs must sign in to, is not on this
/// machine: a mediator on another machine, even on the same private network, can't
/// reach this machine's loopback. The endpoint's host decides: a mediator that runs here
/// but advertises a private-network address is refused too. A mediator on this machine
/// may fetch a did:webvh, or a did:web on a loopback address served over HTTPS, and on a
/// private DID domain a mediator on the same network may too, so those pass.
pub fn check_did_method_reach(
    did_method: &ConnectionPointDidMethod,
    did_domain: &str,
    mediator_endpoints: &[&str],
) -> Result<(), DidMethodUnreachable> {
    let did_method = match did_method {
        ConnectionPointDidMethod::Peer => return Ok(()),
        ConnectionPointDidMethod::Web => "web",
        #[cfg(feature = "didwebvh")]
        ConnectionPointDidMethod::Webvh => "webvh",
    };
    if !is_loopback_did_domain(did_domain) {
        return Ok(());
    }
    if let Some(endpoint) = mediator_endpoints
        .iter()
        .find(|endpoint| !is_loopback_url(endpoint))
    {
        return Err(DidMethodUnreachable {
            did_method,
            did_host: did_domain.to_string(),
            mediator_host: Some(endpoint_host(endpoint)),
        });
    }
    if did_method == "web" && is_loopback_name_did_domain(did_domain) {
        return Err(DidMethodUnreachable {
            did_method,
            did_host: did_domain.to_string(),
            mediator_host: None,
        });
    }
    Ok(())
}

/// Whether a mediator's HTTP endpoint, read from its stored DID document, is on this
/// machine or a private network. `false` when the document or its endpoint can't be
/// read: no network lookup is made.
pub fn mediator_endpoint_is_local(did_document: Option<&serde_json::Value>) -> bool {
    did_document
        .and_then(crate::mediators::transport::rest_endpoint)
        .is_some_and(|endpoint| is_local_url(&endpoint))
}

/// Whether a mediator's HTTP endpoint, read from its stored DID document, is on this
/// machine, so it can reach a did:web or did:webvh on a loopback DID domain. `false`
/// when the document or its endpoint can't be read: no network lookup is made.
pub fn mediator_endpoint_is_loopback(did_document: Option<&serde_json::Value>) -> bool {
    did_document
        .and_then(crate::mediators::transport::rest_endpoint)
        .is_some_and(|endpoint| is_loopback_url(&endpoint))
}

/// The DID methods a new Connection Point can use on this appliance.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct DidMethodsResponse {
    /// The DID domain, which a did:web or did:webvh is served from.
    pub did_host: String,
    /// Whether `did_host` is likely out of a hosted mediator's reach: on this
    /// machine, a private, link-local or shared (`100.64.0.0/10`) network, or an
    /// mDNS `*.local` name.
    pub did_host_is_local: bool,
    /// Whether `did_host` is on this machine only, so a did:web or did:webvh is
    /// refused unless every mediator it signs in to is local.
    pub did_host_is_loopback: bool,
    /// Whether a did:web is refused whatever the mediator: `did_host` is a
    /// `localhost` or `*.localhost` name, served over plain HTTP, and a did:web is
    /// always fetched over HTTPS.
    pub did_web_unresolvable: bool,
    /// The method a new Connection Point should default to: `peer` when
    /// `did_host_is_local`, else `web`.
    pub recommended: &'static str,
}

impl DidMethodsResponse {
    pub fn for_domain(did_domain: &str) -> Self {
        let did_host_is_local = is_local_did_domain(did_domain);
        Self {
            did_host: did_domain.to_string(),
            did_host_is_local,
            did_host_is_loopback: is_loopback_did_domain(did_domain),
            did_web_unresolvable: is_loopback_name_did_domain(did_domain),
            recommended: if did_host_is_local {
                "peer"
            } else {
                "web"
            },
        }
    }
}

/// `GET /v1/connection-points/did-methods`: the DID domain and the DID method a new
/// Connection Point should default to.
pub async fn get_did_methods(
    Extension(network_config): Extension<std::sync::Arc<crate::config::NetworkConfig>>
) -> Json<DidMethodsResponse> {
    Json(DidMethodsResponse::for_domain(&network_config.did.domain))
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOSTED: &str = "https://mediator.example";

    fn refusal(
        did_method: &ConnectionPointDidMethod,
        did_domain: &str,
        endpoints: &[&str],
    ) -> DidMethodUnreachable {
        match check_did_method_reach(did_method, did_domain, endpoints) {
            Err(refused) => refused,
            Ok(()) => panic!("Expected {did_domain} to be refused for {endpoints:?}"),
        }
    }

    #[test]
    fn test_check_web_on_loopback_hosted_mediator_refused() {
        let refused = refusal(&ConnectionPointDidMethod::Web, "localhost:8451", &[HOSTED]);
        assert_eq!(refused.did_method, "web");
        assert_eq!(refused.did_host, "localhost:8451");
        assert_eq!(
            refused
                .mediator_host
                .as_deref(),
            Some("mediator.example")
        );
        assert_eq!(
            refused.message(),
            "This gateway's DIDs are on localhost:8451, which the mediator at mediator.example can't reach, so a \
             did:web can't sign in to it. Use did:peer, or run the gateway on a public domain."
        );
    }

    #[cfg(feature = "didwebvh")]
    #[test]
    fn test_check_webvh_on_loopback_any_hosted_mediator_refused() {
        let refused = refusal(
            &ConnectionPointDidMethod::Webvh,
            "127.0.0.1:9000",
            &["http://localhost:7037", "https://mediator.example:8443/mediator/v1"],
        );
        assert_eq!(refused.did_method, "webvh");
        assert_eq!(
            refused
                .mediator_host
                .as_deref(),
            Some("mediator.example:8443")
        );
    }

    #[test]
    fn test_check_private_did_domain_never_refused() {
        for did_domain in ["192.168.1.2:9000", "10.0.0.5", "[fd00::1]:443", "100.64.0.1:8451", "gateway.local"] {
            assert!(
                check_did_method_reach(&ConnectionPointDidMethod::Web, did_domain, &[HOSTED]).is_ok(),
                "{did_domain} is not refused"
            );
        }
    }

    #[test]
    fn test_check_peer_never_refused() {
        assert!(check_did_method_reach(&ConnectionPointDidMethod::Peer, "localhost:8451", &[HOSTED]).is_ok());
    }

    #[test]
    fn test_check_local_mediator_resolves_local_did() {
        let local = ["http://localhost:7037", "http://127.0.0.1:7038"];
        #[cfg(feature = "didwebvh")]
        assert!(check_did_method_reach(&ConnectionPointDidMethod::Webvh, "localhost:8451", &local).is_ok());
        assert!(check_did_method_reach(&ConnectionPointDidMethod::Web, "127.0.0.1:8443", &local).is_ok());
    }

    #[test]
    fn test_check_loopback_did_with_mediator_on_the_network_refused() {
        // A mediator on another machine of the private network can't reach this
        // machine's loopback, so the DIDs would fail to resolve at Continue.
        let on_the_network = ["http://192.168.1.10:7037"];
        let refused = check_did_method_reach(&ConnectionPointDidMethod::Web, "127.0.0.1:8443", &on_the_network)
            .expect_err("a LAN mediator can't fetch a loopback did:web");
        assert_eq!(
            refused
                .mediator_host
                .as_deref(),
            Some("192.168.1.10:7037")
        );
        #[cfg(feature = "didwebvh")]
        assert!(check_did_method_reach(&ConnectionPointDidMethod::Webvh, "localhost:8451", &on_the_network).is_err());
    }

    #[test]
    fn test_check_web_on_localhost_name_refused_for_every_mediator() {
        for did_domain in ["localhost:8451", "gw.localhost:8451", "LOCALHOST."] {
            let refused = refusal(&ConnectionPointDidMethod::Web, did_domain, &["http://localhost:7037"]);
            assert_eq!(refused.mediator_host, None, "{did_domain}");
            assert_eq!(refused.to_json()["mediator_host"], serde_json::Value::Null);
        }
        let refused = refusal(&ConnectionPointDidMethod::Web, "localhost:8451", &["http://127.0.0.1:7037"]);
        assert_eq!(
            refused.message(),
            "This gateway's DIDs are on localhost:8451, which serves them over plain HTTP, but a did:web is always \
             fetched over HTTPS, so no mediator or gateway can resolve it. Use did:peer or did:webvh, or run the \
             gateway on a public domain."
        );
    }

    #[test]
    fn test_check_public_did_domain_never_refused() {
        assert!(check_did_method_reach(&ConnectionPointDidMethod::Web, "gateway.example", &[HOSTED]).is_ok());
    }

    #[tokio::test]
    async fn test_refusal_answers_400_with_its_reason() {
        let refused = refusal(&ConnectionPointDidMethod::Web, "localhost:8451", &[HOSTED]);
        let response = PairingError::from(refused).into_response();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .expect("body");
        let body: serde_json::Value = serde_json::from_slice(&body).expect("json body");
        assert_eq!(body["code"], "did_method_unreachable");
        assert_eq!(body["did_method"], "web");
        assert_eq!(body["did_host"], "localhost:8451");
        assert_eq!(body["mediator_host"], "mediator.example");
        assert!(
            body["message"]
                .as_str()
                .is_some_and(|message| message.starts_with("This gateway's DIDs are on localhost:8451"))
        );
    }

    #[tokio::test]
    async fn test_plain_failure_keeps_its_text_body() {
        let response = PairingError::from((StatusCode::NOT_FOUND, "Gateway not found".to_string())).into_response();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let body = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .expect("body");
        assert_eq!(&body[..], b"Gateway not found");
    }

    #[test]
    fn test_did_methods_loopback_name_recommends_peer() {
        assert_eq!(
            DidMethodsResponse::for_domain("localhost:8451"),
            DidMethodsResponse {
                did_host: "localhost:8451".to_string(),
                did_host_is_local: true,
                did_host_is_loopback: true,
                did_web_unresolvable: true,
                recommended: "peer",
            }
        );
    }

    #[test]
    fn test_did_methods_loopback_address_leaves_web_resolvable() {
        let response = DidMethodsResponse::for_domain("127.0.0.1:8443");
        assert!(response.did_host_is_loopback);
        assert!(!response.did_web_unresolvable);
    }

    #[test]
    fn test_did_methods_private_domain_recommends_peer_without_loopback() {
        for did_domain in ["192.168.1.2:9000", "100.64.0.1", "gateway.local"] {
            assert_eq!(
                DidMethodsResponse::for_domain(did_domain),
                DidMethodsResponse {
                    did_host: did_domain.to_string(),
                    did_host_is_local: true,
                    did_host_is_loopback: false,
                    did_web_unresolvable: false,
                    recommended: "peer",
                }
            );
        }
    }

    #[test]
    fn test_did_methods_public_domain_recommends_web() {
        assert_eq!(
            DidMethodsResponse::for_domain("gateway.example"),
            DidMethodsResponse {
                did_host: "gateway.example".to_string(),
                did_host_is_local: false,
                did_host_is_loopback: false,
                did_web_unresolvable: false,
                recommended: "web",
            }
        );
    }

    #[test]
    fn test_did_methods_response_has_exactly_its_five_fields() {
        assert_eq!(
            serde_json::to_value(DidMethodsResponse::for_domain("localhost:8451")).expect("serialises"),
            serde_json::json!({
                "did_host": "localhost:8451",
                "did_host_is_local": true,
                "did_host_is_loopback": true,
                "did_web_unresolvable": true,
                "recommended": "peer",
            })
        );
    }

    fn document_at(endpoint: &str) -> serde_json::Value {
        serde_json::json!({
            "id": "did:web:mediator.example",
            "service": [{
                "id": "#didcomm",
                "type": "DIDCommMessaging",
                "serviceEndpoint": [{"uri": endpoint, "accept": ["didcomm/v2"]}],
            }],
        })
    }

    #[test]
    fn test_endpoint_is_local_reads_the_stored_document() {
        assert!(mediator_endpoint_is_local(Some(&document_at("http://localhost:7037/mediator/v1"))));
        assert!(mediator_endpoint_is_local(Some(&document_at("http://192.168.1.10:7037"))));
        assert!(!mediator_endpoint_is_local(Some(&document_at("https://mediator.example"))));
    }

    #[test]
    fn test_endpoint_is_local_false_when_endpoint_unreadable() {
        assert!(!mediator_endpoint_is_local(None));
        assert!(!mediator_endpoint_is_local(Some(&serde_json::json!({"id": "did:web:mediator.example"}))));
    }

    #[test]
    fn test_endpoint_is_loopback_only_on_this_machine() {
        assert!(mediator_endpoint_is_loopback(Some(&document_at("http://localhost:7037/mediator/v1"))));
        assert!(!mediator_endpoint_is_loopback(Some(&document_at("http://192.168.1.10:7037"))));
        assert!(!mediator_endpoint_is_loopback(Some(&document_at("https://mediator.example"))));
        assert!(!mediator_endpoint_is_loopback(None));
    }
}
