//! The rustls crypto providers Agent Stream uses for TLS: `aws-lc-rs`, with
//! post-quantum hybrid key exchange (ML-KEM) first and classical groups as a
//! fallback.
//!
//! Every TLS connection that goes through rustls takes its groups and cipher
//! suites from here:
//!
//! - [`install_process_default`] installs [`client_crypto_provider`] as the
//!   process-wide default at startup, so every client built without an explicit
//!   provider (`reqwest`, the realtime voice WebSocket) uses it.
//! - The Access Point listener uses [`server_crypto_provider`]
//!   (`src/server/tls.rs`).
//! - A client that builds its own rustls configuration (an AWS SDK HTTP client,
//!   Redis, OpenTelemetry over gRPC) starts from [`client_crypto_provider`] or
//!   [`client_config_builder`], so it gets the same settings.
//!
//! Key exchange, in preference order: `SECP384R1MLKEM1024` (P-384 + ML-KEM-1024,
//! NIST level 5, the same pair as HPKE-10-KE), `MLKEM1024` alone, then
//! `X25519MLKEM768`, then X25519, P-256 and P-384. rustls sends a key share only
//! for the first group, so a server without the P-384 hybrid costs one
//! HelloRetryRequest on the first handshake of a client configuration.
//!
//! Cipher suites: outbound connections offer AES-256-GCM with SHA-384 only, so
//! a server without it is refused. The listener prefers AES-256-GCM, in its own
//! order rather than the caller's, and still serves callers that offer only
//! ChaCha20 or AES-128-GCM ([`is_fallback_suite`] marks those).

use std::sync::Arc;

use anyhow::{Context, Result};
use rustls::client::WantsClientCert;
use rustls::crypto::aws_lc_rs::{self, cipher_suite, kx_group};
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::{
    CipherSuite, ClientConfig, ConfigBuilder, NamedGroup, RootCertStore, ServerConnection, SupportedCipherSuite,
    WantsVerifier,
};

/// Key-exchange groups, in preference order, for both directions.
///
/// `SECP384R1MLKEM1024` comes first: P-384 with ML-KEM-1024 is the hybrid pair
/// the rest of the platform uses (HPKE-10-KE, as in DIDComm and TSP), at NIST
/// level 5 like the AES-256 suites. `MLKEM1024` alone stays second, for peers
/// that support it but not that hybrid; it ranks above the level-3
/// `X25519MLKEM768` hybrid on purpose. The order applies outbound only: the
/// listener follows the caller's order.
const KX_GROUPS: [&dyn SupportedKxGroup; 6] = [
    kx_group::SECP384R1MLKEM1024,
    kx_group::MLKEM1024,
    kx_group::X25519MLKEM768,
    kx_group::X25519,
    kx_group::SECP256R1,
    kx_group::SECP384R1,
];

/// Cipher suites Agent Stream offers when it connects out: AES-256-GCM with
/// SHA-384, on TLS 1.3 and TLS 1.2.
const CLIENT_CIPHER_SUITES: [SupportedCipherSuite; 3] = [
    cipher_suite::TLS13_AES_256_GCM_SHA384,
    cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    cipher_suite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
];

/// Cipher suites the Access Point listener accepts, in the order it chooses
/// them: AES-256-GCM, then ChaCha20, then AES-128-GCM, on TLS 1.3 and TLS 1.2.
const SERVER_CIPHER_SUITES: [SupportedCipherSuite; 9] = [
    cipher_suite::TLS13_AES_256_GCM_SHA384,
    cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
    cipher_suite::TLS13_AES_128_GCM_SHA256,
    cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    cipher_suite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
    cipher_suite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    cipher_suite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
];

/// The provider for TLS Agent Stream originates: the groups above and
/// AES-256-GCM-SHA384 suites only.
pub fn client_crypto_provider() -> CryptoProvider {
    CryptoProvider {
        cipher_suites: CLIENT_CIPHER_SUITES.to_vec(),
        kx_groups: KX_GROUPS.to_vec(),
        ..aws_lc_rs::default_provider()
    }
}

/// The provider for TLS Agent Stream terminates (the Access Point listener):
/// the groups above, and AES-256-GCM first among the suites it accepts. Build
/// the `ServerConfig` with [`prefer_server_cipher_order`] so the listener's
/// order wins over the caller's.
pub fn server_crypto_provider() -> CryptoProvider {
    CryptoProvider {
        cipher_suites: SERVER_CIPHER_SUITES.to_vec(),
        kx_groups: KX_GROUPS.to_vec(),
        ..aws_lc_rs::default_provider()
    }
}

/// Installs [`client_crypto_provider`] as the process-wide default. Call once
/// at startup, before any TLS client or listener is built.
pub fn install_process_default() -> Result<()> {
    client_crypto_provider()
        .install_default()
        .map_err(|_| anyhow::anyhow!("a rustls crypto provider was already installed"))
}

/// A `ClientConfig` builder on [`client_crypto_provider`], with TLS 1.3 and
/// TLS 1.2, ready for a certificate verifier.
pub fn client_config_builder() -> Result<ConfigBuilder<ClientConfig, WantsVerifier>> {
    ClientConfig::builder_with_provider(Arc::new(client_crypto_provider()))
        .with_safe_default_protocol_versions()
        .context("Failed to select TLS protocol versions")
}

/// A `ClientConfig` builder on [`client_crypto_provider`] that trusts `roots`,
/// ready for client authentication (or `with_no_client_auth()`).
pub fn client_config_with_roots(roots: RootCertStore) -> Result<ConfigBuilder<ClientConfig, WantsClientCert>> {
    Ok(client_config_builder()?.with_root_certificates(roots))
}

/// The one rustls configuration every reqwest client shares
/// ([`crate::http_client::shared_tls`]): [`client_crypto_provider`], the
/// operating system's certificate verifier, and ALPN `h2` then `http/1.1`,
/// which is what reqwest builds for itself. Built once, so clients created per
/// call or per request don't reload the platform roots, and share one session
/// cache: a repeat connection to a host resumes rather than running a full
/// hybrid key exchange.
///
/// `None` when the platform verifier can't be built; reqwest then builds its
/// own configuration, on the same process-wide provider.
pub fn shared_https_client_config() -> Option<ClientConfig> {
    static SHARED: std::sync::OnceLock<Option<ClientConfig>> = std::sync::OnceLock::new();
    SHARED
        .get_or_init(|| match build_https_client_config() {
            Ok(config) => Some(config),
            Err(error) => {
                tracing::warn!(error = %error, "Shared HTTPS client TLS configuration unavailable; each client builds its own");
                None
            }
        })
        .clone()
}

fn build_https_client_config() -> Result<ClientConfig> {
    let provider = Arc::new(client_crypto_provider());
    let verifier = rustls_platform_verifier::Verifier::new(provider.clone())
        .context("Failed to load the platform certificate verifier")?;
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("Failed to select TLS protocol versions")?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(config)
}

/// The rustls configuration the realtime voice WebSocket dial uses:
/// [`client_crypto_provider`] and the operating system's root certificates,
/// which is what tokio-tungstenite builds for itself, without ALPN. Built once,
/// so a dial neither reloads the roots nor loses the session cache.
///
/// `None` when the system has no root certificates; tokio-tungstenite then
/// refuses each `wss` dial itself, as it did before.
pub fn shared_websocket_client_config() -> Option<Arc<ClientConfig>> {
    static SHARED: std::sync::OnceLock<Option<Arc<ClientConfig>>> = std::sync::OnceLock::new();
    SHARED
        .get_or_init(|| {
            let native = rustls_native_certs::load_native_certs();
            if !native.errors.is_empty() {
                tracing::warn!(errors = ?native.errors, "Some system root certificates could not be loaded");
            }
            if native.certs.is_empty() {
                tracing::warn!("No system root certificates; realtime WebSocket dials over wss will fail");
                return None;
            }
            let mut roots = RootCertStore::empty();
            roots.add_parsable_certificates(native.certs);
            match client_config_with_roots(roots) {
                Ok(builder) => Some(Arc::new(builder.with_no_client_auth())),
                Err(error) => {
                    tracing::warn!(error = %error, "Shared WebSocket TLS configuration unavailable");
                    None
                }
            }
        })
        .clone()
}

/// Makes `config` choose the cipher suite in the listener's order
/// ([`server_crypto_provider`]) rather than the caller's.
pub fn prefer_server_cipher_order(config: &mut rustls::ServerConfig) {
    config.ignore_client_order = true;
}

/// Whether a negotiated cipher suite falls short of AES-256-GCM: ChaCha20 or
/// AES-128-GCM, which the listener accepts only from callers that offer
/// nothing stronger.
pub fn is_fallback_suite(suite: CipherSuite) -> bool {
    !matches!(
        suite,
        CipherSuite::TLS13_AES_256_GCM_SHA384
            | CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
            | CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
    )
}

/// The rustls error in `error`'s chain, if there is one. Connectors wrap it in
/// I/O errors, which do not list what they wrap as their source, so each one
/// is opened.
fn rustls_error_in<'a>(error: &'a (dyn std::error::Error + 'static)) -> Option<&'a rustls::Error> {
    std::iter::successors(Some(error), |cause| cause.source()).find_map(|cause| {
        let mut wrapped = cause;
        while let Some(inner) = wrapped
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::get_ref)
        {
            wrapped = inner;
        }
        wrapped.downcast_ref::<rustls::Error>()
    })
}

/// When `error` is an outbound handshake the peer refused with
/// `handshake_failure`, a message that names the cipher suites Agent Stream
/// offers: a server without AES-256-GCM-SHA384 refuses that way.
pub fn handshake_refusal(error: &(dyn std::error::Error + 'static)) -> Option<String> {
    match rustls_error_in(error)? {
        rustls::Error::AlertReceived(
            rustls::AlertDescription::HandshakeFailure | rustls::AlertDescription::InsufficientSecurity,
        ) => {
            let offered: Vec<String> = CLIENT_CIPHER_SUITES
                .iter()
                .map(|s| format!("{:?}", s.suite()))
                .collect();
            Some(format!(
                "the server refused the TLS handshake, most likely because it supports none of the cipher suites \
                 Agent Stream offers: {}",
                offered.join(", ")
            ))
        }
        _ => None,
    }
}

/// The message for an outbound request that got no answer: [`handshake_refusal`]
/// when that applies, the request error otherwise.
pub fn describe_send_error(error: &reqwest::Error) -> String {
    match handshake_refusal(error) {
        Some(refusal) => format!("{error}: {refusal}"),
        None => error.to_string(),
    }
}

/// Whether a key-exchange group includes ML-KEM (alone or as a hybrid).
pub fn is_post_quantum_group(group: NamedGroup) -> bool {
    matches!(
        group,
        NamedGroup::MLKEM512
            | NamedGroup::MLKEM768
            | NamedGroup::MLKEM1024
            | NamedGroup::secp256r1MLKEM768
            | NamedGroup::X25519MLKEM768
            | NamedGroup::secp384r1MLKEM1024
    )
}

/// What one completed handshake negotiated, in the names the log and the
/// `agent_stream_tls_handshakes_total` labels use.
#[derive(Debug, PartialEq, Eq)]
pub struct NegotiatedTls {
    pub group: String,
    pub suite: String,
    pub version: String,
    pub post_quantum: bool,
    pub fallback: bool,
}

impl NegotiatedTls {
    fn of(
        group: Option<NamedGroup>,
        suite: Option<CipherSuite>,
        version: Option<rustls::ProtocolVersion>,
    ) -> Self {
        let name = |value: Option<String>| value.unwrap_or_else(|| "unknown".to_string());
        Self {
            group: name(group.map(|g| format!("{g:?}"))),
            suite: name(suite.map(|s| format!("{s:?}"))),
            version: name(version.map(|v| format!("{v:?}"))),
            post_quantum: group.is_some_and(is_post_quantum_group),
            fallback: suite.is_some_and(is_fallback_suite),
        }
    }

    /// Reads a completed server-side handshake.
    pub fn of_server(connection: &ServerConnection) -> Self {
        Self::of(
            connection
                .negotiated_key_exchange_group()
                .map(|g| g.name()),
            connection
                .negotiated_cipher_suite()
                .map(|s| s.suite()),
            connection.protocol_version(),
        )
    }
}

/// Logs (at debug) and counts one completed inbound handshake. The counter
/// is `agent_stream_tls_handshakes_total`; a ChaCha20 or AES-128-GCM suite is
/// counted with `fallback="true"`, a classical group with `post_quantum="false"`.
pub fn record_inbound_handshake(
    connection: &ServerConnection,
    remote: std::net::SocketAddr,
) {
    let negotiated = NegotiatedTls::of_server(connection);
    tracing::debug!(
        remote = %remote,
        group = %negotiated.group,
        suite = %negotiated.suite,
        version = %negotiated.version,
        post_quantum = negotiated.post_quantum,
        fallback = negotiated.fallback,
        "Inbound TLS handshake"
    );
    crate::metrics::backends::prometheus::track_tls_handshake(
        &negotiated.group,
        &negotiated.suite,
        &negotiated.version,
        negotiated.post_quantum,
        negotiated.fallback,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::{PrivatePkcs8KeyDer, ServerName};
    use rustls::{HandshakeKind, NamedGroup, ProtocolVersion, ServerConfig, SupportedProtocolVersion};

    /// What both ends of one in-memory handshake agreed on.
    #[derive(Debug)]
    struct Negotiated {
        group: Option<NamedGroup>,
        suite: CipherSuite,
        version: ProtocolVersion,
        kind: HandshakeKind,
    }

    fn provider_with(
        groups: &[&'static dyn SupportedKxGroup],
        suites: &[SupportedCipherSuite],
    ) -> Arc<CryptoProvider> {
        Arc::new(CryptoProvider {
            kx_groups: groups.to_vec(),
            cipher_suites: suites.to_vec(),
            ..aws_lc_rs::default_provider()
        })
    }

    fn peer_with_groups(groups: &[&'static dyn SupportedKxGroup]) -> Arc<CryptoProvider> {
        provider_with(groups, aws_lc_rs::DEFAULT_CIPHER_SUITES)
    }

    fn peer_with_suites(suites: &[SupportedCipherSuite]) -> Arc<CryptoProvider> {
        provider_with(aws_lc_rs::DEFAULT_KX_GROUPS, suites)
    }

    /// Runs one handshake in memory between a client and a server built on the
    /// given providers. `server_order` applies [`prefer_server_cipher_order`].
    async fn handshake(
        client_provider: Arc<CryptoProvider>,
        server_provider: Arc<CryptoProvider>,
        versions: &[&'static SupportedProtocolVersion],
        server_order: bool,
    ) -> Result<Negotiated, std::io::Error> {
        let key = rcgen::KeyPair::generate().unwrap();
        let certificate = rcgen::CertificateParams::new(vec!["localhost".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let mut server = ServerConfig::builder_with_provider(server_provider)
            .with_protocol_versions(versions)
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate.der().clone()], PrivatePkcs8KeyDer::from(key.serialize_der()).into())
            .unwrap();
        if server_order {
            prefer_server_cipher_order(&mut server);
        }
        let mut roots = RootCertStore::empty();
        roots
            .add(certificate.der().clone())
            .unwrap();
        let client = ClientConfig::builder_with_provider(client_provider)
            .with_protocol_versions(versions)
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client));
        let (client_stream, server_stream) = tokio::join!(
            connector.connect(ServerName::try_from("localhost").unwrap(), client_io),
            acceptor.accept(server_io)
        );
        let client_stream = client_stream?;
        let server_stream = server_stream?;
        let client = client_stream.get_ref().1;
        let server = server_stream.get_ref().1;
        let group = client
            .negotiated_key_exchange_group()
            .map(|g| g.name());
        assert_eq!(
            group,
            server
                .negotiated_key_exchange_group()
                .map(|g| g.name())
        );
        let suite = client
            .negotiated_cipher_suite()
            .unwrap()
            .suite();
        assert_eq!(
            Some(suite),
            server
                .negotiated_cipher_suite()
                .map(|s| s.suite())
        );
        if server_order {
            // The Access Point records every handshake it completes.
            record_inbound_handshake(
                server,
                "127.0.0.1:443"
                    .parse()
                    .unwrap(),
            );
        }
        let labels = NegotiatedTls::of_server(server);
        assert_eq!(labels.group, format!("{:?}", group.unwrap()));
        assert_eq!(labels.suite, format!("{suite:?}"));
        assert_eq!(labels.fallback, is_fallback_suite(suite));
        Ok(Negotiated {
            group,
            suite,
            version: client
                .protocol_version()
                .unwrap(),
            kind: client
                .handshake_kind()
                .unwrap(),
        })
    }

    async fn to_access_point(client: Arc<CryptoProvider>) -> Negotiated {
        handshake(client, Arc::new(server_crypto_provider()), rustls::DEFAULT_VERSIONS, true)
            .await
            .unwrap()
    }

    async fn outbound_to(server: Arc<CryptoProvider>) -> Result<Negotiated, std::io::Error> {
        handshake(Arc::new(client_crypto_provider()), server, rustls::DEFAULT_VERSIONS, false).await
    }

    fn group_names(provider: &CryptoProvider) -> Vec<NamedGroup> {
        provider
            .kx_groups
            .iter()
            .map(|group| group.name())
            .collect()
    }

    const GROUP_ORDER: [NamedGroup; 6] = [
        NamedGroup::secp384r1MLKEM1024,
        NamedGroup::MLKEM1024,
        NamedGroup::X25519MLKEM768,
        NamedGroup::X25519,
        NamedGroup::secp256r1,
        NamedGroup::secp384r1,
    ];

    #[test]
    fn both_providers_offer_the_p384_hybrid_first_then_mlkem1024_then_the_768_hybrid_then_classical() {
        assert_eq!(group_names(&client_crypto_provider()), GROUP_ORDER);
        assert_eq!(group_names(&server_crypto_provider()), GROUP_ORDER);
    }

    #[test]
    fn the_client_offers_aes_256_gcm_sha384_suites_only() {
        let suites: Vec<CipherSuite> = client_crypto_provider()
            .cipher_suites
            .iter()
            .map(|s| s.suite())
            .collect();
        assert_eq!(
            suites,
            [
                CipherSuite::TLS13_AES_256_GCM_SHA384,
                CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
                CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            ]
        );
    }

    fn handshakes_counted(labels: [&str; 5]) -> u64 {
        crate::metrics::backends::prometheus::TLS_HANDSHAKES
            .with_label_values(&labels)
            .get()
    }

    #[tokio::test]
    async fn the_metric_counts_classical_fallback_and_tls_1_2_handshakes() {
        let classical_fallback = ["X25519", "TLS13_CHACHA20_POLY1305_SHA256", "TLSv1_3", "false", "true"];
        let tls_1_2 = ["X25519", "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "TLSv1_2", "false", "false"];
        let (before_fallback, before_tls_1_2) = (handshakes_counted(classical_fallback), handshakes_counted(tls_1_2));

        to_access_point(provider_with(&[kx_group::X25519], &[cipher_suite::TLS13_CHACHA20_POLY1305_SHA256])).await;
        handshake(
            provider_with(&[kx_group::X25519], &[cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384]),
            Arc::new(server_crypto_provider()),
            &[&rustls::version::TLS12],
            true,
        )
        .await
        .unwrap();

        assert!(handshakes_counted(classical_fallback) > before_fallback);
        assert!(handshakes_counted(tls_1_2) > before_tls_1_2);
    }

    #[test]
    fn handshake_labels_name_the_group_suite_and_version() {
        assert_eq!(
            NegotiatedTls::of(
                Some(NamedGroup::secp384r1MLKEM1024),
                Some(CipherSuite::TLS13_AES_256_GCM_SHA384),
                Some(ProtocolVersion::TLSv1_3)
            ),
            NegotiatedTls {
                group: "secp384r1MLKEM1024".into(),
                suite: "TLS13_AES_256_GCM_SHA384".into(),
                version: "TLSv1_3".into(),
                post_quantum: true,
                fallback: false,
            }
        );
        let classical = NegotiatedTls::of(
            Some(NamedGroup::X25519),
            Some(CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256),
            Some(ProtocolVersion::TLSv1_2),
        );
        assert!(!classical.post_quantum);
        assert!(classical.fallback);
        assert_eq!(classical.version, "TLSv1_2");
    }

    #[test]
    fn every_group_the_providers_offer_is_classified() {
        for group in GROUP_ORDER {
            let hybrid_or_mlkem = format!("{group:?}").contains("MLKEM");
            assert_eq!(is_post_quantum_group(group), hybrid_or_mlkem, "{group:?}");
        }
    }

    #[test]
    fn only_aes_256_gcm_suites_are_not_a_fallback() {
        for suite in &SERVER_CIPHER_SUITES {
            let aes_256 = CLIENT_CIPHER_SUITES
                .iter()
                .any(|s| s.suite() == suite.suite());
            assert_eq!(is_fallback_suite(suite.suite()), !aes_256, "{:?}", suite.suite());
        }
    }

    // Access Point (inbound): the caller's group order decides, the listener's
    // suite order decides.

    #[tokio::test]
    async fn a_caller_offering_the_p384_hybrid_and_mlkem1024_gets_the_p384_hybrid() {
        let caller = peer_with_groups(&[kx_group::SECP384R1MLKEM1024, kx_group::MLKEM1024]);
        assert_eq!(
            to_access_point(caller)
                .await
                .group,
            Some(NamedGroup::secp384r1MLKEM1024)
        );
    }

    #[tokio::test]
    async fn a_caller_gets_the_one_post_quantum_group_it_offers() {
        for (group, name) in [
            (kx_group::MLKEM1024, NamedGroup::MLKEM1024),
            (kx_group::SECP384R1MLKEM1024, NamedGroup::secp384r1MLKEM1024),
            (kx_group::X25519MLKEM768, NamedGroup::X25519MLKEM768),
        ] {
            assert_eq!(
                to_access_point(peer_with_groups(&[group]))
                    .await
                    .group,
                Some(name)
            );
        }
    }

    #[tokio::test]
    async fn a_classical_caller_is_served_with_x25519() {
        let negotiated = to_access_point(peer_with_groups(&[kx_group::X25519])).await;
        assert_eq!(negotiated.group, Some(NamedGroup::X25519));
    }

    #[tokio::test]
    async fn the_listener_picks_aes_256_gcm_whatever_the_callers_order() {
        let caller = peer_with_suites(&[
            cipher_suite::TLS13_AES_128_GCM_SHA256,
            cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
            cipher_suite::TLS13_AES_256_GCM_SHA384,
        ]);
        let negotiated = to_access_point(caller).await;
        assert_eq!(negotiated.suite, CipherSuite::TLS13_AES_256_GCM_SHA384);
        assert!(!is_fallback_suite(negotiated.suite));
    }

    #[tokio::test]
    async fn a_caller_offering_only_chacha20_or_aes_128_is_served_as_a_fallback() {
        for suite in [cipher_suite::TLS13_CHACHA20_POLY1305_SHA256, cipher_suite::TLS13_AES_128_GCM_SHA256] {
            let negotiated = to_access_point(peer_with_suites(&[suite])).await;
            assert_eq!(negotiated.suite, suite.suite());
            assert!(is_fallback_suite(negotiated.suite));
        }
    }

    #[tokio::test]
    async fn a_tls_1_2_caller_is_served_in_the_listeners_suite_order() {
        let caller = provider_with(
            aws_lc_rs::DEFAULT_KX_GROUPS,
            &[
                cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            ],
        );
        let negotiated = handshake(caller, Arc::new(server_crypto_provider()), &[&rustls::version::TLS12], true)
            .await
            .unwrap();
        assert_eq!(negotiated.version, ProtocolVersion::TLSv1_2);
        assert_eq!(negotiated.suite, CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384);
    }

    // Outbound: Agent Stream's group order and AES-256 suites.

    #[tokio::test]
    async fn outbound_negotiates_whichever_single_group_the_server_accepts_with_aes_256() {
        for (group, name) in [
            (kx_group::SECP384R1MLKEM1024, NamedGroup::secp384r1MLKEM1024),
            (kx_group::MLKEM1024, NamedGroup::MLKEM1024),
            (kx_group::X25519MLKEM768, NamedGroup::X25519MLKEM768),
            (kx_group::X25519, NamedGroup::X25519),
        ] {
            let negotiated = outbound_to(peer_with_groups(&[group]))
                .await
                .unwrap();
            assert_eq!(negotiated.group, Some(name));
            assert_eq!(negotiated.suite, CipherSuite::TLS13_AES_256_GCM_SHA384);
        }
    }

    #[tokio::test]
    async fn outbound_prefers_mlkem1024_to_the_768_hybrid_when_the_p384_hybrid_is_missing() {
        let negotiated =
            outbound_to(peer_with_groups(&[kx_group::X25519MLKEM768, kx_group::MLKEM1024, kx_group::X25519]))
                .await
                .unwrap();
        assert_eq!(negotiated.group, Some(NamedGroup::MLKEM1024));
    }

    #[tokio::test]
    async fn outbound_to_a_p384_hybrid_server_needs_no_hello_retry() {
        let negotiated = outbound_to(peer_with_groups(&[kx_group::SECP384R1MLKEM1024, kx_group::X25519]))
            .await
            .unwrap();
        assert_eq!(negotiated.group, Some(NamedGroup::secp384r1MLKEM1024));
        assert_eq!(negotiated.kind, HandshakeKind::Full);
    }

    #[tokio::test]
    async fn outbound_to_a_server_with_only_the_768_hybrid_costs_one_hello_retry() {
        let negotiated = outbound_to(peer_with_groups(&[kx_group::X25519MLKEM768, kx_group::X25519]))
            .await
            .unwrap();
        assert_eq!(negotiated.group, Some(NamedGroup::X25519MLKEM768));
        assert_eq!(negotiated.kind, HandshakeKind::FullWithHelloRetryRequest);
    }

    #[tokio::test]
    async fn outbound_is_refused_by_a_server_without_aes_256_gcm() {
        for suite in [cipher_suite::TLS13_AES_128_GCM_SHA256, cipher_suite::TLS13_CHACHA20_POLY1305_SHA256] {
            let error = outbound_to(peer_with_suites(&[suite]))
                .await
                .expect_err("a server without AES-256-GCM is refused");
            let message = error.to_string();
            assert!(message.contains("HandshakeFailure") || message.contains("NoCipherSuitesInCommon"), "{message}");
        }
    }

    #[test]
    fn the_shared_https_configuration_is_built_once_on_the_client_provider() {
        let first = shared_https_client_config().expect("a platform verifier");
        let second = shared_https_client_config().expect("a platform verifier");
        assert!(Arc::ptr_eq(first.crypto_provider(), second.crypto_provider()), "built once");
        let suites: Vec<CipherSuite> = first
            .crypto_provider()
            .cipher_suites
            .iter()
            .map(|s| s.suite())
            .collect();
        assert_eq!(suites, CLIENT_CIPHER_SUITES.map(|s| s.suite()));
        assert_eq!(group_names(first.crypto_provider()), GROUP_ORDER);
        assert_eq!(first.alpn_protocols, [b"h2".to_vec(), b"http/1.1".to_vec()]);
    }

    #[test]
    fn the_shared_websocket_configuration_is_built_once_without_alpn() {
        let first = shared_websocket_client_config().expect("system root certificates");
        let second = shared_websocket_client_config().expect("system root certificates");
        assert!(Arc::ptr_eq(&first, &second), "built once");
        assert!(
            first
                .alpn_protocols
                .is_empty()
        );
        assert_eq!(group_names(first.crypto_provider()), GROUP_ORDER);
        assert_eq!(
            first
                .crypto_provider()
                .cipher_suites
                .len(),
            CLIENT_CIPHER_SUITES.len()
        );
    }

    #[tokio::test]
    async fn a_refusal_for_want_of_aes_256_names_the_suites_offered() {
        let error = outbound_to(peer_with_suites(&[cipher_suite::TLS13_AES_128_GCM_SHA256]))
            .await
            .expect_err("a server without AES-256-GCM is refused");
        let refusal = handshake_refusal(&error).expect("a handshake refusal");
        for suite in [
            "TLS13_AES_256_GCM_SHA384",
            "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        ] {
            assert!(refusal.contains(suite), "{refusal}");
        }
    }

    #[tokio::test]
    async fn a_reqwest_client_refused_for_want_of_aes_256_names_the_suites() {
        let key = rcgen::KeyPair::generate().unwrap();
        let certificate = rcgen::CertificateParams::new(vec!["localhost".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let server = ServerConfig::builder_with_provider(peer_with_suites(&[cipher_suite::TLS13_AES_128_GCM_SHA256]))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate.der().clone()], PrivatePkcs8KeyDer::from(key.serialize_der()).into())
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let port = listener
            .local_addr()
            .unwrap()
            .port();
        tokio::spawn(async move {
            if let Ok((socket, _)) = listener.accept().await {
                let _ = acceptor.accept(socket).await;
            }
        });

        let client = crate::http_client::shared_tls(reqwest::Client::builder())
            .no_proxy()
            .build()
            .unwrap();
        let error = client
            .get(format!("https://localhost:{port}/"))
            .send()
            .await
            .expect_err("a server without AES-256-GCM is refused");
        let message = describe_send_error(&error);
        assert!(message.contains("TLS13_AES_256_GCM_SHA384"), "{message}");
        assert!(message.contains("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"), "{message}");
    }

    #[tokio::test]
    async fn an_untrusted_certificate_is_not_reported_as_a_suite_refusal() {
        let key = rcgen::KeyPair::generate().unwrap();
        let certificate = rcgen::CertificateParams::new(vec!["localhost".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let server = ServerConfig::builder_with_provider(Arc::new(server_crypto_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate.der().clone()], PrivatePkcs8KeyDer::from(key.serialize_der()).into())
            .unwrap();
        let client = client_config_with_roots(RootCertStore::empty())
            .unwrap()
            .with_no_client_auth();
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client));
        let (client_result, _) = tokio::join!(
            connector.connect(ServerName::try_from("localhost").unwrap(), client_io),
            acceptor.accept(server_io)
        );
        let error = client_result.expect_err("an untrusted certificate is refused");
        assert!(handshake_refusal(&error).is_none());
    }

    #[tokio::test]
    async fn agent_stream_to_agent_stream_uses_the_p384_hybrid_and_aes_256_in_one_round_trip() {
        let negotiated = handshake(
            Arc::new(client_crypto_provider()),
            Arc::new(server_crypto_provider()),
            rustls::DEFAULT_VERSIONS,
            true,
        )
        .await
        .unwrap();
        assert_eq!(negotiated.group, Some(NamedGroup::secp384r1MLKEM1024));
        assert_eq!(negotiated.suite, CipherSuite::TLS13_AES_256_GCM_SHA384);
        assert_eq!(negotiated.kind, HandshakeKind::Full);
    }
}
