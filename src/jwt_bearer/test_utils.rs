//! Shared test utilities for the oidc module.

use axum::{Router, routing::get};
use std::net::SocketAddr;
use tokio::net::TcpListener;

/// RAII guard that aborts the spawned server task when dropped.
pub struct TestServer(pub tokio::task::JoinHandle<()>);

impl Drop for TestServer {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Spin up an in-process JWKS HTTP server that serves `jwks_body` at
/// `GET /.well-known/jwks.json`.
///
/// `max_age` controls the `Cache-Control: max-age=N` response header.
/// When `None`, no `Cache-Control` header is sent.
///
/// Returns the base URL and a [`TestServer`] guard; the server is shut down
/// when the guard is dropped.
pub async fn start_jwks_server(
    jwks_body: String,
    max_age: Option<u64>,
) -> (String, TestServer) {
    let app = Router::new().route(
        "/.well-known/jwks.json",
        get(move || {
            let body = jwks_body.clone();
            async move {
                let mut builder = axum::response::Response::builder()
                    .status(200)
                    .header("Content-Type", "application/json");
                if let Some(age) = max_age {
                    builder = builder.header("Cache-Control", format!("max-age={}", age));
                }
                builder
                    .body(axum::body::Body::from(body))
                    .unwrap()
            }
        }),
    );

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        axum::serve(listener, app)
            .await
            .unwrap();
    });

    (format!("http://{}", addr), TestServer(handle))
}

/// Build a minimal JWKS JSON body with a single RSA key.
pub fn rsa_jwks_body(
    kid: &str,
    n: &str,
    e: &str,
) -> String {
    format!(
        r#"{{"keys":[{{"kty":"RSA","kid":"{kid}","use":"sig","alg":"RS256","n":"{n}","e":"{e}"}}]}}"#,
        kid = kid,
        n = n,
        e = e,
    )
}

/// The Ed25519 test key: its PKCS#8 private key and its public half as a JWK
/// `x`, made once per test run from a random seed so no private key is
/// committed.
pub fn ed25519_test_key() -> &'static (Vec<u8>, String) {
    use base64::Engine as _;
    use ring::rand::SecureRandom as _;
    static KEY: std::sync::OnceLock<(Vec<u8>, String)> = std::sync::OnceLock::new();
    KEY.get_or_init(|| {
        const PKCS8_ED25519_PREFIX: [u8; 16] =
            [0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20];
        let mut seed = [0u8; 32];
        ring::rand::SystemRandom::new()
            .fill(&mut seed)
            .expect("random test key seed");
        let public = ed25519_dalek::SigningKey::from_bytes(&seed)
            .verifying_key()
            .to_bytes();
        (
            [PKCS8_ED25519_PREFIX.as_slice(), seed.as_slice()].concat(),
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(public),
        )
    })
}

/// A key to sign test tokens with the Ed25519 test key.
pub fn ed25519_encoding_key() -> jsonwebtoken::EncodingKey {
    jsonwebtoken::EncodingKey::from_ed_der(&ed25519_test_key().0)
}

/// The Ed25519 test key's public half, the JWK `x` component.
pub fn ed25519_jwk_x() -> &'static str {
    &ed25519_test_key().1
}

/// The public JWK of the Ed25519 test key, under `kid`.
pub fn ed25519_jwk(kid: &str) -> crate::jwt_bearer::jwks::Jwk {
    crate::jwt_bearer::jwks::Jwk {
        kty: "OKP".to_string(),
        key_use: Some("sig".to_string()),
        kid: Some(kid.to_string()),
        alg: Some("EdDSA".to_string()),
        n: None,
        e: None,
        crv: Some("Ed25519".to_string()),
        x: Some(ed25519_jwk_x().to_string()),
        y: None,
    }
}

/// A token carrying `claims`, signed with the Ed25519 test key under `kid`.
pub fn sign_ed25519(
    claims: &serde_json::Value,
    kid: &str,
) -> String {
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::EdDSA);
    header.kid = Some(kid.to_string());
    jsonwebtoken::encode(&header, claims, &ed25519_encoding_key()).expect("signed test token")
}
