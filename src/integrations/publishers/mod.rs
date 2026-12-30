use anyhow::Result;
use async_trait::async_trait;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::Arc;

use crate::storage::Integration;

mod email;
mod langfuse;
mod slack;
mod stream;
mod webhook;

pub use email::EmailPublisher;
pub use langfuse::LangfusePublisher;
pub use slack::SlackPublisher;
pub use stream::StreamPublisher;
pub use webhook::WebhookPublisher;

/// How much of a refusal's response body the log keeps.
const LOGGED_BODY_BYTES: usize = 256;

/// At most [`LOGGED_BODY_BYTES`] of `body`, cut on a character boundary.
fn truncated_body(body: &str) -> &str {
    if body.len() <= LOGGED_BODY_BYTES {
        return body;
    }
    let mut end = LOGGED_BODY_BYTES;
    while !body.is_char_boundary(end) {
        end -= 1;
    }
    &body[..end]
}

/// The error for a destination that answered `status`. Its body can echo the
/// request, a secret URL's path or token included, so the body is logged and
/// left out of the error, which a trigger or test answers to its caller. The
/// log keeps the start of the body as an escaped field, so a reply cannot
/// forge log lines, and names no URL.
pub(crate) fn refused_by_destination(
    what: &str,
    status: reqwest::StatusCode,
    body: &str,
) -> anyhow::Error {
    tracing::error!(what, %status, body = ?truncated_body(body), "destination refused the delivery");
    anyhow::anyhow!("{what} failed with status {status}. The appliance log has the response.")
}

/// The error for a request the destination answered with an error status:
/// [`refused_by_destination`], marked as [`answered`] marks it.
pub(crate) async fn refusal(
    what: &str,
    response: reqwest::Response,
) -> anyhow::Error {
    let status = response.status();
    let headers = response.headers().clone();
    let body = response
        .text()
        .await
        .unwrap_or_default();
    answered(status, &headers, refused_by_destination(what, status, &body))
}

/// `error` for a destination that answered `status`: transient for 408, 425,
/// 429, 500, 502, 503 and 504, with the wait a 429 or 503 asks for in
/// `Retry-After`; permanent for every other status.
pub(crate) fn answered(
    status: reqwest::StatusCode,
    headers: &reqwest::header::HeaderMap,
    error: anyhow::Error,
) -> anyhow::Error {
    match status.as_u16() {
        429 | 503 => crate::integrations::delivery::transient_after(error, retry_after(headers)),
        408 | 425 | 500 | 502 | 504 => crate::integrations::delivery::transient(error),
        _ => error,
    }
}

/// The wait `Retry-After` asks for when it is a whole number of seconds. Any
/// other value, an HTTP date included, is ignored; how long a retry waits is
/// the retry's decision, not the destination's.
fn retry_after(headers: &reqwest::header::HeaderMap) -> Option<std::time::Duration> {
    let value = headers
        .get(reqwest::header::RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim();
    if value.is_empty()
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    value
        .parse::<u64>()
        .ok()
        .map(std::time::Duration::from_secs)
}

/// Whether `error`'s chain holds a TLS certificate the client could not
/// verify. The connector wraps it in I/O errors, which do not list what
/// they wrap as their source, so each one is opened.
fn is_certificate_failure(error: &(dyn std::error::Error + 'static)) -> bool {
    std::iter::successors(Some(error), |cause| cause.source()).any(|cause| {
        let mut wrapped = cause;
        while let Some(inner) = wrapped
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::get_ref)
        {
            wrapped = inner;
        }
        matches!(wrapped.downcast_ref::<rustls::Error>(), Some(rustls::Error::InvalidCertificate(_)))
    })
}

/// The error for a request that got no answer, `what` naming it: transient
/// when the connection could not be made or was lost, or the request timed
/// out; permanent otherwise, and always when the client's resolver refused
/// the destination's address or the destination's certificate failed
/// verification. The URL is left out, since it can carry a token.
pub(crate) fn unanswered(
    error: reqwest::Error,
    what: &'static str,
) -> anyhow::Error {
    let error = error.without_url();
    let transient = !crate::url_validation::is_refused_address(&error)
        && !is_certificate_failure(&error)
        && (error.is_connect()
            || error.is_timeout()
            || crate::integrations::delivery::is_connect_failure_or_timeout(&error));
    let error = anyhow::Error::new(error).context(what);
    if transient {
        crate::integrations::delivery::transient(error)
    } else {
        error
    }
}

/// An answer with `status`, a `Retry-After` when given, and a body that
/// echoes the request, built in memory.
#[cfg(test)]
pub(crate) fn test_answer(
    status: u16,
    retry_after: Option<&str>,
) -> reqwest::Response {
    let mut answer = axum::http::Response::builder().status(status);
    if let Some(retry_after) = retry_after {
        answer = answer.header("retry-after", retry_after);
    }
    reqwest::Response::from(
        answer
            .body("echoed request with secret-token")
            .expect("a valid answer"),
    )
}

/// The body a webhook or stream delivery sends: the integration's content
/// template over `variables`, or the default fields when it has none, in the
/// form [`delivered`](crate::integrations::event_stamp::delivered) gives it.
pub(crate) fn delivery_body(
    integration: &Integration,
    subject: &str,
    message: &str,
    variables: &HashMap<String, String>,
) -> Value {
    let body = if integration
        .content
        .is_object()
    {
        crate::integrations::runtime_variables::substitute_variables_in_json(
            &integration.content,
            integration
                .category
                .as_deref(),
            variables,
        )
    } else {
        serde_json::json!({
            "subject": subject,
            "message": message,
            "integration_id": integration.id,
            "integration_name": integration.name,
        })
    };
    crate::integrations::event_stamp::delivered(body, variables)
}

/// The body a webhook or stream test sends, shaped as an event's delivery is:
/// `content` over `variables`, or a test `message` when it has no template,
/// stamped as an event created now, with the form
/// [`delivered`](crate::integrations::event_stamp::delivered) gives it.
pub(crate) fn test_body(
    content: &Value,
    variables: &HashMap<String, String>,
    message: &str,
) -> Value {
    let variables = crate::integrations::event_stamp::stamped(variables.clone());
    let body = if content.is_object() {
        crate::integrations::runtime_variables::substitute_variables_in_json(content, None, &variables)
    } else {
        serde_json::json!({ "test": true, "message": message })
    };
    crate::integrations::event_stamp::delivered(body, &variables)
}

/// Trait for integration publishing implementations
#[async_trait]
pub trait IntegrationPublisher: Send + Sync {
    /// Get the name of this publisher
    #[allow(dead_code)]
    fn name(&self) -> &str;

    /// Get supported features for this publisher
    #[allow(dead_code)]
    fn supported_features(&self) -> Vec<&str> {
        vec![]
    }

    /// Get required configuration fields
    #[allow(dead_code)]
    fn required_config_fields(&self) -> Vec<&str> {
        vec![]
    }

    /// Validate configuration
    fn validate_config(
        &self,
        _config: &Value,
    ) -> Result<()> {
        Ok(())
    }

    /// Validate content template
    fn validate_content(
        &self,
        _content: &Value,
    ) -> Result<()> {
        Ok(())
    }

    /// Publish a notification through the integration
    async fn publish(
        &self,
        integration: &Integration,
        subject: &str,
        message: &str,
        variables: &HashMap<String, String>,
    ) -> Result<()>;

    /// Publish multiple notifications in batch (default: sequential)
    #[allow(dead_code)]
    async fn publish_batch(
        &self,
        integration: &Integration,
        items: Vec<(&str, &str, &HashMap<String, String>)>,
    ) -> Result<Vec<Result<()>>> {
        let mut results = Vec::new();
        for (subject, message, variables) in items {
            results.push(
                self.publish(integration, subject, message, variables)
                    .await,
            );
        }
        Ok(results)
    }

    /// Test the integration configuration
    #[allow(dead_code)]
    async fn test(
        &self,
        config: &Value,
        content: &Value,
        variables: &HashMap<String, String>,
    ) -> Result<String>;
}

/// Registry for managing integration publishers
pub struct PublisherRegistry {
    publishers: HashMap<String, Arc<dyn IntegrationPublisher>>,
}

impl PublisherRegistry {
    /// Create a new registry with all available publishers
    pub fn new() -> Self {
        let mut publishers: HashMap<String, Arc<dyn IntegrationPublisher>> = HashMap::new();

        publishers.insert("email".to_string(), Arc::new(EmailPublisher));
        publishers.insert("slack".to_string(), Arc::new(SlackPublisher));
        publishers.insert("webhook".to_string(), Arc::new(WebhookPublisher));
        publishers.insert("stream".to_string(), Arc::new(StreamPublisher));
        publishers.insert("langfuse".to_string(), Arc::new(LangfusePublisher));

        Self { publishers }
    }

    /// Get a publisher by integration type
    pub fn get(
        &self,
        integration_type: &str,
    ) -> Option<Arc<dyn IntegrationPublisher>> {
        self.publishers
            .get(integration_type)
            .cloned()
    }

    /// Register a custom publisher (for extensibility)
    #[allow(dead_code)]
    pub fn register(
        &mut self,
        integration_type: String,
        publisher: Arc<dyn IntegrationPublisher>,
    ) {
        self.publishers
            .insert(integration_type, publisher);
    }

    /// List all registered integration types
    #[allow(dead_code)]
    pub fn available_types(&self) -> Vec<String> {
        self.publishers
            .keys()
            .cloned()
            .collect()
    }
}

impl Default for PublisherRegistry {
    fn default() -> Self {
        Self::new()
    }
}

// Global registry instance
lazy_static::lazy_static! {
    pub static ref INTEGRATION_REGISTRY: PublisherRegistry = PublisherRegistry::new();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refusal_keeps_the_status_and_leaves_the_response_body_out() {
        let refused =
            refused_by_destination("Webhook", reqwest::StatusCode::NOT_FOUND, "Cannot POST /in/T000/B000/secret-token")
                .to_string();

        assert_eq!(refused, "Webhook failed with status 404 Not Found. The appliance log has the response.");
    }

    /// The `conforming` delivery vectors that model Agent Stream or any
    /// appliance. Given the case's event id and time as the event's stamp, and
    /// a template that writes the rest of the case and a top-level
    /// `timestamp`, a webhook and a stream send exactly the case's body.
    #[test]
    fn deliveries_match_the_conforming_delivery_vectors() {
        use crate::integrations::event_stamp::EventStamp;
        use crate::observability::trace_context::tests::vector_cases;

        let mut run = Vec::new();
        for group in ["delivery_event_id", "delivery_occurred_at"] {
            for case in vector_cases(group) {
                let shape = &case["shape"];
                if shape["wire"] != "conforming" || !matches!(shape["appliance"].as_str(), Some("agent_stream" | "any"))
                {
                    continue;
                }
                let name = case["name"]
                    .as_str()
                    .expect("a case name");
                let input = &case["input"];
                let mut values = HashMap::new();
                EventStamp {
                    event_id: input["event_id"]
                        .as_str()
                        .expect("an event id")
                        .to_string(),
                    occurred_at: input["occurred_at"]
                        .as_str()
                        .expect("a time")
                        .to_string(),
                }
                .insert_into(&mut values);
                let mut template = input.clone();
                let fields = template
                    .as_object_mut()
                    .expect("a delivery body");
                fields.remove("event_id");
                fields.remove("occurred_at");
                fields.insert("timestamp".to_string(), serde_json::json!("${TIMESTAMP}"));

                for integration_type in ["webhook", "stream"] {
                    let integration = Integration::new(
                        "events".to_string(),
                        String::new(),
                        integration_type.to_string(),
                        serde_json::json!({}),
                        template.clone(),
                        "active".to_string(),
                        None,
                    );
                    let body = delivery_body(&integration, "subject", "message", &values);
                    assert_eq!(&body, input, "{name} over {integration_type}");

                    let expected = &case["expected"];
                    if let Some(event_id) = expected["event_id"].as_str() {
                        let sent = uuid::Uuid::parse_str(
                            body["event_id"]
                                .as_str()
                                .unwrap_or_default(),
                        )
                        .unwrap_or_else(|_| panic!("{name}: a UUID in {body}"));
                        assert!(!sent.is_nil(), "{name}");
                        assert_eq!(sent.hyphenated().to_string(), event_id, "{name}");
                    }
                    if let Some(occurred_at) = expected["occurred_at"].as_str() {
                        let at = |time: &str| {
                            chrono::DateTime::parse_from_rfc3339(time)
                                .unwrap_or_else(|_| panic!("{name}: RFC 3339 {time}"))
                        };
                        assert_eq!(
                            at(body["occurred_at"]
                                .as_str()
                                .unwrap_or_default()),
                            at(occurred_at),
                            "{name}"
                        );
                    }
                }
                run.push(name.to_string());
            }
        }

        assert_eq!(
            run,
            [
                "event_id_stream_refusal_conforming",
                "event_id_event_without_record_conforming",
                "occurred_at_stream_refusal_conforming",
                "occurred_at_with_an_offset_conforming",
            ]
        );
    }

    #[test]
    fn every_webhook_and_stream_delivery_carries_the_events_stamp_and_no_timestamp() {
        let event_id = "0f9c4d2e-6b1a-4c55-9d0e-7a2b8c1d3e44";
        let occurred_at = "2026-11-24T09:00:00.123456+00:00";
        let values = HashMap::from([
            ("EVENT_TYPE".to_string(), "pipe.error".to_string()),
            ("TIMESTAMP".to_string(), "2026-11-24T09:40:00+00:00".to_string()),
            ("EVENT_ID".to_string(), event_id.to_string()),
            ("OCCURRED_AT".to_string(), occurred_at.to_string()),
        ]);
        let template = serde_json::json!({ "event_type": "${EVENT_TYPE}", "timestamp": "${TIMESTAMP}" });

        for integration_type in ["webhook", "stream"] {
            for content in [template.clone(), Value::Null] {
                let integration = Integration::new(
                    "events".to_string(),
                    String::new(),
                    integration_type.to_string(),
                    serde_json::json!({}),
                    content.clone(),
                    "active".to_string(),
                    None,
                );
                let body = delivery_body(&integration, "subject", "message", &values);
                assert_eq!(
                    (body.get("event_id"), body.get("occurred_at"), body.get("timestamp")),
                    (Some(&serde_json::json!(event_id)), Some(&serde_json::json!(occurred_at)), None),
                    "{integration_type} with content {content}: {body}"
                );
            }
        }
    }

    #[test]
    fn a_test_delivery_carries_a_new_events_stamp_and_no_timestamp() {
        let given = HashMap::from([
            ("EVENT_TYPE".to_string(), "pipe.executed".to_string()),
            ("EVENT_ID".to_string(), "caller-chosen".to_string()),
        ]);
        let template = serde_json::json!({ "id": "${EVENT_ID}", "timestamp": "${TIMESTAMP}" });

        for content in [template, Value::Null] {
            let body = test_body(&content, &given, "This is a test webhook");
            let event_id = body["event_id"]
                .as_str()
                .unwrap_or_default();
            assert!(
                uuid::Uuid::parse_str(event_id).is_ok_and(|id| id.hyphenated().to_string() == event_id),
                "{content}: {body}"
            );
            assert!(
                chrono::DateTime::parse_from_rfc3339(
                    body["occurred_at"]
                        .as_str()
                        .unwrap_or_default()
                )
                .is_ok(),
                "{content}: {body}"
            );
            assert_eq!(body.get("timestamp"), None, "{content}: {body}");
            if content.is_object() {
                assert_eq!(body["id"], body["event_id"], "the template renders the sent event id: {body}");
            }
        }
    }

    /// Webhook and Slack read every error answer through [`refusal`].
    #[tokio::test]
    async fn an_answer_is_transient_only_for_the_statuses_worth_retrying() {
        use crate::integrations::delivery::{Failure, failure_of};
        use std::time::Duration;

        for status in [408, 425, 429, 500, 502, 503, 504] {
            let refused = refusal("Webhook", test_answer(status, None)).await;
            assert_eq!(failure_of(&refused), Failure::Transient { retry_after: None }, "{status}");
        }
        for status in [400, 401, 403, 404, 409, 410, 413, 422, 501, 505] {
            let refused = refusal("Webhook", test_answer(status, Some("7"))).await;
            assert_eq!(failure_of(&refused), Failure::Permanent, "{status}");
        }
        for (status, value, wait) in [
            (429, "7", Some(7)),
            (503, " 7 ", Some(7)),
            (503, "0", Some(0)),
            (503, "86400", Some(86_400)),
            (429, "soon", None),
            (429, "-1", None),
            (429, "1.5", None),
            (429, "+7", None),
            (503, "Wed, 21 Oct 2015 07:28:00 GMT", None),
            (503, "", None),
            (503, "99999999999999999999999", None),
            (500, "7", None),
        ] {
            let refused = refusal("Webhook", test_answer(status, Some(value))).await;
            assert_eq!(
                failure_of(&refused),
                Failure::Transient {
                    retry_after: wait.map(Duration::from_secs)
                },
                "{status} with Retry-After {value:?}"
            );
        }

        let shown = refusal("Webhook", test_answer(503, Some("7"))).await;
        assert_eq!(
            format!("{shown:#}"),
            "Webhook failed with status 503 Service Unavailable. The appliance log has the response."
        );
    }

    /// A loopback TLS server whose certificate no trust store holds; returns
    /// its port.
    async fn untrusted_tls_server() -> u16 {
        let _ = crate::tls_provider::install_process_default();
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("a test certificate");
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(
            certified
                .signing_key
                .serialize_der()
                .into(),
        );
        let config =
            rustls::ServerConfig::builder_with_provider(Arc::new(crate::tls_provider::server_crypto_provider()))
                .with_safe_default_protocol_versions()
                .expect("TLS protocol versions")
                .with_no_client_auth()
                .with_single_cert(vec![certified.cert.der().clone()], key)
                .expect("a server config");
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("a loopback port");
        let port = listener
            .local_addr()
            .expect("the bound address")
            .port();
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let _ = acceptor.accept(socket).await;
                });
            }
        });
        port
    }

    /// Webhook, Slack and Langfuse send through this client and read an
    /// unanswered request through [`unanswered`].
    #[tokio::test]
    async fn a_certificate_that_fails_verification_is_not_retried() {
        use crate::integrations::delivery::{Failure, failure_of};
        let untrusted = untrusted_tls_server().await;
        let closed = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("a loopback port")
            .local_addr()
            .expect("the bound address")
            .port();
        let client = crate::http_client::with_strict_validating_resolver(std::time::Duration::from_secs(5))
            .expect("the publishers' client");

        let mut seen = Vec::new();
        for port in [untrusted, closed] {
            let error = client
                .post(format!("https://127.0.0.1:{port}/in"))
                .send()
                .await
                .expect_err("no answer");
            seen.push(failure_of(&unanswered(error, "Failed to send webhook")));
        }

        assert_eq!(
            seen,
            [Failure::Permanent, Failure::Transient { retry_after: None }],
            "an untrusted certificate, then a refused connection"
        );
    }

    #[test]
    fn a_logged_body_is_cut_to_its_limit_on_a_character_boundary() {
        assert_eq!(truncated_body("short"), "short");

        let exact = "a".repeat(LOGGED_BODY_BYTES);
        assert_eq!(truncated_body(&exact), exact);

        let long = format!("{}tail", "a".repeat(LOGGED_BODY_BYTES));
        assert_eq!(truncated_body(&long), "a".repeat(LOGGED_BODY_BYTES));

        let straddling = format!("{}é", "a".repeat(LOGGED_BODY_BYTES - 1));
        assert_eq!(truncated_body(&straddling), "a".repeat(LOGGED_BODY_BYTES - 1));
    }
}
