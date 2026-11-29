use anyhow::{Context, Result};
use async_trait::async_trait;
use serde_json::Value;
use std::collections::HashMap;
use tracing::{debug, error, info};

use super::IntegrationPublisher;
use crate::integrations::runtime_variables::{substitute_variables, substitute_variables_in_json};
use crate::storage::Integration;

pub struct WebhookPublisher;

fn payload_kind(payload: &Value) -> &'static str {
    match payload {
        Value::Array(_) => "array",
        Value::Object(_) => "object",
        Value::String(_) => "string",
        Value::Number(_) => "number",
        Value::Bool(_) => "bool",
        Value::Null => "null",
    }
}

#[async_trait]
impl IntegrationPublisher for WebhookPublisher {
    fn name(&self) -> &str {
        "webhook"
    }

    fn supported_features(&self) -> Vec<&str> {
        vec!["hmac_signing", "custom_headers", "templates", "variables"]
    }

    fn required_config_fields(&self) -> Vec<&str> {
        vec!["url"]
    }

    fn validate_config(
        &self,
        config: &Value,
    ) -> Result<()> {
        let url = config
            .get("url")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow::anyhow!("Missing url in webhook configuration"))?;
        crate::url_validation::validate_resolved_webhook_url_blocking(url)
            .map_err(|e| anyhow::anyhow!("Invalid webhook URL: {}", e))?;
        Ok(())
    }

    async fn publish(
        &self,
        integration: &Integration,
        subject: &str,
        message: &str,
        variables: &HashMap<String, String>,
    ) -> Result<()> {
        info!("Triggering webhook integration: {}", integration.name);

        let webhook_url = integration.configuration["url"]
            .as_str()
            .context("Missing url in webhook configuration")?;
        crate::url_validation::validate_resolved_webhook_url(webhook_url)
            .await
            .map_err(|e| anyhow::anyhow!("{}", e))?;

        let method = integration
            .configuration
            .get("method")
            .and_then(|v| v.as_str())
            .unwrap_or("POST")
            .to_uppercase();

        let signed = delivery_request(integration, subject, message, variables, chrono::Utc::now())?;

        // Send HTTP request
        let client = crate::http_client::with_strict_validating_resolver(std::time::Duration::from_secs(
            crate::http_client::EXTERNAL_TIMEOUT_SECS,
        ))?;

        let mut request = match method.as_str() {
            "POST" => client.post(webhook_url),
            "PUT" => client.put(webhook_url),
            "PATCH" => client.patch(webhook_url),
            _ => {
                return Err(anyhow::anyhow!("Unsupported HTTP method: {}", method));
            }
        };

        request = request.header("X-Webhook-Timestamp", &signed.timestamp);
        if let Some(signature) = &signed.signature {
            request = request.header("X-Webhook-Signature-256", signature);
            info!("Added HMAC-SHA256 signature to webhook request");
        }

        // Add custom headers if provided in configuration (after built-in headers)
        if let Some(headers) = integration
            .configuration
            .get("headers")
            .and_then(|v| v.as_object())
        {
            for (key, value) in headers {
                if let Some(value_str) = value.as_str() {
                    // Substitute variables in header values
                    let substituted_value = substitute_variables(
                        value_str,
                        integration
                            .category
                            .as_deref(),
                        variables,
                    );
                    request = request.header(key, substituted_value);
                }
            }
        }

        let response = request
            .header("Content-Type", "application/json")
            .body(signed.body)
            .send()
            .await
            .map_err(|e| {
                let e = e.without_url();
                error!(
                    "Failed to send webhook to {}: {} (timeout: {}, connect: {})",
                    crate::url_validation::webhook_host(webhook_url),
                    e,
                    e.is_timeout(),
                    e.is_connect()
                );
                e
            })
            .map_err(|e| super::unanswered(e, "Failed to send webhook"))?;

        if response.status().is_success() {
            info!("Webhook notification sent successfully via integration: {}", integration.name);
            Ok(())
        } else {
            Err(super::refusal("Webhook", response).await)
        }
    }

    async fn test(
        &self,
        config: &Value,
        content: &Value,
        variables: &HashMap<String, String>,
    ) -> Result<String> {
        let webhook_url = config
            .get("url")
            .and_then(|v| v.as_str())
            .context("Missing url in configuration")?;
        crate::url_validation::validate_resolved_webhook_url(webhook_url)
            .await
            .map_err(|e| anyhow::anyhow!("{}", e))?;

        let method = config
            .get("method")
            .and_then(|v| v.as_str())
            .unwrap_or("POST")
            .to_uppercase();

        let signing_secret = config
            .get("signing_secret")
            .and_then(|v| v.as_str());

        // Build test payload
        let payload = if !content.is_null() && content.is_object() {
            substitute_variables_in_json(content, None, variables)
        } else {
            serde_json::json!({
                "test": true,
                "message": "This is a test webhook",
                "timestamp": chrono::Utc::now().to_rfc3339(),
            })
        };

        let signed = signed_request(&payload, signing_secret, chrono::Utc::now())?;

        let client = crate::http_client::with_strict_validating_resolver(std::time::Duration::from_secs(
            crate::http_client::EXTERNAL_TIMEOUT_SECS,
        ))?;

        let mut request = match method.as_str() {
            "POST" => client.post(webhook_url),
            "PUT" => client.put(webhook_url),
            "PATCH" => client.patch(webhook_url),
            _ => {
                return Err(anyhow::anyhow!("Unsupported HTTP method: {}", method));
            }
        };

        request = request.header("X-Webhook-Timestamp", &signed.timestamp);
        if let Some(signature) = &signed.signature {
            request = request.header("X-Webhook-Signature-256", signature);
        }

        if let Some(headers) = config
            .get("headers")
            .and_then(|v| v.as_object())
        {
            for (key, value) in headers {
                if let Some(value_str) = value.as_str() {
                    let substituted_value = substitute_variables(value_str, None, variables);
                    request = request.header(key, substituted_value);
                }
            }
        }

        let response = request
            .header("Content-Type", "application/json")
            .body(signed.body)
            .send()
            .await
            .map_err(reqwest::Error::without_url)
            .context("Failed to send test webhook")?;

        if response.status().is_success() {
            Ok(test_success_message(webhook_url, response.status()))
        } else {
            Err(super::refusal("Webhook test", response).await)
        }
    }
}

/// What one webhook request sends: its body, its `X-Webhook-Timestamp` (Unix
/// seconds) and, with a signing secret, its `X-Webhook-Signature-256`, an
/// HMAC-SHA256 over the timestamp, a dot and that same body.
struct SignedRequest {
    body: String,
    timestamp: String,
    signature: Option<String>,
}

/// The request one delivery of an event sends: the body
/// [`delivery_body`](super::delivery_body) gives, signed with the
/// integration's signing secret when it has one.
fn delivery_request(
    integration: &Integration,
    subject: &str,
    message: &str,
    variables: &HashMap<String, String>,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<SignedRequest> {
    let payload = super::delivery_body(integration, subject, message, variables);
    debug!(payload_kind = %payload_kind(&payload), "Prepared webhook payload");
    let signing_secret = integration
        .configuration
        .get("signing_secret")
        .and_then(|v| v.as_str());
    signed_request(&payload, signing_secret, now)
}

fn signed_request(
    payload: &Value,
    signing_secret: Option<&str>,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<SignedRequest> {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;

    let body = serde_json::to_string(payload).context("Failed to serialize payload")?;
    let timestamp = now.timestamp().to_string();
    let signature = match signing_secret {
        Some(secret) => {
            let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).context("Invalid HMAC key")?;
            mac.update(format!("{timestamp}.{body}").as_bytes());
            Some(format!("sha256={}", hex::encode(mac.finalize().into_bytes())))
        }
        None => None,
    };
    Ok(SignedRequest { body, timestamp, signature })
}

/// Names only the webhook's host, since the rest of its URL can carry a token.
fn test_success_message(
    webhook_url: &str,
    status: reqwest::StatusCode,
) -> String {
    format!("Test webhook sent successfully to {} ({})", crate::url_validation::webhook_host(webhook_url), status)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_test_success_names_only_the_webhook_host() {
        let message =
            test_success_message("https://user:pw@hooks.example.com/in/secret-path?token=t1", reqwest::StatusCode::OK);

        assert_eq!(message, "Test webhook sent successfully to hooks.example.com (200 OK)");
    }

    /// Whether `signature` is `sha256=` and the HMAC-SHA256 of `signed` under
    /// `key`, checked through the `hmac` crate's own verification.
    fn signs(
        signature: &str,
        key: &str,
        signed: &str,
    ) -> bool {
        use hmac::{Hmac, Mac};
        let Some(Ok(bytes)) = signature
            .strip_prefix("sha256=")
            .map(hex::decode)
        else {
            return false;
        };
        let mut mac = Hmac::<sha2::Sha256>::new_from_slice(key.as_bytes()).expect("any key length");
        mac.update(signed.as_bytes());
        mac.verify_slice(&bytes)
            .is_ok()
    }

    #[test]
    fn a_webhook_request_signs_its_timestamp_and_the_body_it_sends() {
        let payload = serde_json::json!({ "event_id": "e-1", "message": "héllo \"quoted\"", "n": 1 });
        let now = chrono::DateTime::from_timestamp(1_764_000_000, 0).expect("a valid instant");

        let signed = signed_request(&payload, Some("test-signing-key"), now).expect("a signed request");

        assert_eq!(signed.body, r#"{"event_id":"e-1","message":"héllo \"quoted\"","n":1}"#);
        assert_eq!(signed.timestamp, "1764000000");
        let signature = signed
            .signature
            .as_deref()
            .unwrap_or_default();
        assert!(
            signs(signature, "test-signing-key", &format!("1764000000.{}", signed.body)),
            "{signature} signs the timestamp, a dot and the body sent"
        );
        assert!(!signs(signature, "another-key", &format!("1764000000.{}", signed.body)));

        let unsigned = signed_request(&payload, None, now).expect("an unsigned request");
        assert_eq!((unsigned.body, unsigned.timestamp, unsigned.signature), (signed.body, signed.timestamp, None));
    }

    #[test]
    fn a_webhook_delivery_sends_and_signs_the_body_carrying_the_events_stamp() {
        let integration = Integration::new(
            "events".to_string(),
            String::new(),
            "webhook".to_string(),
            serde_json::json!({ "url": "https://hooks.example.com/in", "signing_secret": "test-signing-key" }),
            serde_json::json!({ "event_type": "${EVENT_TYPE}", "timestamp": "${TIMESTAMP}" }),
            "active".to_string(),
            None,
        );
        let mut variables = HashMap::from([("EVENT_TYPE".to_string(), "pipe.error".to_string())]);
        let stamp = crate::integrations::event_stamp::EventStamp::at("2026-11-24T09:00:00.123456+00:00".to_string());
        stamp.insert_into(&mut variables);
        let now = chrono::DateTime::from_timestamp(1_764_000_000, 0).expect("a valid instant");

        let signed = delivery_request(&integration, "subject", "message", &variables, now).expect("a signed delivery");

        let body: Value = serde_json::from_str(&signed.body).expect("a JSON body");
        assert_eq!(
            body,
            serde_json::json!({
                "event_type": "pipe.error",
                "event_id": stamp.event_id,
                "occurred_at": stamp.occurred_at,
            })
        );
        let signature = signed
            .signature
            .as_deref()
            .unwrap_or_default();
        assert!(
            signs(signature, "test-signing-key", &format!("{}.{}", signed.timestamp, signed.body)),
            "{signature} signs the body sent"
        );
    }

    fn make_config(url: &str) -> Value {
        serde_json::json!({ "url": url })
    }

    fn publisher() -> WebhookPublisher {
        WebhookPublisher
    }

    #[test]
    fn validate_config_rejects_aws_metadata_ip() {
        let result = publisher().validate_config(&make_config("http://169.254.169.254/hook"));
        assert!(result.is_err(), "should reject AWS metadata IP");
    }

    #[test]
    fn validate_config_rejects_loopback() {
        let result = publisher().validate_config(&make_config("http://127.0.0.1/hook"));
        assert!(result.is_err(), "should reject loopback");
    }

    #[test]
    fn validate_config_rejects_private_ip() {
        let result = publisher().validate_config(&make_config("http://10.0.0.1/hook"));
        assert!(result.is_err(), "should reject private IP");
    }

    #[test]
    fn validate_config_rejects_embedded_credentials() {
        let result = publisher().validate_config(&make_config("http://user:pass@example.com/hook"));
        assert!(result.is_err(), "should reject embedded credentials");
    }

    #[test]
    fn validate_config_rejects_non_http_scheme() {
        let result = publisher().validate_config(&make_config("file:///etc/passwd"));
        assert!(result.is_err(), "should reject non-http scheme");
    }

    #[test]
    fn validate_config_accepts_public_url() {
        let result = publisher().validate_config(&make_config("https://198.51.100.1/webhook"));
        assert!(result.is_ok(), "should accept public webhook URL: {:?}", result.err());
    }

    #[tokio::test]
    async fn a_url_that_rebinds_to_loopback_is_not_sent_to() {
        let upstream = crate::pipes::test_upstreams::CaptureUpstream::answering("ok").await;
        let config = make_config(
            &upstream
                .url
                .replace("127.0.0.1", "hooks.rebind.test"),
        );
        let integration = Integration::new(
            "webhook".into(),
            String::new(),
            "webhook".into(),
            config.clone(),
            serde_json::json!({}),
            "active".into(),
            None,
        );

        let dns = crate::url_validation::test_dns::rebind_to_loopback("hooks.rebind.test");
        let published = publisher()
            .publish(&integration, "subject", "message", &HashMap::new())
            .await;
        assert!(published.is_err(), "a rebound webhook URL must be refused");
        assert_eq!(dns.lookups(), 2, "the address must be checked again at connect time");
        drop(dns);

        let dns = crate::url_validation::test_dns::rebind_to_loopback("hooks.rebind.test");
        let tested = publisher()
            .test(&config, &serde_json::json!({}), &HashMap::new())
            .await;
        assert!(tested.is_err(), "a rebound webhook URL must be refused");
        assert_eq!(dns.lookups(), 2, "the address must be checked again at connect time");

        assert_eq!(upstream.requests(), 0);
    }
}
