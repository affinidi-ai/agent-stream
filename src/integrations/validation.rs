use super::event_stamp::TIMESTAMP_ALIAS;
use super::publishers::INTEGRATION_REGISTRY;
use super::runtime_variables::uses_variable;
use crate::storage::{Integration, IntegrationStorage};
/// Configuration validation for integrations on every switch to Active
use tracing::{error, info, warn};

/// Validate all active integrations once the instance reports ready.
/// Logs warnings for invalid configurations and never changes readiness.
pub async fn validate_all_integrations(storage: &IntegrationStorage) {
    info!("Starting integration configuration validation...");

    let integrations = match storage.list().await {
        Ok(list) => list,
        Err(e) => {
            error!("Failed to list integrations for validation: {}", e);
            return;
        }
    };
    warn_of_deprecated_timestamp(&integrations);
    warn_of_refused_kafka_settings(&integrations);

    let active_integrations: Vec<_> = integrations
        .iter()
        .filter(|i| i.status == "active")
        .collect();

    info!("Validating {} active integration(s)", active_integrations.len());

    let mut valid_count = 0;
    let mut invalid_count = 0;

    for integration in active_integrations {
        // Get the publisher for this integration type
        let publisher = match INTEGRATION_REGISTRY.get(&integration.integration_type) {
            Some(p) => p,
            None => {
                warn!(
                    "Integration '{}' (id: {}) has unknown type '{}' - skipping validation",
                    integration.name, integration.id, integration.integration_type
                );
                invalid_count += 1;
                continue;
            }
        };

        let validated = crate::storage::integration_credentials::with_resolved_secrets(integration)
            .await
            .and_then(|resolved| publisher.validate_config(&resolved.configuration));
        if let Err(e) = validated {
            warn!("Integration '{}' (id: {}) has invalid configuration: {}", integration.name, integration.id, e);
            invalid_count += 1;
        } else {
            valid_count += 1;
        }

        // Validate content template if the publisher supports it
        if let Err(e) = publisher.validate_content(&integration.content) {
            warn!("Integration '{}' (id: {}) has invalid content template: {}", integration.name, integration.id, e);
            // Don't count this as invalid since validate_content is optional
        }
    }

    if invalid_count == 0 {
        info!("✓ Integration validation complete: all {} active integration(s) have valid configurations", valid_count);
    } else {
        warn!(
            "⚠ Integration validation complete: {}/{} active integration(s) have valid configurations, {} invalid",
            valid_count,
            valid_count + invalid_count,
            invalid_count
        );
        warn!("  Invalid integrations will be skipped when triggered");
    }
}

/// Warns once for each saved integration whose template or webhook custom
/// header still uses `TIMESTAMP`, or, on a webhook or a stream, whose template
/// writes a top-level `timestamp` key, naming only the integration's id and
/// name.
fn warn_of_deprecated_timestamp(integrations: &[Integration]) {
    for integration in integrations
        .iter()
        .filter(|integration| uses_deprecated_timestamp(integration))
    {
        warn!(
            integration_id = %integration.id,
            integration_name = %integration.name,
            "Integration template or webhook header uses TIMESTAMP, or the template writes a top-level timestamp key: TIMESTAMP is deprecated and renders the event's occurrence time, as OCCURRED_AT does, and a webhook or stream delivery carries occurred_at and no top-level timestamp"
        );
    }
}

/// Warns once for each saved Kafka stream whose settings a save or a delivery
/// now refuses, naming the integration's id and name and the reason.
fn warn_of_refused_kafka_settings(integrations: &[Integration]) {
    for integration in integrations
        .iter()
        .filter(|integration| integration.integration_type == "stream")
    {
        if let Err(reason) = super::stream_publishers::check_saved_settings(&integration.configuration) {
            warn!(
                integration_id = %integration.id,
                integration_name = %integration.name,
                %reason,
                "Kafka stream settings are refused: a delivery or a save of this integration fails until they are changed"
            );
        }
    }
}

fn uses_deprecated_timestamp(integration: &Integration) -> bool {
    let writes_timestamp_key = matches!(
        integration
            .integration_type
            .as_str(),
        "webhook" | "stream"
    ) && integration
        .content
        .get("timestamp")
        .is_some();
    let header_names_timestamp = integration.integration_type == "webhook"
        && integration
            .configuration
            .get("headers")
            .is_some_and(|headers| names_variable(headers, TIMESTAMP_ALIAS));
    writes_timestamp_key || header_names_timestamp || names_variable(&integration.content, TIMESTAMP_ALIAS)
}

/// Whether any text in `template` names the variable `name`.
fn names_variable(
    template: &serde_json::Value,
    name: &str,
) -> bool {
    match template {
        serde_json::Value::String(text) => uses_variable(text, name),
        serde_json::Value::Array(items) => items
            .iter()
            .any(|item| names_variable(item, name)),
        serde_json::Value::Object(fields) => fields
            .values()
            .any(|value| names_variable(value, name)),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn integration(
        name: &str,
        integration_type: &str,
        content: Value,
    ) -> Integration {
        Integration::new(
            name.to_string(),
            String::new(),
            integration_type.to_string(),
            json!({}),
            content,
            "active".to_string(),
            None,
        )
    }

    #[tokio::test]
    async fn each_integration_still_using_timestamp_is_named_at_startup() {
        let with_headers = |name: &str, integration_type: &str, headers: Value| {
            let mut integration = integration(name, integration_type, json!({ "event_id": "${EVENT_ID}" }));
            integration.configuration = json!({ "url": "https://example.com", "headers": headers });
            integration
        };
        let integrations = vec![
            integration("nested-variable", "webhook", json!({ "event": { "at": "${TIMESTAMP}" } })),
            integration("top-level-key", "stream", json!({ "timestamp": "${OCCURRED_AT}" })),
            integration("dollar-variable", "slack", json!({ "text": "at $TIMESTAMP" })),
            integration("labelled-variable", "email", json!({ "body": "${TIMESTAMP:Time}" })),
            with_headers("header-variable", "webhook", json!({ "X-Sent-At": "${TIMESTAMP}" })),
            with_headers("header-occurred-at", "webhook", json!({ "X-Sent-At": "${OCCURRED_AT}" })),
            integration("nested-key", "webhook", json!({ "event_id": "${EVENT_ID}", "data": { "timestamp": "x" } })),
            integration("slack-key", "slack", json!({ "timestamp": "x" })),
            integration("default-payload", "webhook", Value::Null),
            integration("occurred-at", "stream", json!({ "occurred_at": "${OCCURRED_AT}" })),
        ];

        let (logs, ()) = crate::observability::log_capture::capture_logs(async {
            warn_of_deprecated_timestamp(&integrations);
        })
        .await;

        let warnings: Vec<&str> = logs
            .lines()
            .filter(|line| line.contains("WARN"))
            .collect();
        let warned: Vec<&str> = integrations
            .iter()
            .filter(|integration| {
                warnings
                    .iter()
                    .any(|line| line.contains(&integration.id) && line.contains(&integration.name))
            })
            .map(|integration| integration.name.as_str())
            .collect();
        assert_eq!(
            warned,
            ["nested-variable", "top-level-key", "dollar-variable", "labelled-variable", "header-variable"],
            "{logs}"
        );
        assert_eq!(warnings.len(), 5, "one warning per integration: {logs}");
        assert!(!logs.contains('$'), "no template content is logged: {logs}");
    }

    #[tokio::test]
    async fn each_kafka_stream_whose_settings_are_now_refused_is_named_at_startup() {
        let with_configuration = |name: &str, integration_type: &str, configuration: Value| {
            let mut integration = integration(name, integration_type, json!({}));
            integration.configuration = configuration;
            integration
        };
        let integrations = vec![
            with_configuration(
                "tls-key",
                "stream",
                json!({ "platform": "kafka", "topic": "t", "ssl_verify": "no-such-value" }),
            ),
            with_configuration(
                "legacy-sasl-without-password",
                "stream",
                json!({ "topic": "t", "auth_type": "sasl", "sasl_username": "kafka-user-value" }),
            ),
            with_configuration(
                "plain-kafka",
                "stream",
                json!({ "platform": "kafka", "topic": "t", "security_protocol": "ssl" }),
            ),
            with_configuration(
                "kinesis",
                "stream",
                json!({ "platform": "kinesis", "stream_name": "s", "tls_mode": "x" }),
            ),
            with_configuration("webhook", "webhook", json!({ "url": "https://example.com", "verify_ssl": false })),
        ];

        let (logs, ()) = crate::observability::log_capture::capture_logs(async {
            warn_of_refused_kafka_settings(&integrations);
        })
        .await;

        let warnings: Vec<&str> = logs
            .lines()
            .filter(|line| line.contains("WARN"))
            .collect();
        let warned: Vec<&str> = integrations
            .iter()
            .filter(|integration| {
                warnings
                    .iter()
                    .any(|line| line.contains(&integration.id) && line.contains(&integration.name))
            })
            .map(|integration| integration.name.as_str())
            .collect();
        assert_eq!(warned, ["tls-key", "legacy-sasl-without-password"], "{logs}");
        assert_eq!(warnings.len(), 2, "one warning per integration: {logs}");
        assert!(
            warnings
                .iter()
                .any(|line| line.contains("sasl_password_secret_id")),
            "the reason is named: {logs}"
        );
        assert!(
            !logs.contains("no-such-value") && !logs.contains("kafka-user-value"),
            "no setting value is logged: {logs}"
        );
    }
}
