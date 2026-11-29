use anyhow::{Context, Result};
use async_trait::async_trait;
use serde_json::Value;
use std::collections::HashMap;
use tracing::{debug, info};

use super::IntegrationPublisher;
use crate::integrations::runtime_variables::substitute_variables_in_json;
use crate::integrations::stream_publishers::PUBLISHER_REGISTRY as STREAM_PUBLISHER_REGISTRY;
use crate::storage::Integration;

pub struct StreamPublisher;

#[async_trait]
impl IntegrationPublisher for StreamPublisher {
    fn name(&self) -> &str {
        "stream"
    }

    fn supported_features(&self) -> Vec<&str> {
        vec!["kafka", "kinesis", "pulsar", "redis", "templates", "variables"]
    }

    fn required_config_fields(&self) -> Vec<&str> {
        vec!["platform", "topic"]
    }

    fn validate_config(
        &self,
        config: &Value,
    ) -> Result<()> {
        let platform = config
            .get("platform")
            .and_then(|v| v.as_str())
            .unwrap_or("kafka");

        config
            .get("topic")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow::anyhow!("Missing topic in stream configuration"))?;

        // Validate platform is supported
        STREAM_PUBLISHER_REGISTRY
            .get(platform)
            .ok_or_else(|| anyhow::anyhow!("Unsupported streaming platform: {}", platform))?;

        Ok(())
    }

    async fn publish(
        &self,
        integration: &Integration,
        subject: &str,
        message: &str,
        variables: &HashMap<String, String>,
    ) -> Result<()> {
        info!("Triggering stream integration: {}", integration.name);

        // Get streaming platform configuration
        let config = &integration.configuration;

        let platform = config
            .get("platform")
            .and_then(|v| v.as_str())
            .unwrap_or("kafka");

        let topic = config
            .get("topic")
            .and_then(|v| v.as_str())
            .context("Stream topic/stream name is required")?;

        let event_payload = super::delivery_body(integration, subject, message, variables);

        debug!("Stream event payload: {:?}", event_payload);

        // Get the stream publisher from the registry
        let publisher = STREAM_PUBLISHER_REGISTRY
            .get(platform)
            .ok_or_else(|| anyhow::anyhow!("Unsupported streaming platform: {}", platform))?;

        // Use the publisher to send the event
        publisher
            .publish(topic, &event_payload, config, &integration.id)
            .await
    }

    async fn test(
        &self,
        config: &Value,
        content: &Value,
        variables: &HashMap<String, String>,
    ) -> Result<String> {
        let platform = config
            .get("platform")
            .and_then(|v| v.as_str())
            .unwrap_or("kafka");

        let topic = config
            .get("topic")
            .and_then(|v| v.as_str())
            .context("Stream topic/stream name is required")?;

        // Build test event
        let event = if !content.is_null() && content.is_object() {
            substitute_variables_in_json(content, None, variables)
        } else {
            serde_json::json!({
                "test": true,
                "message": "This is a test stream event",
                "timestamp": chrono::Utc::now().to_rfc3339(),
            })
        };

        // Get the stream publisher from the registry
        let publisher = STREAM_PUBLISHER_REGISTRY
            .get(platform)
            .ok_or_else(|| anyhow::anyhow!("Unsupported streaming platform: {}", platform))?;

        // Use the publisher to test the connection
        publisher
            .test_connection(topic, &event, config)
            .await
    }

    async fn publish_batch(
        &self,
        integration: &Integration,
        items: Vec<(&str, &str, &HashMap<String, String>)>,
    ) -> Result<Vec<Result<()>>> {
        info!("Triggering stream batch integration: {} with {} items", integration.name, items.len());

        let config = &integration.configuration;

        let platform = config
            .get("platform")
            .and_then(|v| v.as_str())
            .unwrap_or("kafka");

        let topic = config
            .get("topic")
            .and_then(|v| v.as_str())
            .context("Stream topic/stream name is required")?;

        // Get the stream publisher from the registry
        let publisher = STREAM_PUBLISHER_REGISTRY
            .get(platform)
            .ok_or_else(|| anyhow::anyhow!("Unsupported streaming platform: {}", platform))?;

        let events = batch_bodies(integration, &items);

        debug!("Stream batch contains {} events", events.len());

        // Use the native batch API if available
        if let Ok(results) = publisher
            .publish_batch(topic, &events, config, &integration.id)
            .await
        {
            Ok(results)
        } else {
            // Fallback to sequential publishing if batch not supported
            let mut results = Vec::new();
            for event in events {
                let result = publisher
                    .publish(topic, &event, config, &integration.id)
                    .await;
                results.push(result);
            }
            Ok(results)
        }
    }
}

/// The bodies of a batch, each item's in the form one delivery of it sends.
fn batch_bodies(
    integration: &Integration,
    items: &[(&str, &str, &HashMap<String, String>)],
) -> Vec<Value> {
    items
        .iter()
        .map(|(subject, message, variables)| super::delivery_body(integration, subject, message, variables))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::integrations::event_stamp::EventStamp;

    #[test]
    fn each_item_of_a_stream_batch_carries_its_own_events_stamp() {
        let integration = Integration::new(
            "events".to_string(),
            String::new(),
            "stream".to_string(),
            serde_json::json!({ "platform": "kafka", "topic": "events" }),
            serde_json::json!({ "event_type": "${EVENT_TYPE}", "timestamp": "${TIMESTAMP}" }),
            "active".to_string(),
            None,
        );
        let stamps = [
            EventStamp::at("2026-11-24T09:00:00+00:00".to_string()),
            EventStamp::at("2026-11-24T09:00:01+00:00".to_string()),
        ];
        let values: Vec<HashMap<String, String>> = stamps
            .iter()
            .zip(["pipe.error", "pipe.executed"])
            .map(|(stamp, event_type)| {
                let mut values = HashMap::from([("EVENT_TYPE".to_string(), event_type.to_string())]);
                stamp.insert_into(&mut values);
                values
            })
            .collect();
        let items: Vec<(&str, &str, &HashMap<String, String>)> = values
            .iter()
            .map(|values| ("subject", "message", values))
            .collect();

        let bodies = batch_bodies(&integration, &items);

        assert_eq!(
            bodies,
            [
                serde_json::json!({
                    "event_type": "pipe.error",
                    "event_id": stamps[0].event_id,
                    "occurred_at": stamps[0].occurred_at,
                }),
                serde_json::json!({
                    "event_type": "pipe.executed",
                    "event_id": stamps[1].event_id,
                    "occurred_at": stamps[1].occurred_at,
                }),
            ]
        );
    }
}
