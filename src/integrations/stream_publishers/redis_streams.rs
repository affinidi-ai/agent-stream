use anyhow::{Context, Result};
use async_trait::async_trait;
use serde_json::Value;
use tracing::info;

use super::StreamPublisher;
use crate::integrations::destinations::{self, DestinationError};

pub struct RedisPublisher;

/// The connection settings of `redis_url`, checked and pinned to the checked
/// address, for a test or a delivery alike.
async fn checked_connection(config: &Value) -> Result<redis::ConnectionInfo> {
    let redis_url = config
        .get("redis_url")
        .and_then(|v| v.as_str())
        .ok_or_else(|| DestinationError::Invalid("redis_url is required".to_string()))?;
    Ok(destinations::redis(redis_url).await?)
}

/// `error` from Redis, `what` naming the step: transient when the connection
/// could not be made (`connecting`), was lost (broken pipe, reset, end of
/// stream) or the command timed out; permanent otherwise. A lost connection
/// may have appended the entry already; the retry carries the same
/// `event_id`, so a consumer can drop the copy.
fn redis_failure(
    error: redis::RedisError,
    what: &'static str,
    connecting: bool,
) -> anyhow::Error {
    let transient = error.is_timeout() || error.is_connection_dropped() || (connecting && error.is_io_error());
    let error = anyhow::Error::new(error).context(what);
    if transient {
        crate::integrations::delivery::transient(error)
    } else {
        error
    }
}

#[async_trait]
impl StreamPublisher for RedisPublisher {
    async fn publish(
        &self,
        topic: &str,
        event: &Value,
        config: &Value,
        _integration_id: &str,
    ) -> Result<()> {
        let connection = checked_connection(config).await?;

        info!("Publishing to Redis Stream '{}' at '{}'", topic, connection.addr());

        use redis::AsyncCommands;

        let client = redis::Client::open(connection).context("Failed to create Redis client")?;

        let mut con = client
            .get_multiplexed_async_connection()
            .await
            .map_err(|e| redis_failure(e, "Failed to connect to Redis", true))?;

        // Convert event payload to Redis Stream items (field-value pairs)
        let event_json = serde_json::to_string(event).context("Failed to serialize event payload")?;

        // Use XADD to add entry to Redis Stream
        // Redis Streams store entries as field-value pairs, we'll use a single "data" field
        let _stream_id: String = con
            .xadd(topic, "*", &[("data", event_json.as_str())])
            .await
            .map_err(|e| redis_failure(e, "Failed to add event to Redis Stream", false))?;

        info!("Successfully published event to Redis Stream '{}'", topic);
        Ok(())
    }

    async fn test_connection(
        &self,
        topic: &str,
        event: &Value,
        config: &Value,
    ) -> Result<String> {
        let connection = checked_connection(config).await?;

        info!("Testing Redis Streams connection to: {}", connection.addr());

        use redis::AsyncCommands;

        let client = redis::Client::open(connection).context("Failed to create Redis client")?;

        let mut con = client
            .get_multiplexed_async_connection()
            .await
            .context("Failed to connect to Redis")?;

        let event_json = serde_json::to_string(event).context("Failed to serialize event")?;

        let _stream_id: String = con
            .xadd(topic, "*", &[("data", event_json.as_str())])
            .await
            .context("Failed to add test event to Redis Stream")?;

        info!("Test event sent to Redis Stream '{}' successfully", topic);
        Ok(format!("Test event sent to Redis Stream '{}' successfully", topic))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::integrations::delivery::{Failure, failure_of};
    use serde_json::json;

    #[tokio::test]
    async fn a_refused_redis_connection_is_transient_and_a_refused_destination_is_not() {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|listener| listener.local_addr())
            .expect("a free loopback port")
            .port();
        let _allowed = crate::url_validation::test_service_endpoints::allow(&[format!("http://127.0.0.1:{port}")]);
        let deliver = |redis_url: String| async move {
            RedisPublisher
                .publish("events", &json!({}), &json!({ "redis_url": redis_url }), "integration-1")
                .await
                .expect_err("nothing accepts the delivery")
        };

        let refused = deliver(format!("redis://127.0.0.1:{port}")).await;
        assert_eq!(failure_of(&refused), Failure::Transient { retry_after: None }, "{refused:#}");

        let internal = deliver("redis://169.254.169.254:6379".to_string()).await;
        assert_eq!(failure_of(&internal), Failure::Permanent, "{internal:#}");
    }

    #[test]
    fn a_connection_lost_while_adding_is_retried_and_another_io_error_is_not() {
        let adding = |kind: std::io::ErrorKind| {
            redis_failure(
                redis::RedisError::from(std::io::Error::from(kind)),
                "Failed to add event to Redis Stream",
                false,
            )
        };

        for kind in
            [std::io::ErrorKind::BrokenPipe, std::io::ErrorKind::ConnectionReset, std::io::ErrorKind::UnexpectedEof]
        {
            let lost = adding(kind);
            assert_eq!(failure_of(&lost), Failure::Transient { retry_after: None }, "{kind:?}: {lost:#}");
        }
        let denied = adding(std::io::ErrorKind::PermissionDenied);
        assert_eq!(failure_of(&denied), Failure::Permanent, "{denied:#}");
    }
}
