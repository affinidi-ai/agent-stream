use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;
use tokio::task::JoinError;
use tokio_retry::strategy::{ExponentialBackoff, jitter};
use tracing::{debug, error, instrument, warn};

use super::cache::get_cached_integration;
use super::delivery::{Failure, Outcome, Undelivered, failure_of, record};
use super::errors::{IntegrationError, Result};
use super::publishers::{INTEGRATION_REGISTRY, IntegrationPublisher};
use crate::storage::{Integration, IntegrationStorage, get_integration_storage};

/// Trigger a integration by ID with the given event data and optional template variables
#[allow(dead_code)]
pub async fn trigger_integration(
    integration_id: &str,
    subject: &str,
    message: &str,
) -> Result<()> {
    trigger_integration_with_variables(integration_id, subject, message, &std::collections::HashMap::new()).await
}

/// Trigger a integration by ID with template variable substitution.
///
/// Refuses governance audit integrations: they receive only the records the
/// VP Audit Log dispatcher forwards, so an event trigger or a connection
/// point cannot push its own, possibly caller-supplied, values into the
/// audit stream.
#[instrument(skip(variables), fields(integration_id = %integration_id))]
pub async fn trigger_integration_with_variables(
    integration_id: &str,
    subject: &str,
    message: &str,
    variables: &std::collections::HashMap<String, String>,
) -> Result<()> {
    counting_skips(integration_id, variables, async {
        let integration = load_integration(integration_id).await?;
        trigger_loaded_integration(&integration, subject, message, variables).await
    })
    .await
}

/// `trigger`'s result, its event counted as skipped for `integration_id` when
/// the integration is inactive, missing, of an unknown type or the store is
/// not available.
async fn counting_skips(
    integration_id: &str,
    variables: &std::collections::HashMap<String, String>,
    trigger: impl std::future::Future<Output = Result<()>>,
) -> Result<()> {
    let triggered = trigger.await;
    if let Err(error) = &triggered {
        let event_type = variables
            .get("EVENT_TYPE")
            .map_or("", String::as_str);
        super::delivery::record_skip(event_type, integration_id, error);
    }
    triggered
}

/// [`trigger_integration_with_variables`] for an integration already loaded.
pub(crate) async fn trigger_loaded_integration(
    integration: &Integration,
    subject: &str,
    message: &str,
    variables: &std::collections::HashMap<String, String>,
) -> Result<()> {
    refuse_audit_integration(integration)?;
    publish_integration_with_variables(integration, subject, message, variables).await
}

fn refuse_audit_integration(integration: &Integration) -> Result<()> {
    if super::audit_integration_triggers::is_audit_integration(integration) {
        return Err(IntegrationError::AuditOnly(integration.id.clone()));
    }
    Ok(())
}

/// Trigger any integration by ID, governance audit ones included. Only for
/// callers that already required `audit.view` for an audit integration, such
/// as the manual trigger endpoints.
#[instrument(skip(variables), fields(integration_id = %integration_id))]
pub async fn trigger_authorized_integration(
    integration_id: &str,
    subject: &str,
    message: &str,
    variables: &std::collections::HashMap<String, String>,
) -> Result<()> {
    counting_skips(integration_id, variables, async {
        let integration = load_integration(integration_id).await?;
        publish_integration_with_variables(&integration, subject, message, variables).await
    })
    .await
}

/// Load an integration (cache first, then storage) without publishing to it.
pub(crate) async fn load_integration(integration_id: &str) -> Result<Integration> {
    load_integration_for_trigger(integration_id, get_integration_storage()).await
}

/// Publish to an already-loaded integration (inactive integrations are refused).
pub(crate) async fn publish_to_integration(
    integration: &Integration,
    subject: &str,
    message: &str,
    variables: &std::collections::HashMap<String, String>,
) -> Result<()> {
    publish_integration_with_variables(integration, subject, message, variables).await
}

async fn load_integration_for_trigger(
    integration_id: &str,
    storage: Option<Arc<IntegrationStorage>>,
) -> Result<Integration> {
    match get_cached_integration(integration_id).await {
        Ok(cached) => Ok((*cached).clone()),
        Err(cache_error) => {
            debug!(integration_id = %integration_id, error = %cache_error, "Integration cache lookup failed; falling back to storage");
            let storage = storage.ok_or_else(|| {
                warn!(integration_id = %integration_id, "Integration storage unavailable; skipping integration trigger");
                IntegrationError::StorageError("Integration storage not initialized".to_string())
            })?;

            storage
                .load(integration_id)
                .await
                .map_err(|e| {
                    let message = e.to_string();
                    if message.contains("Integration not found") {
                        IntegrationError::NotFound(integration_id.to_string())
                    } else {
                        IntegrationError::StorageError(message)
                    }
                })
        }
    }
}

async fn publish_integration_with_variables(
    integration: &Integration,
    subject: &str,
    message: &str,
    variables: &std::collections::HashMap<String, String>,
) -> Result<()> {
    let integration_id = integration.id.as_str();

    debug!(
        integration_id = %integration_id,
        integration_type = %integration.integration_type,
        integration_name = %integration.name,
        "Publishing event to integration"
    );

    if integration.status != "active" {
        return Err(IntegrationError::Inactive(integration.id.clone(), integration.status.clone()));
    }

    let publisher = INTEGRATION_REGISTRY
        .get(&integration.integration_type)
        .ok_or_else(|| {
            IntegrationError::UnknownType(
                integration
                    .integration_type
                    .clone(),
            )
        })?;

    publish_with(publisher, integration, subject, message, variables).await
}

/// The waits before each retry, before jitter: one second, then the 16 second
/// cap for every later one, five retries in all.
fn retry_backoff() -> std::iter::Take<ExponentialBackoff> {
    ExponentialBackoff::from_millis(1000)
        .max_delay(Duration::from_secs(16))
        .take(5)
}

/// The longest one delivery takes, attempts and waits included.
const DELIVERY_DEADLINE: Duration = Duration::from_secs(120);

/// The wait before the next attempt: the jittered backoff, or the wait the
/// destination asked for when that is longer. [`deliver`] does not start a
/// wait that would end past [`DELIVERY_DEADLINE`].
fn retry_wait(
    backoff: Duration,
    retry_after: Option<Duration>,
) -> Duration {
    retry_after.map_or(backoff, |asked| backoff.max(asked))
}

/// Deliver to `integration` through `publisher`, retrying as
/// [`retry_backoff`] allows.
async fn publish_with(
    publisher: Arc<dyn IntegrationPublisher>,
    integration: &Integration,
    subject: &str,
    message: &str,
    variables: &std::collections::HashMap<String, String>,
) -> Result<()> {
    let start = Instant::now();
    let integration_id = integration.id.as_str();

    let delivered = deliver(publisher.as_ref(), integration, subject, message, variables).await;
    let event_type = variables
        .get("EVENT_TYPE")
        .map_or("", String::as_str);
    record(
        event_type,
        integration_id,
        match &delivered {
            Ok(()) => Outcome::Delivered,
            Err((reason, _)) => Outcome::Failed(*reason),
        },
    );
    if let Err((reason, e)) = delivered {
        error!(
            integration_id = %integration_id,
            integration_type = %integration.integration_type,
            integration_name = %integration.name,
            duration_ms = start.elapsed().as_millis(),
            reason = ?reason,
            error = %e,
            "Integration publisher failed"
        );
        return Err(IntegrationError::PublisherError(e));
    }

    tracing::info!(
        integration_id = %integration_id,
        integration_type = %integration.integration_type,
        duration_ms = start.elapsed().as_millis(),
        status = "success",
        "Integration triggered successfully"
    );

    Ok(())
}

/// The one retry of every integration delivery. An attempt resolves the
/// integration's secrets and sends; a failure its publisher marked transient
/// is tried again after [`retry_wait`], any other failure ends the delivery.
/// The delivery stops at [`DELIVERY_DEADLINE`], cutting off an attempt still
/// running and skipping a wait that would end past it. Each retried attempt's
/// log line carries its number and failure class only.
async fn deliver(
    publisher: &dyn IntegrationPublisher,
    integration: &Integration,
    subject: &str,
    message: &str,
    variables: &std::collections::HashMap<String, String>,
) -> std::result::Result<(), (Undelivered, anyhow::Error)> {
    let deadline = tokio::time::Instant::now() + DELIVERY_DEADLINE;
    let past_deadline =
        || anyhow::anyhow!("the delivery stopped after its {} second deadline", DELIVERY_DEADLINE.as_secs());
    let mut waits = retry_backoff().map(jitter);
    let mut attempt: u32 = 1;
    loop {
        let attempted =
            tokio::time::timeout_at(deadline, attempt_delivery(publisher, integration, subject, message, variables))
                .await;
        let error = match attempted {
            Ok(Ok(())) => return Ok(()),
            Ok(Err(error)) => error,
            Err(_) => return Err((Undelivered::DeadlineExceeded, past_deadline())),
        };
        let Failure::Transient { retry_after } = failure_of(&error) else {
            return Err((Undelivered::NotRetryable, error));
        };
        let Some(backoff) = waits.next() else {
            return Err((Undelivered::RetriesExhausted, error));
        };
        let wait = retry_wait(backoff, retry_after);
        if tokio::time::Instant::now()
            .checked_add(wait)
            .is_none_or(|resumes| resumes >= deadline)
        {
            return Err((Undelivered::DeadlineExceeded, error));
        }
        warn!(
            integration_id = %integration.id,
            integration_type = %integration.integration_type,
            attempt,
            failure = "transient",
            wait_ms = u64::try_from(wait.as_millis()).unwrap_or(u64::MAX),
            "Integration delivery attempt failed; retrying"
        );
        tokio::time::sleep(wait).await;
        attempt += 1;
    }
}

async fn attempt_delivery(
    publisher: &dyn IntegrationPublisher,
    integration: &Integration,
    subject: &str,
    message: &str,
    variables: &std::collections::HashMap<String, String>,
) -> anyhow::Result<()> {
    let integration = crate::storage::integration_credentials::with_resolved_secrets(integration).await?;
    publisher
        .publish(&integration, subject, message, variables)
        .await
}

/// Trigger multiple integrations by their IDs (executed in parallel), as one
/// event with one `EVENT_ID` and `OCCURRED_AT`. The caller must already have
/// authorised each ID, audit integrations included.
#[instrument(skip(integration_ids))]
pub async fn trigger_integrations(
    integration_ids: &[String],
    subject: &str,
    message: &str,
) -> anyhow::Result<Vec<(String, Result<()>)>> {
    use futures::future::join_all;

    let subject = subject.to_string();
    let message = message.to_string();

    // Execute all integrations in parallel
    let tasks: Vec<_> = manual_trigger_values(integration_ids)
        .into_iter()
        .map(|(id, variables)| {
            let subject = subject.clone();
            let message = message.clone();

            tokio::spawn(async move {
                let result = trigger_authorized_integration(&id, &subject, &message, &variables).await;
                (id, result)
            })
        })
        .collect();

    // Wait for all tasks to complete
    let results = join_all(tasks).await;

    Ok(results
        .into_iter()
        .map(|r| r.unwrap_or_else(join_error_result))
        .collect())
}

/// The values one manual trigger hands each of `integration_ids`: one event,
/// so every integration gets the same `EVENT_ID` and `OCCURRED_AT`.
fn manual_trigger_values(integration_ids: &[String]) -> Vec<(String, std::collections::HashMap<String, String>)> {
    let variables = super::event_stamp::stamped(std::collections::HashMap::new());
    integration_ids
        .iter()
        .map(|id| (id.clone(), variables.clone()))
        .collect()
}

fn join_error_result(join_error: JoinError) -> (String, Result<()>) {
    let reason = if join_error.is_panic() {
        "panic"
    } else if join_error.is_cancelled() {
        "cancelled"
    } else {
        "join_error"
    };
    error!(reason, error = %join_error, "Integration task failed");
    ("unknown".to_string(), Err(IntegrationError::TaskJoinError(format!("{reason}: {join_error}"))))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn event_triggers_refuse_audit_integrations_only() {
        let integration = |category: Option<&str>| {
            Integration::new(
                "i".to_string(),
                String::new(),
                "webhook".to_string(),
                serde_json::json!({}),
                serde_json::json!({}),
                "active".to_string(),
                category.map(str::to_string),
            )
        };
        let audit = integration(Some("audit"));
        assert!(matches!(refuse_audit_integration(&audit), Err(IntegrationError::AuditOnly(id)) if id == audit.id));
        for category in [None, Some("general"), Some("pipe")] {
            assert!(refuse_audit_integration(&integration(category)).is_ok());
        }
    }

    fn active_integration(
        integration_type: &str,
        configuration: serde_json::Value,
        content: serde_json::Value,
    ) -> Integration {
        Integration::new(
            "test integration".to_string(),
            "test".to_string(),
            integration_type.to_string(),
            configuration,
            content,
            "active".to_string(),
            Some("general".to_string()),
        )
    }

    type Answer = Box<dyn Fn(usize) -> anyhow::Result<()> + Send + Sync>;

    /// A publisher that answers attempt `n` (from 1) with `answer(n)`, and
    /// records when each attempt started and the values it was given.
    struct Scripted {
        answer: Answer,
        takes: Duration,
        attempts: std::sync::Mutex<Vec<tokio::time::Instant>>,
        given: std::sync::Mutex<Vec<HashMap<String, String>>>,
    }

    impl Scripted {
        fn new(answer: impl Fn(usize) -> anyhow::Result<()> + Send + Sync + 'static) -> Arc<Self> {
            Self::taking(Duration::ZERO, answer)
        }

        /// Each attempt takes `takes` before it answers.
        fn taking(
            takes: Duration,
            answer: impl Fn(usize) -> anyhow::Result<()> + Send + Sync + 'static,
        ) -> Arc<Self> {
            Arc::new(Self {
                answer: Box::new(answer),
                takes,
                attempts: std::sync::Mutex::new(Vec::new()),
                given: std::sync::Mutex::new(Vec::new()),
            })
        }

        /// Answers each attempt with the next of `answers`, then delivers.
        fn in_order(answers: Vec<anyhow::Result<()>>) -> Arc<Self> {
            let answers = std::sync::Mutex::new(std::collections::VecDeque::from(answers));
            Self::new(move |_| {
                answers
                    .lock()
                    .unwrap()
                    .pop_front()
                    .unwrap_or(Ok(()))
            })
        }

        fn attempts(&self) -> Vec<tokio::time::Instant> {
            self.attempts
                .lock()
                .unwrap()
                .clone()
        }
    }

    #[async_trait::async_trait]
    impl IntegrationPublisher for Scripted {
        fn name(&self) -> &str {
            "scripted"
        }

        async fn publish(
            &self,
            _integration: &Integration,
            _subject: &str,
            _message: &str,
            variables: &HashMap<String, String>,
        ) -> anyhow::Result<()> {
            self.given
                .lock()
                .unwrap()
                .push(variables.clone());
            let attempt = {
                let mut attempts = self.attempts.lock().unwrap();
                attempts.push(tokio::time::Instant::now());
                attempts.len()
            };
            tokio::time::sleep(self.takes).await;
            (self.answer)(attempt)
        }

        async fn test(
            &self,
            _config: &serde_json::Value,
            _content: &serde_json::Value,
            _variables: &HashMap<String, String>,
        ) -> anyhow::Result<String> {
            Ok(String::new())
        }
    }

    async fn publish_through(
        publisher: &Arc<Scripted>,
        integration: &Integration,
    ) -> Result<()> {
        publish_with(publisher.clone(), integration, "subject", "message", &HashMap::new()).await
    }

    #[test]
    fn one_manual_trigger_gives_every_integration_the_same_event_id_and_time() {
        let ids = ["hook-a", "stream-b", "hook-a"].map(str::to_string);

        let handed = manual_trigger_values(&ids);

        let handed_ids: Vec<&str> = handed
            .iter()
            .map(|(id, _)| id.as_str())
            .collect();
        assert_eq!(handed_ids, ids);
        let (_, first) = &handed[0];
        assert!(uuid::Uuid::parse_str(&first["EVENT_ID"]).is_ok(), "{first:?}");
        assert!(chrono::DateTime::parse_from_rfc3339(&first["OCCURRED_AT"]).is_ok(), "{first:?}");
        for (id, values) in &handed {
            assert_eq!(values, first, "{id}");
        }
    }

    #[test]
    fn retry_policy_backs_off_from_one_second_to_sixteen() {
        let seconds: Vec<u64> = retry_backoff()
            .map(|wait| wait.as_secs())
            .collect();
        assert_eq!(seconds, [1, 16, 16, 16, 16], "the waits before jitter");
    }

    #[tokio::test(start_paused = true)]
    async fn retry_stops_after_five_retries() {
        let publisher =
            Scripted::new(|_| Err(crate::integrations::delivery::transient(anyhow::anyhow!("operation timed out"))));
        let integration = active_integration("webhook", serde_json::json!({}), serde_json::Value::Null);

        let started = tokio::time::Instant::now();
        let delivered = publish_through(&publisher, &integration).await;

        assert!(delivered.is_err(), "a delivery that always fails is reported as failed");
        assert_eq!(publisher.attempts().len(), 6, "one attempt and five retries");
        assert!(started.elapsed() <= Duration::from_secs(65), "the waits add up to at most 1 + 4 x 16 seconds");
    }

    /// The error a webhook delivery fails with when its destination answers
    /// `status`, read by the webhook's own code from an answer built in memory.
    async fn webhook_answer(
        status: u16,
        retry_after: Option<&str>,
    ) -> anyhow::Error {
        crate::integrations::publishers::refusal(
            "Webhook",
            crate::integrations::publishers::test_answer(status, retry_after),
        )
        .await
    }

    fn webhook() -> Integration {
        active_integration(
            "webhook",
            serde_json::json!({ "url": "https://hooks.example.com/in" }),
            serde_json::Value::Null,
        )
    }

    #[tokio::test(start_paused = true)]
    async fn a_503_from_a_webhook_is_retried() {
        let publisher =
            Scripted::in_order(vec![Err(webhook_answer(503, None).await), Err(webhook_answer(503, None).await)]);

        let delivered = publish_through(&publisher, &webhook()).await;

        assert_eq!(publisher.attempts().len(), 3, "two 503 answers, then the delivery");
        assert!(delivered.is_ok(), "{delivered:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_429_is_retried_after_its_retry_after() {
        let publisher = Scripted::in_order(vec![Err(webhook_answer(429, Some("60")).await)]);

        let delivered = publish_through(&publisher, &webhook()).await;

        let attempts = publisher.attempts();
        assert_eq!(attempts.len(), 2, "a 429, then the delivery");
        let waited = attempts[1] - attempts[0];
        assert_eq!(waited, Duration::from_secs(60), "the wait for a Retry-After of 60 seconds");
        assert!(delivered.is_ok(), "{delivered:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_retry_after_past_the_deadline_ends_the_delivery_at_once() {
        for value in ["200", "86400", "18446744073709551615"] {
            let publisher = Scripted::in_order(vec![Err(webhook_answer(503, Some(value)).await)]);

            let started = tokio::time::Instant::now();
            let reason = deliver(publisher.as_ref(), &webhook(), "subject", "message", &HashMap::new())
                .await
                .err()
                .map(|(reason, _)| reason);

            assert_eq!(reason, Some(Undelivered::DeadlineExceeded), "Retry-After {value:?}");
            assert_eq!(publisher.attempts().len(), 1, "Retry-After {value:?}: the 503 only");
            assert_eq!(started.elapsed(), Duration::ZERO, "Retry-After {value:?}: the delivery waited");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_huge_or_malformed_retry_after_cannot_stall_a_delivery() {
        for value in ["99999999999999999999999", "soon", "-5", "1.5", "Wed, 21 Oct 2015 07:28:00 GMT"] {
            let publisher = Scripted::in_order(vec![Err(webhook_answer(503, Some(value)).await)]);

            let delivered = publish_through(&publisher, &webhook()).await;

            let attempts = publisher.attempts();
            assert_eq!(attempts.len(), 2, "Retry-After {value:?}: a 503, then the delivery");
            let waited = attempts[1] - attempts[0];
            assert!(waited <= Duration::from_secs(16), "Retry-After {value:?}: waited {waited:?}");
            assert!(delivered.is_ok(), "Retry-After {value:?}: {delivered:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn delivery_stops_after_its_total_deadline() {
        let timed_out =
            || -> anyhow::Result<()> { Err(crate::integrations::delivery::transient(anyhow::anyhow!("timed out"))) };
        for (takes, attempts) in [(Duration::from_secs(3_600), 1), (Duration::from_secs(50), 3)] {
            let publisher = Scripted::taking(takes, move |_| timed_out());

            let started = tokio::time::Instant::now();
            let reason = deliver(publisher.as_ref(), &webhook(), "subject", "message", &HashMap::new())
                .await
                .err()
                .map(|(reason, _)| reason);

            assert_eq!(reason, Some(Undelivered::DeadlineExceeded), "attempts taking {takes:?}");
            assert!(started.elapsed() <= DELIVERY_DEADLINE, "attempts taking {takes:?} ran {:?}", started.elapsed());
            assert_eq!(publisher.attempts().len(), attempts, "attempts taking {takes:?}");
        }
    }

    /// The webhook publisher sends through a client whose resolver refuses a
    /// blocked address when it connects; the URL check before it has its own
    /// lookup. Each case reads how many lookups the delivery made.
    #[tokio::test(start_paused = true)]
    async fn a_destination_refused_when_it_connects_is_tried_once() {
        use std::net::IpAddr;
        let upstream = crate::pipes::test_upstreams::CaptureUpstream::answering("ok").await;
        let webhook_on = |host: &str| {
            active_integration(
                "webhook",
                serde_json::json!({ "url": upstream.url.replace("127.0.0.1", host) }),
                serde_json::Value::Null,
            )
        };
        let public = IpAddr::from([93, 184, 215, 14]);
        let loopback = IpAddr::from([127, 0, 0, 1]);
        let rebinds = crate::url_validation::test_dns::rebind_to_loopback("hooks.rebind.test");
        let alternates = crate::url_validation::test_dns::answer("hooks.alternate.test", &[public, loopback].repeat(6));

        let mut seen = Vec::new();
        for (dns, host) in [(&rebinds, "hooks.rebind.test"), (&alternates, "hooks.alternate.test")] {
            let reason = deliver(
                &crate::integrations::publishers::WebhookPublisher,
                &webhook_on(host),
                "subject",
                "message",
                &HashMap::new(),
            )
            .await
            .err()
            .map(|(reason, _)| reason);
            seen.push((dns.lookups(), reason));
        }

        assert_eq!(
            seen,
            [(2, Some(Undelivered::NotRetryable)); 2],
            "a host that rebinds to loopback, then one that alternates: one URL check and one refused connect each"
        );
        assert_eq!(upstream.requests(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_delivered_pipe_event_is_counted() {
        use crate::metrics::backends::prometheus::INTEGRATION_EVENTS;
        let count = |event_type: &str, integration: &Integration, result: &str, reason: &str| {
            INTEGRATION_EVENTS
                .with_label_values(&[event_type, &integration.id, result, reason])
                .get()
        };
        let executed = HashMap::from([("EVENT_TYPE".to_string(), "pipe.executed".to_string())]);
        let gateway = HashMap::from([("EVENT_TYPE".to_string(), "gateway.created".to_string())]);
        let (delivered_to, refused_by, outside_the_list) = (webhook(), webhook(), webhook());

        let delivered = publish_with(Scripted::new(|_| Ok(())), &delivered_to, "subject", "message", &executed).await;
        let refused = publish_with(
            Scripted::in_order(vec![Err(webhook_answer(401, None).await)]),
            &refused_by,
            "subject",
            "message",
            &executed,
        )
        .await;
        let other = publish_with(Scripted::new(|_| Ok(())), &outside_the_list, "subject", "message", &gateway).await;

        assert_eq!(
            [
                count("pipe.executed", &delivered_to, "delivered", ""),
                count("pipe.executed", &refused_by, "failed", "not_retryable"),
                count("other", &outside_the_list, "delivered", ""),
            ],
            [1, 1, 1]
        );
        assert!(delivered.is_ok() && refused.is_err() && other.is_ok());
    }

    #[tokio::test]
    async fn an_event_skipped_outside_a_surface_mapping_is_counted() {
        use crate::metrics::backends::prometheus::INTEGRATION_EVENTS;
        let count = |integration_id: &str, result: &str, reason: &str| {
            INTEGRATION_EVENTS
                .with_label_values(&["governance.record", integration_id, result, reason])
                .get()
        };
        let values = HashMap::from([("EVENT_TYPE".to_string(), "governance.record".to_string())]);
        let (inactive, refused, never_saved) = ("skip-count-inactive", "skip-count-refused", "skip-count-never-saved");

        let skipped = counting_skips(inactive, &values, async {
            Err(IntegrationError::Inactive(inactive.to_string(), "inactive".to_string()))
        })
        .await;
        let failed =
            counting_skips(refused, &values, async { Err(IntegrationError::PublisherError(anyhow::anyhow!("401"))) })
                .await;
        let missing = trigger_integration_with_variables(never_saved, "subject", "message", &values).await;

        assert_eq!(
            [
                count(inactive, "skipped", "inactive"),
                count(refused, "skipped", "inactive"),
                count(never_saved, "skipped", "integration_not_found")
                    + count(never_saved, "skipped", "storage_unavailable"),
            ],
            [1, 0, 1],
            "an inactive integration, a refused delivery, then an integration that was never saved"
        );
        assert!(skipped.is_err() && failed.is_err() && missing.is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn a_retried_delivery_sends_the_event_id_and_time_of_its_first_attempt() {
        let values = crate::integrations::event_stamp::stamped(HashMap::from([(
            "EVENT_TYPE".to_string(),
            "governance.record".to_string(),
        )]));
        let publisher = Scripted::in_order(vec![Err(webhook_answer(503, None).await)]);

        let delivered = publish_with(publisher.clone(), &webhook(), "subject", "message", &values).await;

        assert!(delivered.is_ok(), "{delivered:?}");
        let given = publisher
            .given
            .lock()
            .unwrap()
            .clone();
        assert_eq!(given, [values.clone(), values], "a 503, then the delivery, with the same values");
    }

    #[tokio::test(start_paused = true)]
    async fn a_401_is_not_retried() {
        let publisher = Scripted::in_order(vec![Err(webhook_answer(401, Some("1")).await)]);

        let delivered = publish_through(&publisher, &webhook()).await;

        assert_eq!(publisher.attempts().len(), 1, "an authentication failure is tried once");
        assert!(delivered.is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn a_secret_that_cannot_be_resolved_is_not_retried() {
        let publisher = Scripted::in_order(vec![]);
        let integration = active_integration(
            "webhook",
            serde_json::json!({ "url": "https://hooks.example.com/in", "signing_secret_id": "missing-secret" }),
            serde_json::Value::Null,
        );

        let started = tokio::time::Instant::now();
        let delivered = publish_through(&publisher, &integration).await;

        assert!(delivered.is_err(), "a credential is never sent empty");
        assert_eq!(publisher.attempts().len(), 0, "nothing is sent without the secret");
        assert_eq!(started.elapsed(), Duration::ZERO, "no retry waits for a secret that cannot be resolved");
    }

    #[tokio::test]
    async fn missing_integration_storage_returns_typed_error() {
        let err = load_integration_for_trigger("missing-storage-test", None)
            .await
            .expect_err("missing storage must fail");
        assert!(matches!(err, IntegrationError::StorageError(_)));
        assert!(
            err.to_string()
                .contains("Integration storage not initialized")
        );
    }

    #[tokio::test]
    async fn malformed_publisher_config_returns_error_without_panic() {
        let integration = active_integration("webhook", serde_json::json!({}), serde_json::Value::Null);
        let err = publish_integration_with_variables(&integration, "subject", "message", &HashMap::new())
            .await
            .expect_err("malformed config must fail");
        assert!(matches!(err, IntegrationError::PublisherError(_)));
        assert!(
            err.to_string()
                .contains("Missing url")
        );
    }

    #[tokio::test]
    async fn missing_publisher_secret_returns_error_without_panic() {
        let integration =
            active_integration("langfuse", serde_json::json!({ "public_key": "pk_test" }), serde_json::Value::Null);
        let err = publish_integration_with_variables(&integration, "subject", "message", &HashMap::new())
            .await
            .expect_err("missing secret must fail");
        assert!(matches!(err, IntegrationError::PublisherError(_)));
        assert!(
            err.to_string()
                .contains("Missing secret_key")
        );
    }

    #[tokio::test]
    async fn publisher_failure_returns_error_without_panic() {
        let integration = active_integration(
            "webhook",
            serde_json::json!({ "url": "http://169.254.169.254/hook", "method": "POST" }),
            serde_json::json!({ "message": "redacted" }),
        );
        let err = publish_integration_with_variables(&integration, "subject", "message", &HashMap::new())
            .await
            .expect_err("publisher failure must fail deterministically");
        assert!(matches!(err, IntegrationError::PublisherError(_)));
        assert!(
            err.to_string()
                .contains("metadata")
                || err
                    .to_string()
                    .contains("link-local")
        );
    }
}
