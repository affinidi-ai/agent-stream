//! How a failed delivery attempt is classified. A publisher marks a failure
//! that may succeed when it is tried again with [`transient`] or
//! [`transient_after`]; every other failure is permanent. The integration
//! retry reads the mark through [`failure_of`] and nothing else.

use std::fmt;
use std::time::Duration;

/// What a failed delivery attempt means for the next one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    /// May succeed when tried again; `retry_after` is the wait the
    /// destination asked for, if it named one.
    Transient { retry_after: Option<Duration> },
    /// Fails the same way however often it is tried.
    Permanent,
}

/// A failure marked transient. Shown and chained as the failure it marks.
#[derive(Debug)]
struct TransientFailure {
    retry_after: Option<Duration>,
    error: anyhow::Error,
}

impl fmt::Display for TransientFailure {
    fn fmt(
        &self,
        f: &mut fmt::Formatter<'_>,
    ) -> fmt::Result {
        fmt::Display::fmt(&self.error, f)
    }
}

impl std::error::Error for TransientFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.error.source()
    }
}

/// Mark `error` as a failure that may succeed when tried again.
pub fn transient(error: impl Into<anyhow::Error>) -> anyhow::Error {
    transient_after(error, None)
}

/// Mark `error` as a failure that may succeed when tried again, after the
/// wait the destination asked for.
pub fn transient_after(
    error: impl Into<anyhow::Error>,
    retry_after: Option<Duration>,
) -> anyhow::Error {
    anyhow::Error::new(TransientFailure {
        retry_after,
        error: error.into(),
    })
}

/// What `error` means for the next attempt: transient when a publisher marked
/// it so, anywhere in its chain; permanent otherwise.
pub fn failure_of(error: &anyhow::Error) -> Failure {
    error
        .chain()
        .find_map(|cause| cause.downcast_ref::<TransientFailure>())
        .map_or(Failure::Permanent, |transient| Failure::Transient {
            retry_after: transient.retry_after,
        })
}

/// Why a delivery that started did not arrive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Undelivered {
    /// The last attempt failed transiently and no retry was left.
    RetriesExhausted,
    /// An attempt failed permanently.
    NotRetryable,
    /// The delivery ran out of its total time, attempts and waits included.
    DeadlineExceeded,
}

/// Why an event was not delivered to a mapped integration before a delivery
/// started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Skipped {
    Inactive,
    IntegrationNotFound,
    StorageUnavailable,
    UnknownType,
}

impl Skipped {
    /// The skip `error` stands for, if it is one.
    pub fn of(error: &crate::integrations::errors::IntegrationError) -> Option<Self> {
        use crate::integrations::errors::IntegrationError;
        match error {
            IntegrationError::Inactive(..) => Some(Self::Inactive),
            IntegrationError::NotFound(_) => Some(Self::IntegrationNotFound),
            IntegrationError::StorageError(_) => Some(Self::StorageUnavailable),
            IntegrationError::UnknownType(_) => Some(Self::UnknownType),
            _ => None,
        }
    }
}

/// What became of one event for one integration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Delivered,
    Failed(Undelivered),
    Skipped(Skipped),
}

impl Outcome {
    fn result(self) -> &'static str {
        match self {
            Self::Delivered => "delivered",
            Self::Failed(_) => "failed",
            Self::Skipped(_) => "skipped",
        }
    }

    pub(crate) fn reason(self) -> &'static str {
        match self {
            Self::Delivered => "",
            Self::Failed(Undelivered::RetriesExhausted) => "retries_exhausted",
            Self::Failed(Undelivered::DeadlineExceeded) => "deadline_exceeded",
            Self::Failed(Undelivered::NotRetryable) => "not_retryable",
            Self::Skipped(Skipped::Inactive) => "inactive",
            Self::Skipped(Skipped::IntegrationNotFound) => "integration_not_found",
            Self::Skipped(Skipped::StorageUnavailable) => "storage_unavailable",
            Self::Skipped(Skipped::UnknownType) => "unknown_type",
        }
    }
}

/// The event types counted under their own name: the names an operator
/// selects in a Surface integration mapping, and `governance.record`.
pub const EVENT_TYPES: [&str; 13] = [
    "pipe.executed",
    "pipe.error",
    "governance.record",
    "pipe.budget.threshold_reached",
    "pipe.budget.exceeded",
    "pipe.usage_alert",
    "pipe.cost_spike",
    "drift.detected",
    "drift.resolved",
    "member.auto_provisioned",
    "pipe.created",
    "pipe.updated",
    "pipe.deleted",
];

/// `event_type` as the metric labels it: its own name when it is in
/// [`EVENT_TYPES`], `other` otherwise.
pub fn event_type_label(event_type: &str) -> &'static str {
    EVENT_TYPES
        .into_iter()
        .find(|listed| *listed == event_type)
        .unwrap_or("other")
}

/// Count `outcome` for one event and one integration. The only writer of
/// `agent_stream_integration_events_total`, so no label holds free text: the
/// event type comes from [`EVENT_TYPES`], the result and reason from
/// [`Outcome`], and the integration id is the operator's own.
pub fn record(
    event_type: &str,
    integration_id: &str,
    outcome: Outcome,
) {
    crate::metrics::backends::prometheus::track_integration_event(
        event_type_label(event_type),
        integration_id,
        outcome.result(),
        outcome.reason(),
    );
}

/// Count the event as skipped for `integration_id` when `error` stands for a
/// skip, and return that outcome.
pub fn record_skip(
    event_type: &str,
    integration_id: &str,
    error: &crate::integrations::errors::IntegrationError,
) -> Option<Outcome> {
    let outcome = Outcome::Skipped(Skipped::of(error)?);
    record(event_type, integration_id, outcome);
    Some(outcome)
}

/// Whether an I/O error in `error`'s chain says the connection could not be
/// made, was lost before an answer, or timed out.
pub fn is_connect_failure_or_timeout(error: &(dyn std::error::Error + 'static)) -> bool {
    let mut cause = Some(error);
    while let Some(current) = cause {
        if let Some(io) = current.downcast_ref::<std::io::Error>()
            && matches!(
                io.kind(),
                std::io::ErrorKind::ConnectionRefused
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::NotConnected
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::TimedOut
                    | std::io::ErrorKind::HostUnreachable
                    | std::io::ErrorKind::NetworkUnreachable
            )
        {
            return true;
        }
        cause = current.source();
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_listed_event_type_is_its_own_label_and_any_other_is_other() {
        for event_type in EVENT_TYPES {
            assert_eq!(event_type_label(event_type), event_type);
        }
        for unknown in
            ["", "other", "PIPE.EXECUTED", "pipe.executed ", "pipe.executed.retry", "gateway.created", "a\"b"]
        {
            assert_eq!(event_type_label(unknown), "other", "{unknown:?}");
        }
    }

    #[test]
    fn every_outcome_has_one_result_and_one_reason() {
        let outcomes = [
            (Outcome::Delivered, "delivered", ""),
            (Outcome::Failed(Undelivered::RetriesExhausted), "failed", "retries_exhausted"),
            (Outcome::Failed(Undelivered::DeadlineExceeded), "failed", "deadline_exceeded"),
            (Outcome::Failed(Undelivered::NotRetryable), "failed", "not_retryable"),
            (Outcome::Skipped(Skipped::Inactive), "skipped", "inactive"),
            (Outcome::Skipped(Skipped::IntegrationNotFound), "skipped", "integration_not_found"),
            (Outcome::Skipped(Skipped::StorageUnavailable), "skipped", "storage_unavailable"),
            (Outcome::Skipped(Skipped::UnknownType), "skipped", "unknown_type"),
        ];
        for (outcome, result, reason) in outcomes {
            assert_eq!((outcome.result(), outcome.reason()), (result, reason), "{outcome:?}");
        }
    }

    #[test]
    fn a_mark_is_found_under_further_context_and_an_unmarked_failure_is_permanent() {
        let marked = transient_after(anyhow::anyhow!("answered 503"), Some(Duration::from_secs(7)))
            .context("Failed to send webhook")
            .context("Integration delivery");

        assert_eq!(
            [failure_of(&marked), failure_of(&anyhow::anyhow!("answered 401").context("Failed to send webhook"))],
            [
                Failure::Transient {
                    retry_after: Some(Duration::from_secs(7))
                },
                Failure::Permanent
            ]
        );
    }

    #[test]
    fn a_refused_connection_is_a_connect_failure_and_a_permission_error_is_not() {
        let wrapped = |kind| anyhow::Error::new(std::io::Error::from(kind)).context("Failed to connect");

        assert_eq!(
            [
                is_connect_failure_or_timeout(wrapped(std::io::ErrorKind::ConnectionRefused).as_ref()),
                is_connect_failure_or_timeout(wrapped(std::io::ErrorKind::PermissionDenied).as_ref()),
            ],
            [true, false]
        );
    }
}
