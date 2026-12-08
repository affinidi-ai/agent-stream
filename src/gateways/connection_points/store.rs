//! Connection Point Store Trait

use anyhow::Result;
use async_trait::async_trait;

use super::types::GatewayConnectionPoint;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum InvitationConsumeError {
    #[error("connection point not found")]
    NotFound,
    #[error("connection point is not an active OOB invitation")]
    InvalidState,
    #[error("connection point invitation has expired")]
    Expired,
    #[error("message parent thread does not match the invitation")]
    ThreadMismatch,
    #[error("invalid invitation capability")]
    InvalidCapability,
    #[error("invitation capability has already been consumed")]
    AlreadyConsumed,
    #[error("failed to persist invitation consumption: {0}")]
    Storage(String),
}

impl InvitationConsumeError {
    /// Whether the acceptor is told the invitation can't be used: it is gone, disabled,
    /// expired or used. A wrong capability, thread or a storage failure stay unanswered.
    pub fn leaves_the_acceptor_to_ask_again(&self) -> bool {
        matches!(self, Self::NotFound | Self::InvalidState | Self::Expired | Self::AlreadyConsumed)
    }
}

/// What an acceptor is told when the invitation it redeemed can't be used any more.
pub const INVITATION_UNUSABLE_REASON: &str = "This invitation can't be used any more. Ask for a new one.";

/// Trait for storing and retrieving gateway connection points
#[async_trait]
pub trait ConnectionPointStore: Send + Sync {
    /// Create a new connection point
    async fn create(
        &self,
        connection_point: &GatewayConnectionPoint,
    ) -> Result<()>;

    /// Get a connection point by ID
    async fn get(
        &self,
        id: &str,
    ) -> Result<Option<GatewayConnectionPoint>>;

    /// List all connection points
    async fn list_all(&self) -> Result<Vec<GatewayConnectionPoint>>;

    /// List connection points for a specific gateway
    async fn list_by_gateway(
        &self,
        gateway_id: &str,
    ) -> Result<Vec<GatewayConnectionPoint>>;

    /// Update a connection point
    async fn update(
        &self,
        connection_point: &GatewayConnectionPoint,
    ) -> Result<()>;

    /// Delete a connection point
    async fn delete(
        &self,
        id: &str,
    ) -> Result<()>;

    /// Atomically validate and consume an OOB invitation capability before any
    /// gateway, key, notification, or integration side effects occur.
    async fn consume_invitation(
        &self,
        id: &str,
        parent_thread_id: &str,
        presented_capability: &str,
        now: chrono::DateTime<chrono::Utc>,
    ) -> std::result::Result<GatewayConnectionPoint, InvitationConsumeError>;

    /// Store the permanent connection point that the point `reserving_id` reserved, only
    /// while that point is still stored, and mark the reservation consumed: the stored
    /// permanent point owns the keys from then on. Deleting the reserving point removes the
    /// keys of a reservation never paired, so a pairing that completes as its point is
    /// deleted fails here instead of storing a point whose keys are gone. Implementations
    /// make the check and the writes atomic with respect to `delete` of `reserving_id`.
    async fn create_reserved(
        &self,
        connection_point: &GatewayConnectionPoint,
        reserving_id: &str,
    ) -> Result<()> {
        let Some(mut reserving) = self.get(reserving_id).await? else {
            anyhow::bail!("connection point {reserving_id} that reserved this permanent DID was deleted");
        };
        self.create(connection_point)
            .await?;
        if let Some(reserved) = reserving
            .reserved_permanent
            .as_mut()
        {
            reserved.consumed = true;
            self.update(&reserving)
                .await?;
        }
        Ok(())
    }

    /// Every connection point, as [`Self::list_all`], except that a record stored but
    /// unreadable (one that cannot be decrypted, say) is an error rather than left out.
    /// For callers that remove what no stored record names.
    async fn list_all_checked(&self) -> Result<Vec<GatewayConnectionPoint>> {
        self.list_all().await
    }

    /// Refresh any in-memory cache from disk.
    async fn refresh_from_disk(&self) -> Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::InvitationConsumeError;

    #[test]
    fn an_unusable_invitation_is_answered_but_a_wrong_capability_or_thread_is_not() {
        for answered in [
            InvitationConsumeError::NotFound,
            InvitationConsumeError::InvalidState,
            InvitationConsumeError::Expired,
            InvitationConsumeError::AlreadyConsumed,
        ] {
            assert!(answered.leaves_the_acceptor_to_ask_again(), "{answered}");
        }
        for silent in [
            InvitationConsumeError::InvalidCapability,
            InvitationConsumeError::ThreadMismatch,
            InvitationConsumeError::Storage("disk".to_string()),
        ] {
            assert!(!silent.leaves_the_acceptor_to_ask_again(), "{silent}");
        }
    }
}
