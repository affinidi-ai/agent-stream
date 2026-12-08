use crate::storage::filesystem::StorableEntity;
use serde::{Deserialize, Serialize};

/// DID method to use when generating connection point identities.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum ConnectionPointDidMethod {
    #[default]
    Web,
    #[cfg(feature = "didwebvh")]
    Webvh,
    Peer,
}

/// Integration configuration for a single integration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntegrationIntegration {
    /// ID of the integration to use
    pub integration_id: String,

    /// Template variable values for this integration
    /// Maps variable names (without $ prefix) to their runtime values
    /// Example: {"RECIPIENT": "user@example.com", "TIMESTAMP": "2024-01-15T10:30:00Z"}
    #[serde(default)]
    pub variables: serde_json::Value,
}

/// Type of connection point
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum ConnectionPointType {
    /// Created by user via UX
    User,
    /// Created automatically by system during gateway connection (inviter side)
    /// This is the permanent connection point after OOB handshake completes
    OobInviter,
    /// Created automatically by system for receiving from OOB acceptor (inviter side)
    /// This is auto-created when initiating an OOB connection
    OobResponder,
    /// Created automatically by system when accepting an OOB invitation (acceptor side)
    /// This is the listener endpoint for receiving messages from the inviter
    OobAcceptor,
    /// Legacy system type (for backward compatibility)
    #[serde(alias = "system")]
    System,
}

/// Represents a gateway connection point (Out-of-Band invitation)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewayConnectionPoint {
    /// Unique identifier for this connection point
    pub id: String,

    /// ID of the gateway this connection point belongs to
    pub gateway_id: String,

    /// ID of the mediator used for this OOB invitation
    pub mediator_id: String,

    /// Unique DID for this connection point (NOT the gateway DID)
    /// Each connection point gets its own DID to avoid duplicate WebSocket connections
    pub connection_point_did: String,

    /// Name/label for this connection point
    pub name: String,

    /// Description of the connection point purpose
    pub description: String,

    /// The OOB ID returned by the mediator
    pub oob_id: String,

    /// The Out-of-Band (OOB) invitation URL
    pub oob_url: String,

    /// The raw OOB invitation message (JSON) - ENCRYPTED
    #[serde(with = "crate::encryption::serde_encrypted::encrypted_json")]
    pub oob_message: serde_json::Value,

    /// Number of times this invitation has been used
    pub use_count: u32,

    /// Optional expiration date for the invitation
    pub expires_at: Option<chrono::DateTime<chrono::Utc>>,

    /// Timestamp when this connection point was created
    pub created_at: chrono::DateTime<chrono::Utc>,

    /// Timestamp when this connection point was last used
    pub last_used_at: Option<chrono::DateTime<chrono::Utc>>,

    /// Optional integration ID to reference a configured integration (deprecated - use integrations array instead)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub integration_id: Option<String>,

    /// Template variable values for integration configuration (deprecated - use integrations array instead)
    /// Maps variable names (without $ prefix) to their runtime values
    /// Example: {"RECIPIENT": "user@example.com", "TIMESTAMP": "2024-01-15T10:30:00Z"}
    #[serde(default)]
    pub integration_variables: serde_json::Value,

    /// List of integrations (email, Slack, etc.)
    /// Supports multiple integrations per connection point
    #[serde(default)]
    pub integrations: Vec<IntegrationIntegration>,

    /// Type of connection point (User or System)
    #[serde(default = "default_cp_type")]
    pub cp_type: ConnectionPointType,

    /// Secret required for accepting the OOB invitation - ENCRYPTED
    /// Only acceptors who know this secret can successfully connect
    #[serde(default, skip_serializing_if = "String::is_empty")]
    #[serde(with = "crate::encryption::serde_encrypted::string")]
    pub secret: String,

    /// List of channel config IDs that should be exposed when queried via this connection point
    /// If empty, all active channels are returned (default behavior)
    #[serde(default)]
    pub exposed_channels: Vec<String>,

    /// Whether this connection point is enabled
    /// Disabled connection points won't start WebSocket listeners
    #[serde(default = "default_enabled")]
    pub enabled: bool,

    /// DID method used for this connection point's identity
    #[serde(default)]
    pub did_method: ConnectionPointDidMethod,

    /// Runtime health + diagnostics for this connection point's DIDComm link
    /// (why it failed, when it was last healthy, when it will retry). Written by
    /// the listener supervision loop and surfaced verbatim by the API. `None`
    /// until the listener records its first state. Omitted from JSON when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_status: Option<crate::comm::connection_health::ConnectionRuntimeStatus>,

    /// Set while the connection point waits for its mediator to admit its DIDs.
    /// Such a point has no listener and, on the inviter side, no invitation yet.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub awaiting_mediator_access: bool,

    /// The permanent connection point minted ahead of the pairing, so its DID can
    /// be admitted on the mediator before the pairing needs it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reserved_permanent: Option<ReservedPermanent>,
}

/// A permanent connection point whose keys are on disk but whose record is stored
/// only when the pairing completes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReservedPermanent {
    pub cp_id: String,
    pub did: String,
    /// The mediator the permanent connection point is homed on.
    pub mediator_id: String,
    pub mediator_did: String,
    /// Set when the pairing stored the permanent connection point, which then owns
    /// the keys: deleting the reserving record no longer removes them.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub consumed: bool,
}

fn default_enabled() -> bool {
    true
}

fn default_cp_type() -> ConnectionPointType {
    ConnectionPointType::User
}

impl GatewayConnectionPoint {
    /// Whether this is the temporary connection point of the pending gateway
    /// `gateway_id`: the one a paused or pending acceptance rebuilds from.
    pub fn is_temporary_point_of(
        &self,
        gateway_id: &str,
    ) -> bool {
        self.oob_message
            .get("pending_gateway_id")
            .and_then(serde_json::Value::as_str)
            == Some(gateway_id)
    }

    pub fn new(
        gateway_id: String,
        mediator_id: String,
        connection_point_did: String,
        name: String,
        description: String,
        oob_id: String,
        oob_url: String,
        oob_message: serde_json::Value,
        expires_at: Option<chrono::DateTime<chrono::Utc>>,
        cp_type: ConnectionPointType,
        secret: String,
    ) -> Self {
        let now = chrono::Utc::now();
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            gateway_id,
            mediator_id,
            connection_point_did,
            name,
            description,
            oob_id,
            oob_url,
            oob_message,
            use_count: 0,
            expires_at,
            created_at: now,
            last_used_at: None,
            integration_id: None,
            integration_variables: serde_json::json!({}),
            integrations: Vec::new(),
            cp_type,
            secret,
            exposed_channels: Vec::new(),
            enabled: true,
            did_method: ConnectionPointDidMethod::default(),
            runtime_status: None,
            awaiting_mediator_access: false,
            reserved_permanent: None,
        }
    }

    /// Create a connection point for an established OOB connection (inviter side)
    /// This is used after the handshake is complete and we have a permanent secure DID
    #[allow(dead_code)]
    pub fn new_from_oob_inviter(
        gateway_id: String,
        mediator_id: String,
        connection_point_did: String,
        name: String,
    ) -> Self {
        let now = chrono::Utc::now();
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            gateway_id,
            mediator_id,
            connection_point_did,
            name,
            description: "Permanent connection point from OOB invitation (inviter side)".to_string(),
            oob_id: String::new(),              // No OOB ID - already processed
            oob_url: String::new(),             // No OOB URL - already processed
            oob_message: serde_json::json!({}), // No OOB message - already processed
            use_count: 0,
            expires_at: None,
            created_at: now,
            last_used_at: None,
            integration_id: None,
            integration_variables: serde_json::json!({}),
            integrations: Vec::new(),
            cp_type: ConnectionPointType::OobInviter,
            exposed_channels: Vec::new(),
            secret: String::new(), // No secret for auto-created connection points
            enabled: true,
            did_method: ConnectionPointDidMethod::default(),
            runtime_status: None,
            awaiting_mediator_access: false,
            reserved_permanent: None,
        }
    }
}

/// A Connection Point as every management response except create returns it.
/// The invitation secret is a bearer capability, so it is shown only once, in
/// the create response; this view can only be built with the secret removed.
#[derive(Debug, Serialize)]
#[serde(transparent)]
pub struct ConnectionPointView(GatewayConnectionPoint);

impl From<GatewayConnectionPoint> for ConnectionPointView {
    fn from(mut connection_point: GatewayConnectionPoint) -> Self {
        connection_point
            .secret
            .clear();
        Self(connection_point)
    }
}

impl StorableEntity for GatewayConnectionPoint {
    fn id(&self) -> &str {
        &self.id
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn invitation(secret: &str) -> GatewayConnectionPoint {
        GatewayConnectionPoint::new(
            "gw-1".to_string(),
            "med-1".to_string(),
            "did:peer:cp".to_string(),
            "invite".to_string(),
            String::new(),
            "oob-1".to_string(),
            "https://example.com/oob".to_string(),
            serde_json::json!({}),
            None,
            ConnectionPointType::User,
            secret.to_string(),
        )
    }

    #[test]
    fn the_temporary_point_is_the_one_naming_the_pending_gateway() {
        let mut point = invitation("");
        point.oob_message = serde_json::json!({ "pending_gateway_id": "gw-1" });
        assert!(point.is_temporary_point_of("gw-1"));
        assert!(!point.is_temporary_point_of("gw-2"));
        assert!(!invitation("").is_temporary_point_of("gw-1"));
    }

    #[test]
    fn a_record_stored_before_the_pause_existed_reads_back_unpaused() {
        let mut json = serde_json::to_value(invitation("a-secret-of-at-least-thirty-two-bytes")).unwrap();
        let object = json.as_object_mut().unwrap();
        assert!(!object.contains_key("awaiting_mediator_access"), "false is omitted");
        assert!(!object.contains_key("reserved_permanent"), "absent is omitted");

        let read: GatewayConnectionPoint = serde_json::from_value(json).unwrap();
        assert!(!read.awaiting_mediator_access);
        assert_eq!(read.reserved_permanent, None);
    }

    #[test]
    fn a_paused_record_keeps_its_flag_and_reservation() {
        let mut paused = invitation("a-secret-of-at-least-thirty-two-bytes");
        paused.awaiting_mediator_access = true;
        paused.reserved_permanent = Some(ReservedPermanent {
            cp_id: "cp-permanent".to_string(),
            did: "did:peer:2.test-permanent".to_string(),
            mediator_id: "med-1".to_string(),
            mediator_did: "did:web:mediator.example".to_string(),
            consumed: false,
        });

        let json = serde_json::to_value(&paused).unwrap();
        assert_eq!(json["awaiting_mediator_access"], true);
        assert!(
            json["reserved_permanent"]
                .get("consumed")
                .is_none(),
            "false is omitted"
        );
        let read: GatewayConnectionPoint = serde_json::from_value(json).unwrap();
        assert!(read.awaiting_mediator_access);
        assert_eq!(read.reserved_permanent, paused.reserved_permanent);
    }

    #[test]
    fn a_stored_invitation_keeps_its_secret() {
        let stored = serde_json::to_value(invitation("a-secret-of-at-least-thirty-two-bytes")).unwrap();
        assert!(stored.get("secret").is_some());
    }

    #[test]
    fn the_view_omits_the_secret_from_the_record() {
        let record = invitation("a-secret-of-at-least-thirty-two-bytes");
        let id = record.id.clone();

        let json = serde_json::to_value(ConnectionPointView::from(record)).unwrap();

        assert!(json.get("secret").is_none(), "{json}");
        assert_eq!(json["id"], id);
        assert_eq!(json["oob_url"], "https://example.com/oob");
    }

    #[test]
    fn a_record_without_a_secret_reads_back_with_an_empty_one() {
        let json = serde_json::to_value(ConnectionPointView::from(invitation(""))).unwrap();
        let read: GatewayConnectionPoint = serde_json::from_value(json).unwrap();
        assert_eq!(read.secret, "");
    }
}
