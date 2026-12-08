//! Test-only stand-in for the mediator-facing steps of a Connection Point: a mediator
//! DID with an installed outcome gets that OOB invitation result without a live
//! mediator. An installed mediator admits every DID except those marked refused or
//! unresolvable, which the mediator access check of a paused pairing reads.

use serde_json::Value;

pub(crate) type OobOutcome = Result<(String, String, Value), String>;

fn outcomes() -> &'static dashmap::DashMap<String, OobOutcome> {
    static OUTCOMES: std::sync::OnceLock<dashmap::DashMap<String, OobOutcome>> = std::sync::OnceLock::new();
    OUTCOMES.get_or_init(dashmap::DashMap::new)
}

fn refused_dids() -> &'static dashmap::DashSet<String> {
    static REFUSED: std::sync::OnceLock<dashmap::DashSet<String>> = std::sync::OnceLock::new();
    REFUSED.get_or_init(dashmap::DashSet::new)
}

pub(crate) fn install(
    mediator_did: &str,
    outcome: OobOutcome,
) {
    outcomes().insert(mediator_did.to_string(), outcome);
}

pub(super) fn oob_invitation(mediator_did: &str) -> Option<OobOutcome> {
    outcomes()
        .get(mediator_did)
        .map(|outcome| outcome.clone())
}

pub(crate) fn refuse(did: &str) {
    refused_dids().insert(did.to_string());
}

pub(crate) fn admit(did: &str) {
    refused_dids().remove(did);
    unresolvable_dids().remove(did);
    unreachable_dids().remove(did);
}

fn unreachable_dids() -> &'static dashmap::DashSet<String> {
    static UNREACHABLE: std::sync::OnceLock<dashmap::DashSet<String>> = std::sync::OnceLock::new();
    UNREACHABLE.get_or_init(dashmap::DashSet::new)
}

/// Makes an installed mediator answer `did`'s authentication as a mediator that cannot
/// be reached does: with a socket timeout and no HTTP status.
pub(crate) fn unreachable(did: &str) {
    unreachable_dids().insert(did.to_string());
}

fn unresolvable_dids() -> &'static dashmap::DashSet<String> {
    static UNRESOLVABLE: std::sync::OnceLock<dashmap::DashSet<String>> = std::sync::OnceLock::new();
    UNRESOLVABLE.get_or_init(dashmap::DashSet::new)
}

/// Makes an installed mediator answer `did`'s authentication as a hosted mediator does
/// when it can't fetch the DID's document: a `403` with its unpack failure.
pub(crate) fn unresolvable(did: &str) {
    unresolvable_dids().insert(did.to_string());
}

/// What a hosted mediator answers when it can't fetch the document of a did:webvh on
/// localhost: a `403` carrying a DIDComm problem report, as JSON text in `message`, whose
/// code says it can't unpack the message.
pub(crate) const UNRESOLVABLE_SENDER_BODY: &str = r#"{"sessionId":"","httpCode":403,"errorCode":32,"errorCodeStr":"DIDCommProblemReport","message":"{\"code\":\"e.p.message.unpack\",\"comment\":\"Failed to unpack message. Reason: {1}\",\"args\":[\"Couldn't decrypt message: authcrypt sender key binding failed: authcrypt requires the public key of sender did:webvh:QmScid:localhost%3A8451:connection-points:cp#key-2\"]}"}"#;

/// How an installed mediator answers `did`'s authentication; `None` for any other
/// mediator. A refused DID gets a plain `403`, an unresolvable one a `403` carrying
/// [`UNRESOLVABLE_SENDER_BODY`].
pub(crate) fn authentication(
    mediator_did: &str,
    did: &str,
) -> Option<Result<(), affinidi_messaging_sdk::errors::ATMError>> {
    use affinidi_messaging_sdk::errors::{ATMError, HttpStatusError};

    if !outcomes().contains_key(mediator_did) {
        return None;
    }
    if unreachable_dids().contains(did) {
        return Some(Err(ATMError::TransportError("WebSocket isActive? command timed out".to_string())));
    }
    let body = if unresolvable_dids().contains(did) {
        UNRESOLVABLE_SENDER_BODY
    } else if refused_dids().contains(did) {
        ""
    } else {
        return Some(Ok(()));
    };
    Some(Err(ATMError::HttpStatus(Box::new(HttpStatusError::from_parts(
        "authentication request",
        403,
        None,
        None,
        body,
    )))))
}
