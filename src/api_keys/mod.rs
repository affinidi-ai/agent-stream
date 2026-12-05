//! API Key Provider Module
//!
//! Provides API key management for onboarded agents. External clients can obtain
//! agent-scoped API keys for authenticated access through the gateway.
//!
//! # Features
//! - Per-agent API key creation with client_id scoping
//! - Key rotation and revocation
//! - Storage-agnostic design with filesystem backend
//! - Integration with A2A auth validation
//!
//! # Storage Layout (Filesystem)
//! ```text
//! _storage/
//! └── api_keys/
//!     └── {agent_id}/
//!         ├── {key_id_1}.json
//!         └── ...
//! ```

mod errors;
mod fs_store;
mod generator;
pub mod handlers;
mod models;
pub mod parent;
pub mod router;
mod service;
pub mod traits;

// Re-exports for public API
pub use errors::{ApiKeyError, ApiKeyResult};
pub use fs_store::FsApiKeyStore;
pub(crate) use generator::{KEY_ID_PREFIX, LEGACY_KEY_ID_PREFIX};
#[cfg(test)]
pub use models::PERSONAL_KEY_METHOD;
pub use models::{API_KEY_METHOD, ApiKeyCreated, ApiKeyIssuer, ApiKeyMeta, ApiKeyStatus};
pub use traits::ApiKeyValidator;

use std::sync::{Arc, OnceLock};

/// Process-wide managed API key store, registered at startup so an IDE
/// Surface can issue personal keys without threading the store through every
/// surface handler.
static GLOBAL_API_KEY_STORE: OnceLock<Arc<dyn traits::ApiKeyStore>> = OnceLock::new();

/// Register the process-wide API key store. First write wins.
pub fn set_global_api_key_store(store: Arc<dyn traits::ApiKeyStore>) {
    let _ = GLOBAL_API_KEY_STORE.set(store);
}

/// Access the process-wide API key store, if one has been registered.
pub fn global_api_key_store() -> Option<Arc<dyn traits::ApiKeyStore>> {
    GLOBAL_API_KEY_STORE
        .get()
        .cloned()
}
