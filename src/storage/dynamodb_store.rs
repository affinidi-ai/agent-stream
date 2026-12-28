use anyhow::{Context, Result};
use async_trait::async_trait;
use aws_sdk_dynamodb::Client as DynamoDbClient;
use std::collections::HashMap;
use tracing::{debug, info, warn};

use crate::config::{
    A2aConfig, ExtensionInspectionConfig, GatewayConfig, IntegrationConfig, LoggingConfig, McpConfig, TlsConfig,
};
use crate::storage::ConfigurationStore;

/// DynamoDB-based configuration store
///
/// Expected DynamoDB table schema:
/// - Partition Key: `config_type` (String) - e.g., "channel", "tls", "a2a", "logging"
/// - Sort Key: `config_id` (String) - e.g., channel name, or "default" for singleton configs
///
/// Attributes depend on config_type:
/// - For channels: name, description, listen_address, target_endpoint, managed_identity (with extension_rules for identity schema)
/// - For tls: cert_path, key_path, verify_upstream
/// - For a2a: default_version, validate_messages, max_body_size, timeout_seconds
/// - For logging: level, json
pub struct DynamoDbConfigStore {
    client: DynamoDbClient,
    table_name: String,
}

impl DynamoDbConfigStore {
    /// Create a new DynamoDB configuration store
    pub async fn new(
        table_name: String,
        region: Option<String>,
        profile: Option<String>,
    ) -> Result<Self> {
        debug!("Initializing DynamoDB configuration store");
        debug!("Loading AWS credentials from default credential chain");
        debug!("  Checking: environment variables, ~/.aws/credentials, ~/.aws/config (SSO), IAM roles");

        // Load AWS configuration from environment with Tokio sleep implementation
        // This includes credentials from environment variables, AWS credentials file, SSO, and IAM roles
        let mut config_loader = aws_config::defaults(aws_config::BehaviorVersion::latest())
            .sleep_impl(std::sync::Arc::new(aws_smithy_async::rt::sleep::TokioSleep::new()));

        // Set profile if provided
        if let Some(ref profile_name) = profile {
            debug!("Using AWS profile from bootstrap config: {}", profile_name);
            config_loader = config_loader.profile_name(profile_name);
        } else {
            debug!("No profile specified in bootstrap config, using default profile or environment credentials");
        }

        // Set region if provided
        if let Some(ref region_str) = region {
            debug!("Using AWS region from bootstrap config: {}", region_str);
            config_loader = config_loader.region(aws_config::Region::new(region_str.clone()));
        } else {
            debug!("No region specified in bootstrap config, using default from credential chain");
        }

        let config = config_loader.load().await;

        let client = DynamoDbClient::new(&config);

        debug!("DynamoDB client initialized for table: {}", table_name);
        debug!("Note: If you see 'no providers in chain provided credentials', ensure:");
        debug!("  1. AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY are set, OR");
        debug!("  2. ~/.aws/credentials file exists with valid credentials, OR");
        debug!("  3. AWS SSO is configured and you've run 'aws sso login', OR");
        debug!("  4. Running on AWS infrastructure (EC2/ECS/Lambda) with IAM role");

        Ok(Self { client, table_name })
    }

    /// Load channel configurations from DynamoDB
    async fn load_channels(&self) -> Result<Vec<crate::config::agent_surface::AgentSurface>> {
        debug!("Loading channels from DynamoDB");

        let result = self
            .client
            .query()
            .table_name(&self.table_name)
            .key_condition_expression("config_type = :config_type")
            .expression_attribute_values(
                ":config_type",
                aws_sdk_dynamodb::types::AttributeValue::S("channel".to_string()),
            )
            .send()
            .await
            .context("Failed to query channels from DynamoDB")?;

        let mut channels = Vec::new();

        if let Some(items) = result.items {
            for item in items {
                let surface = self.parse_channel_item(item)?;
                // Only include channels that are not marked as deleted
                if surface.status != crate::config::agent_surface::SurfaceStatus::Deleted {
                    channels.push(surface);
                }
            }
        }

        if channels.is_empty() {
            warn!("No active channels found in DynamoDB table");
        }

        info!("Loaded {} channel(s) from DynamoDB", channels.len());
        Ok(channels)
    }

    /// Load a single channel by config_id from DynamoDB
    pub async fn load_single_channel_by_config_id(
        &self,
        config_id: &str,
    ) -> Result<crate::config::agent_surface::AgentSurface> {
        debug!("Loading channel with config_id '{}' from DynamoDB", config_id);

        // Query directly using config_id as sort key
        let result = self
            .client
            .get_item()
            .table_name(&self.table_name)
            .key("config_type", aws_sdk_dynamodb::types::AttributeValue::S("channel".to_string()))
            .key("config_id", aws_sdk_dynamodb::types::AttributeValue::S(config_id.to_string()))
            .send()
            .await
            .context("Failed to get channel by config_id from DynamoDB")?;

        if let Some(item) = result.item {
            let surface = self.parse_channel_item(item)?;
            debug!("Successfully loaded channel with config_id '{}' from DynamoDB", config_id);
            Ok(surface)
        } else {
            anyhow::bail!("Channel with config_id '{}' not found in DynamoDB table", config_id)
        }
    }

    /// Parse a DynamoDB item into an AgentSurface
    fn parse_channel_item(
        &self,
        item: HashMap<String, aws_sdk_dynamodb::types::AttributeValue>,
    ) -> Result<crate::config::agent_surface::AgentSurface> {
        let config_id = item
            .get("config_id")
            .and_then(|v| v.as_s().ok())
            .map(|s| s.to_string());
        let name = self.get_string_attribute(&item, "name")?;
        let description = self.get_string_attribute(&item, "description")?;
        let listen_address = self.get_string_attribute(&item, "listen_address")?;
        let target_endpoint = self.get_string_attribute(&item, "target_endpoint")?;

        // Get route (default to "/" if not specified for backward compatibility)
        let route = self
            .get_string_attribute(&item, "route")
            .unwrap_or_else(|_| "/".to_string());

        // Get custom_metadata if present
        let custom_metadata = item
            .get("custom_metadata")
            .and_then(|v| v.as_s().ok())
            .and_then(|s| serde_json::from_str(s).ok());

        // Get channel_type if present, default to User
        let channel_type = item
            .get("channel_type")
            .and_then(|v| v.as_s().ok())
            .and_then(|s| serde_json::from_str(&format!(r#""{}""#, s)).ok())
            .unwrap_or(crate::config::SurfaceType::User);

        // Get protocol if present, default to A2a
        let protocol = item
            .get("protocol")
            .and_then(|v| v.as_s().ok())
            .and_then(|s| serde_json::from_str(&format!(r#""{}""#, s)).ok())
            .unwrap_or(crate::config::ChannelProtocol::A2a);

        // Get fabric_target_name if present (optional)
        let fabric_target_name = item
            .get("fabric_target_name")
            .and_then(|v| v.as_s().ok())
            .map(|s| s.to_string());

        // Get opa_enabled if present, default to false
        let opa_enabled = item
            .get("opa_enabled")
            .and_then(|v| v.as_bool().ok().copied())
            .unwrap_or(false);

        // Get source_auth if present. A stored value that does not parse fails
        // the load instead of serving the Surface without caller authentication.
        let source_auth: Option<crate::source_auth::SourceAuthConfig> = match item.get("source_auth") {
            None | Some(aws_sdk_dynamodb::types::AttributeValue::Null(_)) => None,
            Some(value) => {
                let surface = config_id
                    .as_deref()
                    .unwrap_or("<no config_id>");
                let stored = value
                    .as_s()
                    .map_err(|_| anyhow::anyhow!("source_auth of Surface {surface} is not a string"))?;
                Some(
                    serde_json::from_str(stored)
                        .with_context(|| format!("source_auth of Surface {surface} does not parse"))?,
                )
            }
        };

        // Get managed_identity if present
        let managed_identity: Option<crate::source_auth::ManagedIdentityConfig> = item
            .get("managed_identity")
            .and_then(|v| v.as_s().ok())
            .and_then(|s| serde_json::from_str(s).ok());

        let target_auth: Option<crate::config::types::TargetAuthConfig> = item
            .get("target_auth")
            .and_then(|v| v.as_s().ok())
            .and_then(|s| serde_json::from_str(s).ok());

        use crate::config::agent_surface::{
            AccessPoint, AgentSurface, CallerAuthentication, SurfaceIdentitySlots, SurfaceProtocol, SurfaceStatus,
            Target,
        };

        let surface_protocol = match protocol {
            crate::config::ChannelProtocol::A2a => SurfaceProtocol::A2a,
            crate::config::ChannelProtocol::Mcp => SurfaceProtocol::Mcp,
            crate::config::ChannelProtocol::DIDComm => SurfaceProtocol::DIDComm,
            crate::config::ChannelProtocol::Marketplace => SurfaceProtocol::Marketplace,
        };

        let tags = match channel_type {
            crate::config::types::SurfaceType::Onboarding => vec!["system:onboarding".to_string()],
            crate::config::types::SurfaceType::System => vec!["system".to_string()],
            _ => vec![],
        };

        let target_policy = if opa_enabled {
            // The DynamoDB backend does not persist `opa_policy_definition_id`,
            // so a surface loaded from it cannot carry its OPA policy reference.
            // Make the limitation loud: such a surface has no compiled policy and
            // therefore denies all traffic (fail-closed) at the enforcement
            // point. Use the filesystem backend for OPA-enforced surfaces.
            tracing::error!(
                surface = ?config_id,
                "DynamoDB config backend does not persist OPA policy references; this OPA-enabled surface has no policy attached and will deny all traffic (fail-closed)"
            );
            None
        } else {
            None
        };

        let surface = AgentSurface {
            surface_id: config_id
                .clone()
                .unwrap_or_else(|| uuid::Uuid::new_v4().to_string()),
            name,
            description,
            status: SurfaceStatus::Enabled,
            tags,
            access_point: AccessPoint {
                listen_address,
                route,
                protocol: surface_protocol,
                caller_authentication: source_auth
                    .as_ref()
                    .map(|sa| CallerAuthentication { methods: vec![sa.clone()] }),
                ..Default::default()
            },
            target: Target {
                endpoint: target_endpoint,
                auth: target_auth,
                custom_metadata,
                fabric_target_name,
                policy: target_policy,
                ..Default::default()
            },
            identity_slots: SurfaceIdentitySlots {
                protected: managed_identity,
                ..Default::default()
            },
            ..Default::default()
        };
        Ok(surface)
    }

    /// Helper to extract string attribute from DynamoDB item
    fn get_string_attribute(
        &self,
        item: &HashMap<String, aws_sdk_dynamodb::types::AttributeValue>,
        key: &str,
    ) -> Result<String> {
        item.get(key)
            .and_then(|v| v.as_s().ok())
            .map(|s| s.to_string())
            .with_context(|| format!("Missing or invalid string attribute: {}", key))
    }
}

#[async_trait]
impl ConfigurationStore for DynamoDbConfigStore {
    /// Load channels from DynamoDB
    /// Note: This only loads channels. TLS, A2A, and logging configurations
    /// should be provided from the bootstrap configuration.
    async fn load_config(&self) -> Result<GatewayConfig> {
        debug!("Loading channels from DynamoDB");

        let surfaces: Vec<crate::config::agent_surface::AgentSurface> = self.load_channels().await?;

        // Return a partial config with only channels
        // The caller will merge this with bootstrap config for TLS, A2A, and logging
        let config = GatewayConfig {
            surfaces,
            tls: TlsConfig {
                cert_path: std::path::PathBuf::from(""),
                key_path: std::path::PathBuf::from(""),
                verify_upstream: true,
                client_auth: Default::default(),
            },
            a2a: A2aConfig::default(),
            mcp: McpConfig::default(),
            logging: LoggingConfig::default(),
            extension_inspection: ExtensionInspectionConfig::default(),
            integration: IntegrationConfig::default_config(),
        };

        info!("Channels loaded successfully from DynamoDB");
        Ok(config)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_sdk_dynamodb::types::AttributeValue;

    /// A store whose client is never called: the tests only parse items.
    fn store() -> DynamoDbConfigStore {
        let config = aws_sdk_dynamodb::Config::builder()
            .behavior_version_latest()
            .region(aws_sdk_dynamodb::config::Region::new("us-east-1"))
            .sleep_impl(aws_smithy_async::rt::sleep::TokioSleep::new())
            .build();
        DynamoDbConfigStore {
            client: DynamoDbClient::from_conf(config),
            table_name: "surfaces".to_string(),
        }
    }

    fn surface_item(source_auth: Option<AttributeValue>) -> HashMap<String, AttributeValue> {
        let mut item: HashMap<String, AttributeValue> = [
            ("config_type", "channel"),
            ("config_id", "surface-1"),
            ("name", "Surface"),
            ("description", "A Surface"),
            ("listen_address", "0.0.0.0:9000"),
            ("target_endpoint", "https://upstream.example.test"),
        ]
        .into_iter()
        .map(|(name, value)| (name.to_string(), AttributeValue::S(value.to_string())))
        .collect();
        if let Some(value) = source_auth {
            item.insert("source_auth".to_string(), value);
        }
        item
    }

    #[tokio::test]
    async fn a_stored_source_auth_that_does_not_parse_fails_the_load() {
        for value in [
            AttributeValue::S("{not json".to_string()),
            AttributeValue::S(r#"{"type":"no_such_method"}"#.to_string()),
            AttributeValue::S(String::new()),
            AttributeValue::N("1".to_string()),
        ] {
            let loaded = store().parse_channel_item(surface_item(Some(value.clone())));
            assert!(
                loaded.is_err(),
                "{value:?} must not load the Surface without its caller authentication, got {:?}",
                loaded.map(|surface| surface
                    .access_point
                    .caller_authentication)
            );
        }
    }

    #[tokio::test]
    async fn a_surface_with_no_stored_source_auth_loads_without_caller_authentication() {
        for value in [None, Some(AttributeValue::Null(true))] {
            let surface = store()
                .parse_channel_item(surface_item(value))
                .unwrap();
            assert!(
                surface
                    .access_point
                    .caller_authentication
                    .is_none()
            );
        }
    }

    #[tokio::test]
    async fn a_stored_source_auth_that_parses_is_kept() {
        let stored = r#"{"type":"api_key_provider","extraction":{"source":"http_header","field":"X-Api-Key"},"agent_id":"agent-1"}"#;
        let surface = store()
            .parse_channel_item(surface_item(Some(AttributeValue::S(stored.to_string()))))
            .unwrap();
        let methods = surface
            .access_point
            .caller_authentication
            .expect("caller authentication is loaded")
            .methods;
        assert_eq!(methods, vec![serde_json::from_str::<crate::source_auth::SourceAuthConfig>(stored).unwrap()]);
    }
}
