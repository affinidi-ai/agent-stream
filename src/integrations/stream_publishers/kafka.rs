use anyhow::{Context, Result};
use async_trait::async_trait;
use rdkafka::config::ClientConfig;
use rdkafka::error::{KafkaError, RDKafkaErrorCode};
use rdkafka::producer::{FutureProducer, FutureRecord};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use tracing::info;

use super::StreamPublisher;
use crate::integrations::destinations::{self, DestinationError};
use crate::storage::integration_credentials;

pub struct KafkaPublisher;

/// The `brokers` list, every broker checked and the list rebuilt from them,
/// for a test or a delivery alike.
async fn checked_brokers(config: &Value) -> Result<String> {
    let brokers = config
        .get("brokers")
        .and_then(|v| v.as_str())
        .ok_or_else(|| DestinationError::Invalid("brokers is required".to_string()))?;
    Ok(destinations::kafka_brokers(brokers).await?)
}

/// Why a Kafka stream's settings are refused. No message repeats a value from
/// the configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum KafkaSettingsError {
    #[error("security_protocol must be one of plaintext, ssl, sasl_plaintext or sasl_ssl")]
    UnknownSecurityProtocol,
    #[error("sasl_mechanism must be one of PLAIN, SCRAM-SHA-256 or SCRAM-SHA-512")]
    UnknownSaslMechanism,
    #[error("A SASL security_protocol needs a sasl_mechanism")]
    MissingSaslMechanism,
    #[error("A SASL security_protocol needs a sasl_username")]
    MissingSaslUsername,
    #[error("A SASL security_protocol needs a sasl_password_secret_id")]
    MissingSaslPassword,
    #[error("Store sasl_password in Secrets and send sasl_password_secret_id")]
    LiteralSaslPassword,
    #[error("The secret referenced by sasl_password_secret_id cannot be used as a SASL password")]
    UnusableSaslPassword,
    #[error(
        "Kafka always verifies the brokers' TLS certificates and host names against the system CA store; no setting changes that"
    )]
    TlsVerificationSetting,
}

/// The `security_protocol` of a Kafka stream, named as Agent Gateway names it.
#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum SecurityProtocol {
    Plaintext,
    Ssl,
    SaslPlaintext,
    SaslSsl,
}

impl SecurityProtocol {
    fn librdkafka_name(self) -> &'static str {
        match self {
            Self::Plaintext => "PLAINTEXT",
            Self::Ssl => "SSL",
            Self::SaslPlaintext => "SASL_PLAINTEXT",
            Self::SaslSsl => "SASL_SSL",
        }
    }

    fn uses_sasl(self) -> bool {
        matches!(self, Self::SaslPlaintext | Self::SaslSsl)
    }

    fn uses_tls(self) -> bool {
        matches!(self, Self::Ssl | Self::SaslSsl)
    }
}

/// The `sasl_mechanism` of a Kafka stream, named as Agent Gateway names it.
#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
enum SaslMechanism {
    #[serde(rename = "PLAIN")]
    Plain,
    #[serde(rename = "SCRAM-SHA-256")]
    ScramSha256,
    #[serde(rename = "SCRAM-SHA-512")]
    ScramSha512,
}

impl SaslMechanism {
    fn librdkafka_name(self) -> &'static str {
        match self {
            Self::Plain => "PLAIN",
            Self::ScramSha256 => "SCRAM-SHA-256",
            Self::ScramSha512 => "SCRAM-SHA-512",
        }
    }
}

/// Parts of a configuration key that name a TLS or certificate setting. Kafka
/// TLS always verifies, so such a key is refused rather than ignored.
const TLS_SETTING_PARTS: &[&str] = &["ssl", "tls", "verif", "insecure", "certificate"];

/// Which form of a configuration is read: as it is saved, with the SASL
/// password a `sasl_password_secret_id` reference, or as a test or delivery
/// resolved it, with the password in `sasl_password`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Form {
    Saved,
    Resolved,
}

/// No `Debug`, so the password cannot reach a log through it.
struct SaslSettings<'a> {
    mechanism: SaslMechanism,
    username: &'a str,
    password: Option<&'a str>,
}

/// How a Kafka producer connects and authenticates. Without
/// `security_protocol` the older `auth_type` decides: `sasl` with a
/// `sasl_username` is `sasl_plaintext` with `PLAIN` unless `sasl_mechanism`
/// names another, anything else `plaintext`. A SASL protocol needs a
/// username, a mechanism and a password.
struct KafkaSettings<'a> {
    protocol: SecurityProtocol,
    sasl: Option<SaslSettings<'a>>,
}

/// `field` read as `T`, or `None` when absent or null.
fn optional<T: DeserializeOwned>(
    config: &Value,
    field: &str,
    unknown: KafkaSettingsError,
) -> Result<Option<T>, KafkaSettingsError> {
    config
        .get(field)
        .filter(|value| !value.is_null())
        .map(|value| T::deserialize(value).map_err(|_| unknown))
        .transpose()
}

/// The SASL password of `config` in `form`: `None` when saved, since only its
/// reference is stored; the resolved value otherwise.
fn sasl_password(
    config: &Value,
    form: Form,
) -> Result<Option<&str>, KafkaSettingsError> {
    let present = |field: &str| text(config, field).filter(|value| !value.is_empty());
    match form {
        Form::Saved if present("sasl_password_secret_id").is_some() || present("sasl_password").is_some() => Ok(None),
        Form::Saved => Err(KafkaSettingsError::MissingSaslPassword),
        Form::Resolved => {
            let password = present("sasl_password").ok_or(KafkaSettingsError::MissingSaslPassword)?;
            if password.contains('\0') {
                return Err(KafkaSettingsError::UnusableSaslPassword);
            }
            Ok(Some(password))
        }
    }
}

/// The protocol `config` connects with, and whether it comes from the legacy
/// `auth_type` rule described on [`KafkaSettings`].
fn protocol_of(config: &Value) -> Result<(SecurityProtocol, bool), KafkaSettingsError> {
    let protocol: Option<SecurityProtocol> =
        optional(config, "security_protocol", KafkaSettingsError::UnknownSecurityProtocol)?;
    let legacy_sasl =
        protocol.is_none() && text(config, "auth_type") == Some("sasl") && text(config, "sasl_username").is_some();
    let protocol = protocol.unwrap_or(if legacy_sasl {
        SecurityProtocol::SaslPlaintext
    } else {
        SecurityProtocol::Plaintext
    });
    Ok((protocol, legacy_sasl))
}

/// The librdkafka name of the protocol a Kafka stream's `config` connects
/// with, or `None` when its `security_protocol` is not one Kafka takes.
pub(crate) fn security_protocol_of(config: &Value) -> Option<&'static str> {
    protocol_of(config)
        .ok()
        .map(|(protocol, _)| protocol.librdkafka_name())
}

/// The librdkafka name of the SASL mechanism a Kafka stream's `config`
/// authenticates with, read as a delivery reads it, or `None` when it connects
/// without SASL or names a mechanism Kafka does not take.
pub(crate) fn sasl_mechanism_of(config: &Value) -> Option<&'static str> {
    let (protocol, legacy_sasl) = protocol_of(config).ok()?;
    if !protocol.uses_sasl() {
        return None;
    }
    let mechanism: Option<SaslMechanism> =
        optional(config, "sasl_mechanism", KafkaSettingsError::UnknownSaslMechanism).ok()?;
    mechanism
        .or(legacy_sasl.then_some(SaslMechanism::Plain))
        .map(SaslMechanism::librdkafka_name)
}

impl<'a> KafkaSettings<'a> {
    fn parse(
        config: &'a Value,
        form: Form,
    ) -> Result<Self, KafkaSettingsError> {
        let names_tls_setting = |key: &String| {
            let key = key.to_ascii_lowercase();
            TLS_SETTING_PARTS
                .iter()
                .any(|part| key.contains(part))
        };
        if config
            .as_object()
            .is_some_and(|entries| {
                entries
                    .keys()
                    .any(names_tls_setting)
            })
        {
            return Err(KafkaSettingsError::TlsVerificationSetting);
        }
        let (protocol, legacy_sasl) = protocol_of(config)?;
        let mechanism: Option<SaslMechanism> =
            optional(config, "sasl_mechanism", KafkaSettingsError::UnknownSaslMechanism)?;
        if form == Form::Saved && text(config, "sasl_password").is_some_and(integration_credentials::is_template_only) {
            return Err(KafkaSettingsError::LiteralSaslPassword);
        }
        let username = text(config, "sasl_username");
        if !protocol.uses_sasl() {
            return Ok(Self { protocol, sasl: None });
        }
        let sasl = SaslSettings {
            username: username
                .filter(|username| !username.is_empty())
                .ok_or(KafkaSettingsError::MissingSaslUsername)?,
            mechanism: mechanism
                .or(legacy_sasl.then_some(SaslMechanism::Plain))
                .ok_or(KafkaSettingsError::MissingSaslMechanism)?,
            password: sasl_password(config, form)?,
        };
        Ok(Self { protocol, sasl: Some(sasl) })
    }

    /// TLS verifies the brokers' certificates and host names against
    /// librdkafka's default CA location, the system CA store.
    fn apply(
        &self,
        kafka_config: &mut ClientConfig,
    ) {
        if self.protocol != SecurityProtocol::Plaintext {
            kafka_config.set(
                "security.protocol",
                self.protocol
                    .librdkafka_name(),
            );
        }
        if self.protocol.uses_tls() {
            kafka_config.set("enable.ssl.certificate.verification", "true");
            kafka_config.set("ssl.endpoint.identification.algorithm", "https");
        }
        if let Some(sasl) = &self.sasl {
            kafka_config.set(
                "sasl.mechanism",
                sasl.mechanism
                    .librdkafka_name(),
            );
            kafka_config.set("sasl.username", sasl.username);
            if let Some(password) = sasl.password {
                kafka_config.set("sasl.password", password);
            }
        }
    }
}

fn text<'a>(
    config: &'a Value,
    field: &str,
) -> Option<&'a str> {
    config
        .get(field)
        .and_then(Value::as_str)
}

/// Checks the Kafka settings of a stream configuration as it is saved.
pub fn check_saved_settings(configuration: &Value) -> Result<(), KafkaSettingsError> {
    KafkaSettings::parse(configuration, Form::Saved).map(drop)
}

/// The client configuration of every Kafka producer, for a test or a delivery
/// alike.
fn client_config(
    brokers: &str,
    config: &Value,
) -> Result<ClientConfig, KafkaSettingsError> {
    let settings = KafkaSettings::parse(config, Form::Resolved)?;
    let mut kafka_config = ClientConfig::new();
    kafka_config.set("bootstrap.servers", brokers);
    kafka_config.set("message.timeout.ms", "30000");

    // Configure connection retry behavior with exponential backoff
    kafka_config.set("reconnect.backoff.ms", "1000"); // Start with 1 second
    kafka_config.set("reconnect.backoff.max.ms", "60000"); // Max 60 seconds
    kafka_config.set("socket.connection.setup.timeout.ms", "10000"); // 10s connection timeout
    kafka_config.set("socket.timeout.ms", "60000"); // 60s socket timeout
    kafka_config.set("metadata.max.age.ms", "180000"); // Refresh metadata every 3 min
    kafka_config.set("log_level", "3"); // Reduce log verbosity (warn level)

    settings.apply(&mut kafka_config);
    Ok(kafka_config)
}

/// The record of one message: `payload` under `key`, with no header. An
/// event's id travels in its payload.
fn record<'a>(
    topic: &'a str,
    payload: &'a str,
    key: &'a str,
) -> FutureRecord<'a, str, str> {
    FutureRecord::to(topic)
        .payload(payload)
        .key(key)
}

/// The error for a Kafka send that failed with `error`, `what` naming it:
/// transient for a transport, timeout or broker-availability code, the codes
/// the Kafka protocol marks retriable among them; permanent for every other
/// error, authentication, authorisation and configuration errors included.
fn send_failure(
    error: &KafkaError,
    what: &str,
) -> anyhow::Error {
    let failure = anyhow::anyhow!("{what}: {error:?}");
    let transient = matches!(
        error.rdkafka_error_code(),
        Some(
            RDKafkaErrorCode::MessageTimedOut
                | RDKafkaErrorCode::QueueFull
                | RDKafkaErrorCode::AllBrokersDown
                | RDKafkaErrorCode::BrokerTransportFailure
                | RDKafkaErrorCode::RequestTimedOut
                | RDKafkaErrorCode::OperationTimedOut
                | RDKafkaErrorCode::TimedOutQueue
                | RDKafkaErrorCode::LeaderNotAvailable
                | RDKafkaErrorCode::NotLeaderForPartition
                | RDKafkaErrorCode::BrokerNotAvailable
                | RDKafkaErrorCode::ReplicaNotAvailable
                | RDKafkaErrorCode::NetworkException
                | RDKafkaErrorCode::NotEnoughReplicas
                | RDKafkaErrorCode::NotEnoughReplicasAfterAppend
        )
    );
    if transient {
        crate::integrations::delivery::transient(failure)
    } else {
        failure
    }
}

#[async_trait]
impl StreamPublisher for KafkaPublisher {
    async fn publish(
        &self,
        topic: &str,
        event: &Value,
        config: &Value,
        integration_id: &str,
    ) -> Result<()> {
        let brokers = checked_brokers(config).await?;

        info!("Publishing to Kafka topic '{}' on brokers '{}'", topic, brokers);

        let producer: FutureProducer = client_config(&brokers, config)?
            .create()
            .context("Failed to create Kafka producer")?;

        let event_json = serde_json::to_string(event).context("Failed to serialize event payload")?;

        let record = record(topic, &event_json, integration_id);

        producer
            .send(record, std::time::Duration::from_secs(30))
            .await
            .map_err(|(e, _)| send_failure(&e, "Failed to send event to Kafka"))?;

        info!("Successfully published event to Kafka topic '{}'", topic);
        Ok(())
    }

    async fn test_connection(
        &self,
        topic: &str,
        event: &Value,
        config: &Value,
    ) -> Result<String> {
        let brokers = checked_brokers(config).await?;

        info!("Testing Kafka connection to brokers: {}", brokers);

        let producer: FutureProducer = client_config(&brokers, config)?
            .create()
            .context("Failed to create Kafka producer")?;

        let event_json = serde_json::to_string(event).context("Failed to serialize event")?;

        let record = record(topic, &event_json, "test-key");

        producer
            .send(record, std::time::Duration::from_secs(30))
            .await
            .map_err(|(e, _)| anyhow::anyhow!("Failed to send test event to Kafka: {:?}", e))?;

        info!("Test event sent to Kafka topic '{}' successfully", topic);
        Ok(format!("Test event sent to Kafka topic '{}' successfully", topic))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use serde_json::json;

    use super::*;

    const CONNECTION: [(&str, &str); 8] = [
        ("bootstrap.servers", "broker:9092"),
        ("message.timeout.ms", "30000"),
        ("reconnect.backoff.ms", "1000"),
        ("reconnect.backoff.max.ms", "60000"),
        ("socket.connection.setup.timeout.ms", "10000"),
        ("socket.timeout.ms", "60000"),
        ("metadata.max.age.ms", "180000"),
        ("log_level", "3"),
    ];

    fn built(config: &Value) -> ClientConfig {
        client_config("broker:9092", config).unwrap_or_else(|refused| panic!("{config}: {refused}"))
    }

    fn refusals(config: &Value) -> [Option<KafkaSettingsError>; 2] {
        [client_config("broker:9092", config).err(), check_saved_settings(config).err()]
    }

    fn properties(config: Value) -> (BTreeMap<String, String>, Option<String>) {
        let built = built(&config);
        let map = built
            .config_map()
            .into_iter()
            .map(|(key, value)| (key.to_string(), value.to_string()))
            .collect();
        (
            map,
            built
                .get("sasl.password")
                .map(str::to_string),
        )
    }

    fn expected(extra: &[(&str, &str)]) -> BTreeMap<String, String> {
        CONNECTION
            .iter()
            .chain(extra)
            .map(|(key, value)| (key.to_string(), value.to_string()))
            .collect()
    }

    #[test]
    fn the_kafka_client_config_is_what_it_is_today() {
        let sasl = [("security.protocol", "SASL_PLAINTEXT"), ("sasl.mechanism", "PLAIN"), ("sasl.username", "svc")];
        let with_password: Vec<(&str, &str)> = sasl
            .iter()
            .copied()
            .chain([("sasl.password", "[sanitized for safety]")])
            .collect();

        assert_eq!(properties(json!({})), (expected(&[]), None));
        assert_eq!(properties(json!({ "auth_type": "none", "sasl_username": "svc" })), (expected(&[]), None));
        assert_eq!(properties(json!({ "auth_type": "sasl" })), (expected(&[]), None));
        assert_eq!(
            properties(json!({ "auth_type": "sasl", "sasl_username": "svc", "sasl_password": "pw" })),
            (expected(&with_password), Some("pw".to_string()))
        );
    }

    #[test]
    fn kafka_security_protocol_takes_gateways_four_values() {
        let sasl = |protocol: &str| json!({ "security_protocol": protocol, "sasl_mechanism": "PLAIN", "sasl_username": "svc", "sasl_password": "pw" });
        for (config, protocol, tls, sasl_username) in [
            (json!({ "security_protocol": "plaintext" }), None, false, None),
            (json!({ "security_protocol": "ssl" }), Some("SSL"), true, None),
            (sasl("sasl_plaintext"), Some("SASL_PLAINTEXT"), false, Some("svc")),
            (sasl("sasl_ssl"), Some("SASL_SSL"), true, Some("svc")),
        ] {
            let built = built(&config);
            assert_eq!(built.get("security.protocol"), protocol, "{config}");
            assert_eq!(built.get("enable.ssl.certificate.verification"), tls.then_some("true"), "{config}");
            assert_eq!(built.get("ssl.endpoint.identification.algorithm"), tls.then_some("https"), "{config}");
            assert_eq!(built.get("ssl.ca.location"), None, "{config}: the system CA store is librdkafka's default");
            assert_eq!(built.get("sasl.username"), sasl_username, "{config}");
        }
        assert_eq!(check_saved_settings(&json!({ "security_protocol": "ssl" })), Ok(()));
    }

    #[test]
    fn an_unknown_security_protocol_is_refused_without_repeating_it() {
        let unbounded = "sasl_ssl_".repeat(1000);
        for protocol in [json!("SASL_SSL"), json!("tls"), json!(""), json!(1), json!(unbounded)] {
            let config = json!({ "security_protocol": protocol });
            assert_eq!(refusals(&config), [Some(KafkaSettingsError::UnknownSecurityProtocol); 2], "{config}");
        }
        assert_eq!(
            KafkaSettingsError::UnknownSecurityProtocol.to_string(),
            "security_protocol must be one of plaintext, ssl, sasl_plaintext or sasl_ssl"
        );
    }

    #[test]
    fn a_sasl_security_protocol_needs_a_username() {
        for protocol in ["sasl_plaintext", "sasl_ssl"] {
            for username in [json!(null), json!("")] {
                let config = json!({ "security_protocol": protocol, "sasl_username": username });
                assert_eq!(refusals(&config), [Some(KafkaSettingsError::MissingSaslUsername); 2], "{config}");
            }
        }
    }

    #[test]
    fn no_setting_turns_kafka_tls_verification_off() {
        for (key, value) in [
            ("enable.ssl.certificate.verification", json!(false)),
            ("ssl.endpoint.identification.algorithm", json!("none")),
            ("ssl_verify", json!(false)),
            ("verify_certificates", json!(false)),
            ("insecure_skip_verify", json!(true)),
            ("TLS_INSECURE", json!(true)),
            ("ssl_ca_location", json!("/tmp/own-ca.pem")),
        ] {
            let mut config = json!({ "security_protocol": "ssl" });
            config[key] = value;
            assert_eq!(refusals(&config), [Some(KafkaSettingsError::TlsVerificationSetting); 2], "{key}");
        }
    }

    fn test_password() -> String {
        format!(
            "kafka-password-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("system time before UNIX_EPOCH")
                .as_nanos()
        )
    }

    fn scram(password: &str) -> Value {
        json!({
            "brokers": "93.184.216.34:9092",
            "security_protocol": "sasl_ssl",
            "sasl_mechanism": "SCRAM-SHA-512",
            "sasl_username": "svc",
            "sasl_password": password
        })
    }

    fn without(
        config: &Value,
        field: &str,
    ) -> Value {
        let mut config = config.clone();
        config
            .as_object_mut()
            .expect("object")
            .remove(field);
        config
    }

    #[test]
    fn kafka_sasl_mechanism_takes_plain_and_both_scram_forms() {
        for mechanism in ["PLAIN", "SCRAM-SHA-256", "SCRAM-SHA-512"] {
            for protocol in ["sasl_plaintext", "sasl_ssl"] {
                let mut config = scram("pw");
                config["security_protocol"] = json!(protocol);
                config["sasl_mechanism"] = json!(mechanism);
                let built = built(&config);
                assert_eq!(built.get("sasl.mechanism"), Some(mechanism), "{config}");
                assert_eq!(built.get("sasl.username"), Some("svc"), "{config}");
                assert_eq!(built.get("sasl.password"), Some("pw"), "{config}");
            }
        }
        let legacy_scram = built(&json!({
            "auth_type": "sasl", "sasl_mechanism": "SCRAM-SHA-256", "sasl_username": "svc", "sasl_password": "pw"
        }));
        assert_eq!(legacy_scram.get("security.protocol"), Some("SASL_PLAINTEXT"));
        assert_eq!(legacy_scram.get("sasl.mechanism"), Some("SCRAM-SHA-256"));

        let unbounded = "SCRAM-SHA-".repeat(1000);
        for mechanism in
            [json!("scram-sha-512"), json!("OAUTHBEARER"), json!("GSSAPI"), json!(""), json!(512), json!(unbounded)]
        {
            let mut config = scram("pw");
            config["sasl_mechanism"] = mechanism;
            assert_eq!(refusals(&config), [Some(KafkaSettingsError::UnknownSaslMechanism); 2], "{config}");
        }
        assert_eq!(
            refusals(&without(&scram("pw"), "sasl_mechanism")),
            [Some(KafkaSettingsError::MissingSaslMechanism); 2]
        );
        assert_eq!(
            KafkaSettingsError::UnknownSaslMechanism.to_string(),
            "sasl_mechanism must be one of PLAIN, SCRAM-SHA-256 or SCRAM-SHA-512"
        );
    }

    #[tokio::test]
    async fn the_kafka_password_comes_only_from_the_secrets_store() {
        use crate::secrets::store::memory::{MemorySecretsStore, secret};
        use crate::storage::integration_credentials::resolve_secret_references;

        let saved = json!({
            "security_protocol": "sasl_ssl",
            "sasl_mechanism": "SCRAM-SHA-512",
            "sasl_username": "svc",
            "sasl_password_secret_id": "kafka-password"
        });
        assert_eq!(check_saved_settings(&saved), Ok(()));
        let unreferenced = without(&saved, "sasl_password_secret_id");
        assert_eq!(check_saved_settings(&unreferenced), Err(KafkaSettingsError::MissingSaslPassword));
        for template in ["${KAFKA_PASSWORD}", " ${KAFKA_USER}${KAFKA_PASSWORD} "] {
            let mut literal = unreferenced.clone();
            literal["sasl_password"] = json!(template);
            assert_eq!(check_saved_settings(&literal), Err(KafkaSettingsError::LiteralSaslPassword), "{template}");
        }

        let password = test_password();
        let store: Arc<dyn crate::secrets::SecretsStore> =
            Arc::new(MemorySecretsStore::with(vec![secret("id-kafka", "kafka-password", &password, None)]));
        let mut resolved = saved.clone();
        resolve_secret_references(&mut resolved, None, Some(store))
            .await
            .expect("the reference resolves");
        assert_eq!(built(&resolved).get("sasl.password"), Some(password.as_str()));

        for unsent in [unreferenced, json!({ "auth_type": "sasl", "sasl_username": "svc" })] {
            assert_eq!(
                client_config("broker:9092", &unsent).err(),
                Some(KafkaSettingsError::MissingSaslPassword),
                "{unsent}"
            );
        }
    }

    fn headers(record: &FutureRecord<'_, str, str>) -> Option<Vec<(String, Option<Vec<u8>>)>> {
        use rdkafka::message::Headers;
        record
            .headers
            .as_ref()
            .map(|headers| {
                headers
                    .iter()
                    .map(|header| {
                        (
                            header.key.to_string(),
                            header
                                .value
                                .map(<[u8]>::to_vec),
                        )
                    })
                    .collect()
            })
    }

    #[test]
    fn a_kafka_record_carries_the_event_id_in_its_payload_and_no_header() {
        let event_id = "0b7d1c4e-6a52-4f0e-9a43-2f1b9b8c1d2e";
        let mut values = std::collections::HashMap::new();
        crate::integrations::event_stamp::EventStamp {
            event_id: event_id.to_string(),
            occurred_at: "2026-11-24T09:00:00+00:00".to_string(),
        }
        .insert_into(&mut values);
        let payload =
            crate::integrations::event_stamp::delivered(serde_json::json!({ "event_type": "pipe.error" }), &values)
                .to_string();

        let delivered = record("events", &payload, "integration-1");

        assert_eq!(headers(&delivered), None, "no record header carries the event id");
        let sent: Value = serde_json::from_str(
            delivered
                .payload
                .expect("a payload"),
        )
        .expect("a JSON payload");
        assert_eq!(sent["event_id"], event_id, "{sent}");
        assert_eq!(delivered.key, Some("integration-1"));
    }

    #[test]
    fn kafka_retriable_errors_are_transient() {
        use crate::integrations::delivery::{Failure, failure_of};

        for code in [
            RDKafkaErrorCode::MessageTimedOut,
            RDKafkaErrorCode::QueueFull,
            RDKafkaErrorCode::AllBrokersDown,
            RDKafkaErrorCode::BrokerTransportFailure,
            RDKafkaErrorCode::RequestTimedOut,
            RDKafkaErrorCode::OperationTimedOut,
            RDKafkaErrorCode::TimedOutQueue,
            RDKafkaErrorCode::LeaderNotAvailable,
            RDKafkaErrorCode::NotLeaderForPartition,
            RDKafkaErrorCode::BrokerNotAvailable,
            RDKafkaErrorCode::ReplicaNotAvailable,
            RDKafkaErrorCode::NetworkException,
            RDKafkaErrorCode::NotEnoughReplicas,
            RDKafkaErrorCode::NotEnoughReplicasAfterAppend,
        ] {
            let failed = send_failure(&KafkaError::MessageProduction(code), "Failed to send event to Kafka");
            assert_eq!(failure_of(&failed), Failure::Transient { retry_after: None }, "{code:?}");
        }
        for error in [
            KafkaError::MessageProduction(RDKafkaErrorCode::Authentication),
            KafkaError::MessageProduction(RDKafkaErrorCode::SaslAuthenticationFailed),
            KafkaError::MessageProduction(RDKafkaErrorCode::TopicAuthorizationFailed),
            KafkaError::MessageProduction(RDKafkaErrorCode::MessageSizeTooLarge),
            KafkaError::MessageProduction(RDKafkaErrorCode::UnknownTopicOrPartition),
            KafkaError::MessageProduction(RDKafkaErrorCode::InvalidMessage),
            KafkaError::MessageProduction(RDKafkaErrorCode::SSL),
            KafkaError::ClientCreation("refused".to_string()),
            KafkaError::Canceled,
        ] {
            let failed = send_failure(&error, "Failed to send event to Kafka");
            assert_eq!(failure_of(&failed), Failure::Permanent, "{error:?}");
        }

        let shown =
            send_failure(&KafkaError::MessageProduction(RDKafkaErrorCode::QueueFull), "Failed to send event to Kafka");
        assert_eq!(
            format!("{shown:#}"),
            "Failed to send event to Kafka: KafkaError (Message production error: QueueFull (Local: Queue full))"
        );
    }

    #[tokio::test]
    async fn the_kafka_password_is_never_logged_or_returned() {
        use crate::observability::log_capture::capture_logs;

        let password = test_password();

        assert!(!format!("{:?}", built(&scram(&password))).contains(&password));

        let nul_password = format!("{password}\0");
        let mut unknown_mechanism = scram(&password);
        unknown_mechanism["sasl_mechanism"] = json!("OAUTHBEARER");
        for (config, refusal) in [
            (scram(&nul_password), KafkaSettingsError::UnusableSaslPassword),
            (unknown_mechanism, KafkaSettingsError::UnknownSaslMechanism),
        ] {
            let (logs, (tested, delivered)) = capture_logs(async {
                (
                    KafkaPublisher
                        .test_connection("events", &json!({}), &config)
                        .await,
                    KafkaPublisher
                        .publish("events", &json!({}), &config, "integration-1")
                        .await,
                )
            })
            .await;
            for error in [tested.map(drop).unwrap_err(), delivered.unwrap_err()] {
                let shown = format!("{error:#} {error:?}");
                assert!(!shown.contains(&password), "{shown}");
                assert_eq!(error.downcast_ref::<KafkaSettingsError>(), Some(&refusal), "{shown}");
            }
            assert!(logs.contains("93.184.216.34:9092"), "the capture saw the sends: {logs}");
            assert!(!logs.contains(&password), "{logs}");
        }
    }
}
