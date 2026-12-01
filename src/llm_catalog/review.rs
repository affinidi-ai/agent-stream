//! Review of a waiting model list before it is installed.
//!
//! The review lists, per provider, the models the waiting publication adds
//! and whether the provider is switched on. Only models of switched-on
//! providers are counted: a refresh adds the others disabled. It also lists
//! the installed models the publication newly marks deprecated or retired.
//!
//! `llm_catalog_review.json`, next to `llm.json`, records when the last update
//! check succeeded and the `version_id` of the publication an administrator
//! put off with **Later**. The model catalog is appliance-wide, so the record
//! is too.

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Mutex;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::refresh::{CatalogManifest, RefreshFailure, RefreshFailureKind, download_catalog};
use super::store::{
    CatalogError, LlmProviderCatalog, ModelLifecycle, ModelStatus, awaits_approval, model_lifecycle,
    write_file_atomically,
};

const RECORD_FILE: &str = "llm_catalog_review.json";

static RECORD_LOCK: Mutex<()> = Mutex::new(());

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ReviewRecord {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_checked_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub later_version_id: Option<String>,
}

fn record_path(catalog: &LlmProviderCatalog) -> PathBuf {
    catalog
        .refresh_state_path()
        .with_file_name(RECORD_FILE)
}

pub(crate) fn read_record(catalog: &LlmProviderCatalog) -> Result<ReviewRecord, CatalogError> {
    let path = record_path(catalog);
    match std::fs::read(&path) {
        Ok(contents) => serde_json::from_slice(&contents)
            .map_err(|e| CatalogError::Io(format!("{} is not a valid review record: {e}", path.display()))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(ReviewRecord::default()),
        Err(e) => Err(CatalogError::Io(format!("failed to read {}: {e}", path.display()))),
    }
}

fn update_record(
    catalog: &LlmProviderCatalog,
    change: impl FnOnce(&mut ReviewRecord),
) -> Result<(), CatalogError> {
    let _guard = RECORD_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut record = read_record(catalog)?;
    change(&mut record);
    let path = record_path(catalog);
    let serialized = serde_json::to_vec_pretty(&record)
        .map_err(|e| CatalogError::Io(format!("failed to serialize the review record: {e}")))?;
    write_file_atomically(&path, &serialized)
        .map_err(|e| CatalogError::Io(format!("failed to write {}: {e}", path.display())))
}

pub(crate) fn record_check(
    catalog: &LlmProviderCatalog,
    at: DateTime<Utc>,
) -> Result<(), CatalogError> {
    update_record(catalog, |record| record.last_checked_at = Some(at))
}

pub(crate) fn put_off(
    catalog: &LlmProviderCatalog,
    version_id: &str,
) -> Result<(), CatalogError> {
    update_record(catalog, |record| record.later_version_id = Some(version_id.to_string()))
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub(crate) struct NewModel {
    pub value: String,
    pub name: String,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub(crate) struct ProviderNewModels {
    pub enum_value: String,
    pub name: String,
    /// Whether `llm.json` holds the provider; a new one is added switched off.
    pub installed: bool,
    pub switched_on: bool,
    pub models: Vec<NewModel>,
}

fn text<'a>(
    document: &'a Value,
    key: &str,
) -> Option<&'a str> {
    document
        .get(key)
        .and_then(Value::as_str)
}

fn switched_on(provider: &Value) -> bool {
    provider
        .get("enabled")
        .and_then(Value::as_bool)
        != Some(false)
        && !awaits_approval(provider)
}

/// A model published deprecated or retired is not offered as new.
fn is_offered(model: &Value) -> bool {
    !matches!(
        model_lifecycle(model).map(|lifecycle| lifecycle.status),
        Ok(ModelStatus::Deprecated | ModelStatus::Retired)
    )
}

fn model_values(provider: &Value) -> HashSet<&str> {
    provider
        .get("models")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|model| text(model, "value"))
        .collect()
}

/// The models each `published` provider lists that the `stored` provider with
/// the same id, compared case-insensitively, does not, leaving out models
/// published deprecated or retired. Providers adding no model are left out.
pub(crate) fn new_models(
    stored: &[Value],
    published: &[Value],
) -> Vec<ProviderNewModels> {
    published
        .iter()
        .filter_map(|provider| {
            let enum_value = text(provider, "enum_value")?;
            let stored = find_provider(stored, enum_value);
            let known = stored
                .map(model_values)
                .unwrap_or_default();
            let models: Vec<NewModel> = provider
                .get("models")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter(|model| is_offered(model))
                .filter_map(|model| {
                    let value = text(model, "value").filter(|value| !known.contains(value))?;
                    Some(NewModel {
                        value: value.to_string(),
                        name: text(model, "name")
                            .unwrap_or(value)
                            .to_string(),
                    })
                })
                .collect();
            (!models.is_empty()).then(|| ProviderNewModels {
                enum_value: enum_value.to_string(),
                name: stored
                    .and_then(|stored| text(stored, "name"))
                    .or_else(|| text(provider, "name"))
                    .unwrap_or(enum_value)
                    .to_string(),
                installed: stored.is_some(),
                switched_on: stored.is_some_and(switched_on),
                models,
            })
        })
        .collect()
}

/// An installed model the waiting publication newly marks deprecated or retired.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub(crate) struct RemovedModel {
    /// Id of the stored provider.
    pub provider: String,
    pub provider_name: String,
    pub value: String,
    pub name: String,
    #[serde(flatten)]
    pub lifecycle: ModelLifecycle,
}

fn find_provider<'a>(
    stored: &'a [Value],
    enum_value: &str,
) -> Option<&'a Value> {
    stored
        .iter()
        .find(|stored| text(stored, "enum_value").is_some_and(|stored| stored.eq_ignore_ascii_case(enum_value)))
}

fn find_model<'a>(
    provider: &'a Value,
    value: &str,
) -> Option<&'a Value> {
    provider
        .get("models")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .find(|model| text(model, "value") == Some(value))
}

/// The models a `stored` provider holds that the `published` one marks
/// deprecated or retired with a lifecycle the stored entry does not already
/// carry, earliest retirement first. Models the appliance does not hold are
/// left out: a refresh never offers them.
pub(crate) fn removed_models(
    stored: &[Value],
    published: &[Value],
) -> Vec<RemovedModel> {
    let mut removed: Vec<RemovedModel> = published
        .iter()
        .filter_map(|provider| Some((provider, find_provider(stored, text(provider, "enum_value")?)?)))
        .flat_map(|(provider, stored_provider)| {
            provider
                .get("models")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(move |model| {
                    let value = text(model, "value")?;
                    let lifecycle = model_lifecycle(model).ok()?;
                    let stored_model = find_model(stored_provider, value)?;
                    let unchanged = model_lifecycle(stored_model).is_ok_and(|stored| stored == lifecycle);
                    if lifecycle.status == ModelStatus::Active || unchanged {
                        return None;
                    }
                    let provider = text(stored_provider, "enum_value")?;
                    Some(RemovedModel {
                        provider: provider.to_string(),
                        provider_name: text(stored_provider, "name")
                            .unwrap_or(provider)
                            .to_string(),
                        value: value.to_string(),
                        name: text(stored_model, "name")
                            .unwrap_or(value)
                            .to_string(),
                        lifecycle,
                    })
                })
        })
        .collect();
    removed.sort_by(|a, b| {
        let key = |m: &RemovedModel| {
            (
                m.lifecycle
                    .retires_at
                    .is_none(),
                m.lifecycle.retires_at,
            )
        };
        key(a)
            .cmp(&key(b))
            .then_with(|| a.provider.cmp(&b.provider))
            .then_with(|| a.value.cmp(&b.value))
    });
    removed
}

/// Provider documents carrying only the published lifecycle of each `removed`
/// model, to find the Surfaces that use them.
pub(crate) fn lifecycle_providers(removed: &[RemovedModel]) -> Vec<Value> {
    let mut providers: Vec<Value> = Vec::new();
    for model in removed {
        let mut entry = serde_json::to_value(&model.lifecycle).unwrap_or_else(|_| json!({}));
        entry["value"] = json!(model.value);
        match providers
            .iter_mut()
            .find(|provider| text(provider, "enum_value") == Some(model.provider.as_str()))
        {
            Some(provider) => {
                if let Some(models) = provider["models"].as_array_mut() {
                    models.push(entry);
                }
            }
            None => providers.push(json!({ "enum_value": model.provider, "models": [entry] })),
        }
    }
    providers
}

pub(crate) fn counted_new_models(providers: &[ProviderNewModels]) -> usize {
    providers
        .iter()
        .filter(|provider| provider.switched_on)
        .map(|provider| provider.models.len())
        .sum()
}

/// Download the catalog `manifest` names with the checks a refresh applies and
/// return its providers. Never changes `llm.json`.
pub(crate) async fn fetch_published(
    manifest: &CatalogManifest,
    allow_insecure_source: bool,
) -> Result<Vec<Value>, RefreshFailure> {
    let mut document = download_catalog(manifest, allow_insecure_source).await?;
    document
        .get_mut("providers")
        .and_then(Value::as_array_mut)
        .map(std::mem::take)
        .ok_or_else(|| RefreshFailure {
            kind: RefreshFailureKind::Validation,
            message: "the catalog has no providers array".to_string(),
        })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::llm_catalog::store::sha256_hex;
    use axum::http::StatusCode;
    use axum::response::IntoResponse;
    use serde_json::json;
    use std::sync::{Arc, Mutex as StdMutex};

    /// A source serving one catalog at `/llm/v1/catalogues/c.json`.
    pub(crate) struct Source {
        pub base: String,
        catalog: Arc<StdMutex<Vec<u8>>>,
        server: tokio::task::JoinHandle<()>,
    }

    impl Drop for Source {
        fn drop(&mut self) {
            self.server.abort();
        }
    }

    impl Source {
        pub(crate) async fn start() -> Self {
            let catalog: Arc<StdMutex<Vec<u8>>> = Arc::default();
            let served = catalog.clone();
            let app = axum::Router::new().route(
                "/llm/v1/catalogues/c.json",
                axum::routing::get(move || {
                    let body = served.lock().unwrap().clone();
                    async move { (StatusCode::OK, body).into_response() }
                }),
            );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .unwrap();
            let address = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                axum::serve(listener, app)
                    .await
                    .unwrap()
            });
            Self {
                base: format!("http://{address}/llm/v1"),
                catalog,
                server,
            }
        }

        pub(crate) fn catalog_url(&self) -> String {
            format!("{}/catalogues/c.json", self.base)
        }

        /// Serve `document` and return the manifest that names it.
        pub(crate) fn publish(
            &self,
            sequence: u64,
            document: &Value,
        ) -> CatalogManifest {
            let bytes = serde_json::to_vec(document).unwrap();
            let manifest = manifest(sequence, &self.catalog_url(), &bytes);
            *self.catalog.lock().unwrap() = bytes;
            manifest
        }
    }

    pub(crate) fn manifest(
        sequence: u64,
        catalogue_url: &str,
        bytes: &[u8],
    ) -> CatalogManifest {
        CatalogManifest {
            schema_version: 1,
            publication_sequence: sequence,
            version_id: format!("agent-stream:{sequence}"),
            version: format!("1.0.{sequence}"),
            catalogue_url: catalogue_url.to_string(),
            sha256: sha256_hex(bytes),
            size_bytes: bytes.len() as u64,
            published_at: "2026-11-19T00:00:00Z"
                .parse()
                .unwrap(),
        }
    }

    pub(crate) fn provider(
        enum_value: &str,
        models: &[&str],
        extra: Value,
    ) -> Value {
        let mut provider = json!({
            "enum_value": enum_value,
            "name": enum_value.to_uppercase(),
            "default_base_url": "https://api.example.com/v1",
            "models": models.iter().map(|m| json!({ "name": format!("{m} name"), "value": m })).collect::<Vec<_>>(),
        });
        if let (Some(fields), Some(extra)) = (provider.as_object_mut(), extra.as_object()) {
            fields.extend(extra.clone());
        }
        provider
    }

    pub(crate) fn catalog(directory: &tempfile::TempDir) -> LlmProviderCatalog {
        let path = directory
            .path()
            .join("llm.json");
        std::fs::write(&path, json!({ "providers": [provider("openai", &["gpt-4o"], json!({}))] }).to_string())
            .unwrap();
        LlmProviderCatalog::new(path, None).unwrap()
    }

    pub(crate) fn write_publications(
        catalog: &LlmProviderCatalog,
        installed: Option<&CatalogManifest>,
        waiting: Option<&CatalogManifest>,
        rolled_back: bool,
    ) {
        let seen: Vec<&str> = installed
            .iter()
            .map(|m| m.version_id.as_str())
            .collect();
        std::fs::write(
            catalog.refresh_state_path(),
            json!({
                "manifest": installed,
                "pending_manifest": waiting,
                "seen_version_ids": seen,
                "rolled_back": rolled_back,
            })
            .to_string(),
        )
        .unwrap();
    }

    fn values(providers: &[ProviderNewModels]) -> Vec<(&str, bool, bool, Vec<&str>)> {
        providers
            .iter()
            .map(|p| {
                (
                    p.enum_value.as_str(),
                    p.installed,
                    p.switched_on,
                    p.models
                        .iter()
                        .map(|m| m.value.as_str())
                        .collect(),
                )
            })
            .collect()
    }

    #[test]
    fn only_new_models_of_switched_on_providers_are_counted() {
        let stored = vec![
            provider("openai", &["gpt-4o"], json!({})),
            provider("anthropic", &["claude-3"], json!({ "enabled": false })),
            provider("mistral", &["m1"], json!({ "enabled": false, "added_by_refresh": true })),
            provider("cohere", &["c1"], json!({ "added_by_refresh": true })),
            provider("gemini", &["g1"], json!({ "enabled": true })),
        ];
        let published = vec![
            provider("OpenAI", &["gpt-4o", "gpt-5"], json!({})),
            provider("anthropic", &["claude-3", "claude-4"], json!({})),
            provider("mistral", &["m1", "m2"], json!({})),
            provider("cohere", &["c1", "c2"], json!({})),
            provider("gemini", &["g1"], json!({})),
            provider("newco", &["x1", "x2"], json!({})),
        ];

        let review = new_models(&stored, &published);

        assert_eq!(
            values(&review),
            vec![
                ("OpenAI", true, true, vec!["gpt-5"]),
                ("anthropic", true, false, vec!["claude-4"]),
                ("mistral", true, false, vec!["m2"]),
                ("cohere", true, false, vec!["c2"]),
                ("newco", false, false, vec!["x1", "x2"]),
            ]
        );
        assert_eq!(review[0].name, "OPENAI");
        assert_eq!(review[0].models[0].name, "gpt-5 name");
        assert_eq!(counted_new_models(&review), 1);
    }

    #[test]
    fn a_switched_on_provider_counts_its_new_models() {
        let stored = vec![provider("mistral", &["m1"], json!({ "enabled": true }))];
        let published = vec![provider("mistral", &["m1", "m2", "m3"], json!({}))];

        assert_eq!(counted_new_models(&new_models(&stored, &published)), 2);
        assert_eq!(counted_new_models(&new_models(&stored, &stored)), 0);
    }

    #[test]
    fn the_record_keeps_the_check_and_the_put_off_version_apart() {
        let directory = tempfile::tempdir().unwrap();
        let catalog = catalog(&directory);
        assert_eq!(read_record(&catalog).unwrap(), ReviewRecord::default());

        let at: DateTime<Utc> = "2026-12-01T08:00:00Z"
            .parse()
            .unwrap();
        record_check(&catalog, at).unwrap();
        put_off(&catalog, "agent-stream:5").unwrap();

        assert_eq!(
            read_record(&catalog).unwrap(),
            ReviewRecord {
                last_checked_at: Some(at),
                later_version_id: Some("agent-stream:5".to_string()),
            }
        );
    }

    #[test]
    fn an_unreadable_record_is_an_error() {
        let directory = tempfile::tempdir().unwrap();
        let catalog = catalog(&directory);
        std::fs::write(record_path(&catalog), "not json").unwrap();

        assert!(matches!(read_record(&catalog), Err(CatalogError::Io(_))));
        assert!(put_off(&catalog, "agent-stream:5").is_err());
    }

    #[test]
    fn a_model_published_deprecated_or_retired_is_not_new() {
        let stored = vec![provider("openai", &["gpt-4o"], json!({ "enabled": true }))];
        let mut published = provider("openai", &["gpt-4o", "gpt-5", "gpt-old", "gpt-gone"], json!({}));
        published["models"][2]["status"] = json!("deprecated");
        published["models"][3]["status"] = json!("retired");

        let review = new_models(&stored, &[published]);

        assert_eq!(values(&review), vec![("openai", true, true, vec!["gpt-5"])]);
        assert_eq!(counted_new_models(&review), 1);
    }

    #[test]
    fn a_model_published_active_is_new() {
        let stored = vec![provider("openai", &["gpt-4o"], json!({}))];
        let mut published = provider("openai", &["gpt-4o", "gpt-5", "gpt-6"], json!({}));
        published["models"][1]["status"] = json!("active");

        let review = new_models(&stored, &[published.clone()]);
        assert_eq!(values(&review), vec![("openai", true, true, vec!["gpt-5", "gpt-6"])]);
        assert_eq!(counted_new_models(&review), 2);

        published["models"][1]["status"] = json!("deprecated");
        published["models"][2]["status"] = json!("retired");
        assert!(new_models(&stored, &[published]).is_empty());
    }

    #[test]
    fn an_installed_model_newly_deprecated_or_retired_is_removed() {
        let mut stored_openai = provider("openai", &["gpt-4o", "o4-mini", "o3", "gpt-old"], json!({}));
        stored_openai["models"][3]["status"] = json!("deprecated");
        stored_openai["models"][3]["retires_at"] = json!("2027-01-15T00:00:00Z");
        let stored = vec![stored_openai, provider("anthropic", &["claude-3"], json!({ "enabled": false }))];

        let mut published_openai = provider("OpenAI", &["gpt-4o", "o4-mini", "o3", "gpt-old", "gpt-new"], json!({}));
        published_openai["models"][1]["status"] = json!("deprecated");
        published_openai["models"][1]["retires_at"] = json!("2027-03-31T00:00:00Z");
        published_openai["models"][1]["replacement"] = json!("gpt-4o");
        published_openai["models"][2]["status"] = json!("retired");
        published_openai["models"][2]["retires_at"] = json!("2027-02-28T00:00:00Z");
        published_openai["models"][3]["status"] = json!("deprecated");
        published_openai["models"][3]["retires_at"] = json!("2027-01-15T00:00:00Z");
        published_openai["models"][4]["status"] = json!("deprecated");
        published_openai["models"][4]["retires_at"] = json!("2027-01-01T00:00:00Z");
        let mut published_anthropic = provider("anthropic", &["claude-3"], json!({}));
        published_anthropic["models"][0]["status"] = json!("deprecated");
        published_anthropic["models"][0]["retires_at"] = json!("2027-06-30T00:00:00Z");
        let published = vec![published_openai, published_anthropic, provider("newco", &["x1"], json!({}))];

        let removed = removed_models(&stored, &published);

        let summary: Vec<(&str, &str, &str, ModelStatus)> = removed
            .iter()
            .map(|m| (m.provider.as_str(), m.provider_name.as_str(), m.value.as_str(), m.lifecycle.status))
            .collect();
        assert_eq!(
            summary,
            vec![
                ("openai", "OPENAI", "o3", ModelStatus::Retired),
                ("openai", "OPENAI", "o4-mini", ModelStatus::Deprecated),
                ("anthropic", "ANTHROPIC", "claude-3", ModelStatus::Deprecated),
            ]
        );
        assert_eq!(removed[1].name, "o4-mini name");
        assert_eq!(
            removed[1]
                .lifecycle
                .replacement
                .as_deref(),
            Some("gpt-4o")
        );
        let body = serde_json::to_value(&removed[1]).unwrap();
        assert_eq!(body["status"], "deprecated");
        assert_eq!(body["retires_at"], "2027-03-31T00:00:00Z");
    }

    #[test]
    fn a_publication_without_lifecycle_changes_removes_nothing() {
        let stored = vec![provider("openai", &["gpt-4o", "o4-mini"], json!({}))];
        let mut published = provider("openai", &["gpt-4o", "o4-mini"], json!({}));
        published["models"][1]["status"] = json!("active");

        assert!(removed_models(&stored, &[published]).is_empty());
        assert!(removed_models(&stored, &stored).is_empty());
        assert!(removed_models(&[], &stored).is_empty());
    }

    #[test]
    fn lifecycle_providers_group_the_removed_models_by_provider() {
        let stored =
            vec![provider("openai", &["o3", "o4-mini"], json!({})), provider("anthropic", &["claude-3"], json!({}))];
        let mut published = stored.clone();
        for (provider, model) in [(0, 0), (0, 1), (1, 0)] {
            published[provider]["models"][model]["status"] = json!("deprecated");
            published[provider]["models"][model]["retires_at"] = json!("2027-01-15T00:00:00Z");
        }

        let providers = lifecycle_providers(&removed_models(&stored, &published));

        assert_eq!(providers.len(), 2);
        assert_eq!(providers[0]["enum_value"], "anthropic");
        assert_eq!(providers[0]["models"][0]["value"], "claude-3");
        assert_eq!(providers[1]["enum_value"], "openai");
        let values: Vec<&str> = providers[1]["models"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|m| m["value"].as_str())
            .collect();
        assert_eq!(values, vec!["o3", "o4-mini"]);
        assert_eq!(providers[1]["models"][1]["status"], "deprecated");
        assert!(lifecycle_providers(&[]).is_empty());
    }

    #[tokio::test]
    async fn the_published_catalog_is_read_only_when_it_matches_the_manifest() {
        let source = Source::start().await;
        let _allowed = crate::url_validation::test_service_endpoints::allow(&[source.catalog_url()]);
        let document = json!({ "providers": [provider("openai", &["gpt-4o", "gpt-5"], json!({}))] });
        let manifest = source.publish(2, &document);

        let providers = fetch_published(&manifest, true)
            .await
            .unwrap();
        assert_eq!(
            providers,
            document["providers"]
                .as_array()
                .unwrap()
                .clone()
        );

        let mut changed = manifest.clone();
        changed.sha256 = "0".repeat(64);
        let refused = fetch_published(&changed, true)
            .await
            .unwrap_err();
        assert_eq!(refused.kind, RefreshFailureKind::HashMismatch);

        let refused = fetch_published(&manifest, false)
            .await
            .unwrap_err();
        assert_eq!(refused.kind, RefreshFailureKind::Validation);
    }
}
