//! What a model list publication changes in the installed catalog.
//!
//! It lists, per provider, the models the publication adds and whether the
//! provider is switched on. Only models of switched-on providers are counted:
//! an install adds the others disabled. It also lists the installed models the
//! publication newly marks deprecated or retired or omits so that the install
//! removes them, and the local edits to built-in models the install replaces.
//!
//! `llm_catalog_review.json`, next to `llm.json`, records when the last update
//! check succeeded, the update mode (whether the daily check installs a newer
//! publication itself or waits for a catalog editor), and the last publication
//! the check announced to catalog editors. The model catalog is appliance-wide,
//! so the record is too.

use std::collections::{BTreeSet, HashSet};
use std::path::PathBuf;
use std::sync::Mutex;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::refresh::{RefreshFailure, RefreshFailureKind, catalog_failure};
use super::store::{
    CatalogError, LlmProviderCatalog, ModelLifecycle, ModelStatus, awaits_approval, kept_when_omitted, model_lifecycle,
    write_file_atomically,
};

const RECORD_FILE: &str = "llm_catalog_review.json";

static RECORD_LOCK: Mutex<()> = Mutex::new(());

/// Whether the daily check installs a newer publication itself.
#[derive(Serialize, Deserialize, Debug, Default, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum UpdateMode {
    /// The check records and announces a newer publication; a catalog editor
    /// installs it.
    #[default]
    Manual,
    /// The check installs a newer publication behind the retirement guard.
    Automatic,
}

impl UpdateMode {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Manual => "manual",
            Self::Automatic => "automatic",
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ReviewRecord {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_checked_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub update_mode: UpdateMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub announced: Option<AnnouncedPublication>,
}

/// A publication the daily check gave its `available` notice for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct AnnouncedPublication {
    pub publication_sequence: u64,
    pub version_id: String,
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

/// Apply `change` to the stored record under [`RECORD_LOCK`] and write it back
/// atomically. Returns the record as it was before.
fn update_record(
    catalog: &LlmProviderCatalog,
    change: impl FnOnce(&mut ReviewRecord),
) -> Result<ReviewRecord, CatalogError> {
    let _guard = RECORD_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let previous = read_record(catalog)?;
    let mut record = previous.clone();
    change(&mut record);
    let path = record_path(catalog);
    let serialized = serde_json::to_vec_pretty(&record)
        .map_err(|e| CatalogError::Io(format!("failed to serialize the review record: {e}")))?;
    write_file_atomically(&path, &serialized)
        .map_err(|e| CatalogError::Io(format!("failed to write {}: {e}", path.display())))?;
    Ok(previous)
}

pub(crate) fn record_check(
    catalog: &LlmProviderCatalog,
    at: DateTime<Utc>,
) -> Result<(), CatalogError> {
    update_record(catalog, |record| record.last_checked_at = Some(at)).map(|_| ())
}

/// Store `mode` and return the mode it replaced.
pub(crate) fn set_update_mode(
    catalog: &LlmProviderCatalog,
    mode: UpdateMode,
) -> Result<UpdateMode, CatalogError> {
    update_record(catalog, |record| record.update_mode = mode).map(|previous| previous.update_mode)
}

pub(crate) fn record_announced(
    catalog: &LlmProviderCatalog,
    publication: AnnouncedPublication,
) -> Result<(), CatalogError> {
    update_record(catalog, |record| record.announced = Some(publication)).map(|_| ())
}

pub(super) fn text<'a>(
    document: &'a Value,
    key: &str,
) -> Option<&'a str> {
    document
        .get(key)
        .and_then(Value::as_str)
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub(crate) struct NewModel {
    pub value: String,
    pub name: String,
    /// A model can be published already deprecated or retired; the install
    /// adds it all the same.
    #[serde(flatten)]
    pub lifecycle: ModelLifecycle,
}

impl NewModel {
    /// A model published deprecated or retired is not offered as new.
    fn is_offered(&self) -> bool {
        self.lifecycle.status == ModelStatus::Active
    }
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

fn switched_on(provider: &Value) -> bool {
    provider
        .get("enabled")
        .and_then(Value::as_bool)
        != Some(false)
        && !awaits_approval(provider)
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
/// the same id, compared case-insensitively, does not, each with its
/// lifecycle. A provider not stored whose lowercased id is in `custom`, the
/// ids of `custom_llm.json`, is left out: the install skips it. Providers
/// adding no model are left out.
pub(crate) fn new_models(
    stored: &[Value],
    published: &[Value],
    custom: &HashSet<String>,
) -> Vec<ProviderNewModels> {
    published
        .iter()
        .filter_map(|provider| {
            let enum_value = text(provider, "enum_value")?;
            let stored = find_provider(stored, enum_value);
            if stored.is_none() && custom.contains(&enum_value.to_ascii_lowercase()) {
                return None;
            }
            let known = stored
                .map(model_values)
                .unwrap_or_default();
            let models: Vec<NewModel> = provider
                .get("models")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|model| {
                    let value = text(model, "value").filter(|value| !known.contains(value))?;
                    Some(NewModel {
                        value: value.to_string(),
                        name: text(model, "name")
                            .unwrap_or(value)
                            .to_string(),
                        lifecycle: model_lifecycle(model).unwrap_or_default(),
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

/// The new models a switched-on provider offers: deprecated and retired ones
/// are not counted.
pub(crate) fn counted_new_models(providers: &[ProviderNewModels]) -> usize {
    providers
        .iter()
        .filter(|provider| provider.switched_on)
        .flat_map(|provider| &provider.models)
        .filter(|model| model.is_offered())
        .count()
}

/// Run the checks an install applies to the downloaded `document` against
/// `catalog`, and return the providers an install would take now: a new
/// provider whose `default_base_url` fails the public-address check is left
/// out, as the install leaves it out. What a host resolves to can change, so
/// the answer holds for this call only. Never changes `llm.json`.
pub(crate) async fn installable_providers(
    catalog: &LlmProviderCatalog,
    document: &Value,
) -> Result<Vec<Value>, RefreshFailure> {
    let added = catalog
        .check_refresh(document)
        .await
        .map_err(catalog_failure)?;
    let mut providers = document
        .get("providers")
        .and_then(Value::as_array)
        .cloned()
        .ok_or_else(|| RefreshFailure::new(RefreshFailureKind::Validation, "the catalog has no providers array"))?;
    providers.retain(|provider| !added.leaves_out(provider));
    Ok(providers)
}

/// An installed model the publication newly marks deprecated or retired, or
/// omits so that the install removes it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct RemovedModel {
    /// Id of the stored provider.
    pub provider: String,
    pub provider_name: String,
    pub value: String,
    pub name: String,
    #[serde(flatten)]
    pub lifecycle: ModelLifecycle,
    /// The publication omits the model, so the install removes it from the
    /// catalog; its lifecycle is then `retired` without dates.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub omitted: bool,
}

impl RemovedModel {
    fn of(
        stored_provider: &Value,
        stored_model: &Value,
        lifecycle: ModelLifecycle,
        omitted: bool,
    ) -> Option<Self> {
        let provider = text(stored_provider, "enum_value")?;
        let value = text(stored_model, "value")?;
        Some(Self {
            provider: provider.to_string(),
            provider_name: text(stored_provider, "name")
                .unwrap_or(provider)
                .to_string(),
            value: value.to_string(),
            name: text(stored_model, "name")
                .unwrap_or(value)
                .to_string(),
            lifecycle,
            omitted,
        })
    }
}

pub(super) fn find_provider<'a>(
    stored: &'a [Value],
    enum_value: &str,
) -> Option<&'a Value> {
    stored
        .iter()
        .find(|stored| text(stored, "enum_value").is_some_and(|stored| stored.eq_ignore_ascii_case(enum_value)))
}

pub(super) fn find_model<'a>(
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
/// carry, and those it omits that the install removes: models omitted first,
/// then earliest retirement first. Models the appliance does not hold are
/// left out.
pub(crate) fn removed_models(
    stored: &[Value],
    published: &[Value],
) -> Vec<RemovedModel> {
    let mut removed: Vec<RemovedModel> = published
        .iter()
        .filter_map(|provider| Some((provider, find_provider(stored, text(provider, "enum_value")?)?)))
        .flat_map(|(provider, stored_provider)| {
            lifecycle_changes(provider, stored_provider).chain(omitted_models(provider, stored_provider))
        })
        .collect();
    removed.sort_by(|a, b| {
        let key = |m: &RemovedModel| {
            (
                !m.omitted,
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

fn models_of(provider: &Value) -> impl Iterator<Item = &Value> {
    provider
        .get("models")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
}

/// The stored models the `published` provider newly marks deprecated or retired.
fn lifecycle_changes<'a>(
    published: &'a Value,
    stored_provider: &'a Value,
) -> impl Iterator<Item = RemovedModel> + 'a {
    models_of(published).filter_map(move |model| {
        let lifecycle = model_lifecycle(model).ok()?;
        let stored_model = find_model(stored_provider, text(model, "value")?)?;
        let unchanged = model_lifecycle(stored_model).is_ok_and(|stored| stored == lifecycle);
        if lifecycle.status == ModelStatus::Active || unchanged {
            return None;
        }
        RemovedModel::of(stored_provider, stored_model, lifecycle, false)
    })
}

/// The stored models the `published` provider omits that the install removes.
fn omitted_models<'a>(
    published: &'a Value,
    stored_provider: &'a Value,
) -> impl Iterator<Item = RemovedModel> + 'a {
    models_of(stored_provider)
        .filter(|model| !kept_when_omitted(model))
        .filter(move |model| text(model, "value").is_some_and(|value| find_model(published, value).is_none()))
        .filter_map(move |model| {
            let lifecycle = ModelLifecycle {
                status: ModelStatus::Retired,
                ..ModelLifecycle::default()
            };
            RemovedModel::of(stored_provider, model, lifecycle, true)
        })
}

/// Provider documents carrying the published lifecycle of each `removed`
/// model, and every other model of `catalogs` as active, to find the Surfaces
/// that use the removed ones. A reference that names no provider then matches
/// a removed model only when no other provider lists the same model value.
pub(crate) fn lifecycle_providers(
    removed: &[RemovedModel],
    catalogs: &[&[Value]],
) -> Vec<Value> {
    let mut providers = removed_lifecycles(removed);
    let is_removed = |provider: &str, value: &str| {
        removed.iter().any(|model| {
            model
                .provider
                .eq_ignore_ascii_case(provider)
                && model.value == value
        })
    };
    for provider in catalogs
        .iter()
        .flat_map(|catalog| catalog.iter())
    {
        let Some(enum_value) = text(provider, "enum_value") else {
            continue;
        };
        let others: Vec<Value> = model_values(provider)
            .into_iter()
            .filter(|value| !is_removed(enum_value, value))
            .map(|value| json!({ "value": value }))
            .collect();
        if !others.is_empty() {
            providers.push(json!({ "enum_value": enum_value, "models": others }));
        }
    }
    providers
}

fn removed_lifecycles(removed: &[RemovedModel]) -> Vec<Value> {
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

/// A field of a stored built-in model that differed from the last installed
/// publication, a local edit, and that an install replaced.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub(crate) struct OverwrittenEdit {
    /// Id of the stored provider.
    pub provider: String,
    pub model: String,
    pub field: String,
}

/// The fields of each stored model that differ from the `baseline` (the last
/// installed publication) and that `published` replaces with another value.
/// The `enabled` switch carries over an install, so it is never replaced.
pub(crate) fn overwritten_edits(
    baseline: &[Value],
    stored: &[Value],
    published: &[Value],
) -> Vec<OverwrittenEdit> {
    let mut edits = BTreeSet::new();
    for provider in published {
        let Some(id) = text(provider, "enum_value") else {
            continue;
        };
        let (Some(stored_provider), Some(baseline_provider)) = (find_provider(stored, id), find_provider(baseline, id))
        else {
            continue;
        };
        let provider_id = text(stored_provider, "enum_value").unwrap_or(id);
        for model in provider
            .get("models")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let Some(value) = text(model, "value") else {
                continue;
            };
            let (Some(stored_model), Some(baseline_model)) =
                (find_model(stored_provider, value), find_model(baseline_provider, value))
            else {
                continue;
            };
            let fields: BTreeSet<&String> = [stored_model, baseline_model]
                .into_iter()
                .filter_map(Value::as_object)
                .flat_map(|fields| fields.keys())
                .filter(|field| field.as_str() != "enabled")
                .collect();
            for field in fields {
                let local = stored_model.get(field);
                if local != baseline_model.get(field) && model.get(field) != local {
                    edits.insert(OverwrittenEdit {
                        provider: provider_id.to_string(),
                        model: value.to_string(),
                        field: field.clone(),
                    });
                }
            }
        }
    }
    edits.into_iter().collect()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::llm_catalog::refresh::CatalogManifest;
    use crate::llm_catalog::store::sha256_hex;
    use serde_json::json;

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

    async fn fetch_published(
        catalog: &LlmProviderCatalog,
        manifest: &CatalogManifest,
        allow_insecure_source: bool,
    ) -> Result<Vec<Value>, RefreshFailure> {
        let document = crate::llm_catalog::refresh::download_catalog(manifest, allow_insecure_source).await?;
        installable_providers(catalog, &document).await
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

    #[test]
    fn the_record_keeps_the_last_check() {
        let directory = tempfile::tempdir().unwrap();
        let catalog = catalog(&directory);
        assert_eq!(read_record(&catalog).unwrap(), ReviewRecord::default());

        let at: DateTime<Utc> = "2026-12-01T08:00:00Z"
            .parse()
            .unwrap();
        record_check(&catalog, at).unwrap();

        assert_eq!(
            read_record(&catalog).unwrap(),
            ReviewRecord {
                last_checked_at: Some(at),
                update_mode: UpdateMode::Manual,
                announced: None,
            }
        );
    }

    #[test]
    fn test_an_announced_publication_is_recorded_beside_the_mode_and_last_check() {
        let directory = tempfile::tempdir().unwrap();
        let catalog = catalog(&directory);
        let at: DateTime<Utc> = "2026-12-01T08:00:00Z"
            .parse()
            .unwrap();
        record_check(&catalog, at).unwrap();
        set_update_mode(&catalog, UpdateMode::Automatic).unwrap();
        let publication = |sequence: u64| AnnouncedPublication {
            publication_sequence: sequence,
            version_id: format!("agent-stream:{sequence}"),
        };

        record_announced(&catalog, publication(2)).unwrap();
        record_announced(&catalog, publication(3)).unwrap();

        assert_eq!(
            read_record(&catalog).unwrap(),
            ReviewRecord {
                last_checked_at: Some(at),
                update_mode: UpdateMode::Automatic,
                announced: Some(publication(3)),
            }
        );
    }

    #[test]
    fn test_a_record_without_update_mode_reads_as_manual() {
        let directory = tempfile::tempdir().unwrap();
        let catalog = catalog(&directory);
        std::fs::write(record_path(&catalog), r#"{"last_checked_at":"2026-12-01T08:00:00Z"}"#).unwrap();

        assert_eq!(
            read_record(&catalog)
                .unwrap()
                .update_mode,
            UpdateMode::Manual
        );
    }

    #[test]
    fn test_a_written_update_mode_survives_a_reload_and_keeps_the_last_check() {
        let directory = tempfile::tempdir().unwrap();
        let at: DateTime<Utc> = "2026-12-01T08:00:00Z"
            .parse()
            .unwrap();
        record_check(&catalog(&directory), at).unwrap();

        assert_eq!(set_update_mode(&catalog(&directory), UpdateMode::Automatic).unwrap(), UpdateMode::Manual);
        let reloaded = LlmProviderCatalog::new(
            directory
                .path()
                .join("llm.json"),
            None,
        )
        .unwrap();
        assert_eq!(
            read_record(&reloaded).unwrap(),
            ReviewRecord {
                last_checked_at: Some(at),
                update_mode: UpdateMode::Automatic,
                announced: None,
            }
        );
        assert_eq!(set_update_mode(&reloaded, UpdateMode::Manual).unwrap(), UpdateMode::Automatic);
        assert_eq!(
            read_record(&reloaded)
                .unwrap()
                .update_mode,
            UpdateMode::Manual
        );
    }

    #[test]
    fn test_an_unknown_update_mode_is_an_error() {
        let directory = tempfile::tempdir().unwrap();
        let catalog = catalog(&directory);
        std::fs::write(record_path(&catalog), r#"{"update_mode":"sometimes"}"#).unwrap();

        assert!(matches!(read_record(&catalog), Err(CatalogError::Io(_))));
    }

    #[test]
    fn an_unreadable_record_is_an_error() {
        let directory = tempfile::tempdir().unwrap();
        let catalog = catalog(&directory);
        std::fs::write(record_path(&catalog), "not json").unwrap();

        assert!(matches!(read_record(&catalog), Err(CatalogError::Io(_))));
        assert!(record_check(&catalog, Utc::now()).is_err());
        assert!(set_update_mode(&catalog, UpdateMode::Automatic).is_err());
        assert!(
            record_announced(
                &catalog,
                AnnouncedPublication {
                    publication_sequence: 2,
                    version_id: "agent-stream:2".to_string(),
                }
            )
            .is_err()
        );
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

        let review = new_models(&stored, &published, &HashSet::new());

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

        let none = HashSet::new();
        assert_eq!(counted_new_models(&new_models(&stored, &published, &none)), 2);
        assert_eq!(counted_new_models(&new_models(&stored, &stored, &none)), 0);
    }

    #[test]
    fn a_model_published_deprecated_or_retired_is_listed_but_not_counted() {
        let stored = vec![provider("openai", &["gpt-4o"], json!({ "enabled": true }))];
        let mut published = provider("openai", &["gpt-4o", "gpt-5", "gpt-old", "gpt-gone"], json!({}));
        published["models"][2]["status"] = json!("deprecated");
        published["models"][2]["retires_at"] = json!("2027-01-15T00:00:00Z");
        published["models"][3]["status"] = json!("retired");

        let review = new_models(&stored, &[published], &HashSet::new());

        assert_eq!(values(&review), vec![("openai", true, true, vec!["gpt-5", "gpt-old", "gpt-gone"])]);
        assert_eq!(counted_new_models(&review), 1);
        assert_eq!(
            serde_json::to_value(&review[0].models[1]).unwrap(),
            json!({
                "value": "gpt-old",
                "name": "gpt-old name",
                "status": "deprecated",
                "retires_at": "2027-01-15T00:00:00Z",
            })
        );
        assert_eq!(
            review[0].models[2]
                .lifecycle
                .status,
            ModelStatus::Retired
        );
    }

    #[test]
    fn a_model_published_active_is_new() {
        let stored = vec![provider("openai", &["gpt-4o"], json!({}))];
        let mut published = provider("openai", &["gpt-4o", "gpt-5", "gpt-6"], json!({}));
        published["models"][1]["status"] = json!("active");

        let review = new_models(&stored, std::slice::from_ref(&published), &HashSet::new());
        assert_eq!(values(&review), vec![("openai", true, true, vec!["gpt-5", "gpt-6"])]);
        assert_eq!(counted_new_models(&review), 2);

        published["models"][1]["status"] = json!("deprecated");
        published["models"][2]["status"] = json!("retired");
        assert_eq!(counted_new_models(&new_models(&stored, &[published], &HashSet::new())), 0);
    }

    #[test]
    fn a_new_provider_a_custom_provider_shadows_is_left_out() {
        let stored = vec![provider("openai", &["gpt-4o"], json!({}))];
        let published = vec![
            provider("OpenAI", &["gpt-4o", "gpt-5"], json!({})),
            provider("NewCo", &["x1"], json!({})),
            provider("other", &["o1"], json!({})),
        ];
        let custom = HashSet::from(["openai".to_string(), "newco".to_string()]);

        let review = new_models(&stored, &published, &custom);

        assert_eq!(values(&review), vec![("OpenAI", true, true, vec!["gpt-5"]), ("other", false, false, vec!["o1"])]);
    }

    #[tokio::test]
    async fn the_published_catalog_is_read_only_when_it_matches_the_manifest() {
        let well = crate::llm_catalog::update_check::tests::Well::start().await;
        let _allowed = well.allow();
        let directory = tempfile::tempdir().unwrap();
        let catalog = catalog(&directory);
        let document = json!({ "providers": [provider("openai", &["gpt-4o", "gpt-5"], json!({}))] });
        let manifest = well.publish_document(2, &document);

        let providers = fetch_published(&catalog, &manifest, true)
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
        let refused = fetch_published(&catalog, &changed, true)
            .await
            .unwrap_err();
        assert_eq!(refused.kind, RefreshFailureKind::HashMismatch);

        let refused = fetch_published(&catalog, &manifest, false)
            .await
            .unwrap_err();
        assert_eq!(refused.kind, RefreshFailureKind::Validation);
    }

    #[tokio::test]
    async fn a_new_provider_an_install_leaves_out_is_left_out_of_the_published_providers() {
        let well = crate::llm_catalog::update_check::tests::Well::start().await;
        let _allowed = well.allow();
        let directory = tempfile::tempdir().unwrap();
        let catalog = catalog(&directory);
        let openai = provider("openai", &["gpt-4o", "gpt-5"], json!({}));
        let internal = provider("acme", &["a1"], json!({ "default_base_url": "http://10.0.0.5:8000" }));
        let manifest = well.publish_document(2, &json!({ "providers": [openai.clone(), internal] }));

        let providers = fetch_published(&catalog, &manifest, true)
            .await
            .unwrap();

        assert_eq!(providers, vec![openai]);
    }

    #[tokio::test]
    async fn a_published_catalog_without_providers_is_refused() {
        let well = crate::llm_catalog::update_check::tests::Well::start().await;
        let _allowed = well.allow();
        let directory = tempfile::tempdir().unwrap();
        let manifest = well.publish_document(2, &json!({ "models": [] }));

        let refused = fetch_published(&catalog(&directory), &manifest, true)
            .await
            .unwrap_err();
        assert_eq!(refused.kind, RefreshFailureKind::Validation);
    }

    #[tokio::test]
    async fn a_published_catalog_with_a_provider_without_models_is_refused() {
        let well = crate::llm_catalog::update_check::tests::Well::start().await;
        let _allowed = well.allow();
        let directory = tempfile::tempdir().unwrap();
        let catalog = catalog(&directory);
        let mut openai = provider("openai", &[], json!({}));
        openai
            .as_object_mut()
            .unwrap()
            .remove("models");
        let manifest = well.publish_document(2, &json!({ "providers": [openai] }));

        let refused = fetch_published(&catalog, &manifest, true)
            .await
            .unwrap_err();

        assert_eq!(refused.kind, RefreshFailureKind::Validation, "{}", refused.message);
        assert_eq!(
            catalog
                .list_providers()
                .unwrap()
                .len(),
            1
        );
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
    fn an_enabled_active_model_the_publication_omits_is_removed_first() {
        let mut stored_openai = provider("openai", &["gpt-4o", "gone", "off", "old", "o3"], json!({}));
        stored_openai["models"][2]["enabled"] = json!(false);
        stored_openai["models"][3]["status"] = json!("deprecated");
        let stored = vec![stored_openai, provider("azure", &["gpt-4o"], json!({}))];
        let mut published_openai = provider("openai", &["gpt-4o", "o3"], json!({}));
        published_openai["models"][1]["status"] = json!("retired");
        published_openai["models"][1]["retires_at"] = json!("2027-02-28T00:00:00Z");

        let removed = removed_models(&stored, &[published_openai]);

        let summary: Vec<(&str, &str, ModelStatus, bool)> = removed
            .iter()
            .map(|m| (m.provider.as_str(), m.value.as_str(), m.lifecycle.status, m.omitted))
            .collect();
        assert_eq!(
            summary,
            vec![("openai", "gone", ModelStatus::Retired, true), ("openai", "o3", ModelStatus::Retired, false)]
        );
        assert_eq!(removed[0].name, "gone name");
        assert_eq!(
            removed[0]
                .lifecycle
                .retires_at,
            None
        );
        let body = serde_json::to_value(&removed[0]).unwrap();
        assert_eq!(body["omitted"], true);
        assert_eq!(body["status"], "retired");
        assert!(
            serde_json::to_value(&removed[1])
                .unwrap()
                .get("omitted")
                .is_none()
        );
    }

    #[test]
    fn lifecycle_providers_mark_an_omitted_model_retired() {
        let stored = vec![provider("openai", &["gpt-4o", "gone"], json!({}))];
        let published = vec![provider("openai", &["gpt-4o"], json!({}))];

        let providers = lifecycle_providers(&removed_models(&stored, &published), &[stored.as_slice()]);

        let gone: Vec<&Value> = providers
            .iter()
            .flat_map(|provider| {
                provider["models"]
                    .as_array()
                    .unwrap()
            })
            .filter(|model| model["value"] == "gone")
            .collect();
        assert_eq!(gone.len(), 1);
        assert_eq!(gone[0]["status"], "retired");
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

        let providers = lifecycle_providers(&removed_models(&stored, &published), &[]);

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
        assert!(lifecycle_providers(&[], &[]).is_empty());
    }

    #[test]
    fn lifecycle_providers_list_every_other_catalog_model_as_active() {
        let stored = vec![provider("openai", &["gpt-4o", "gpt-5"], json!({}))];
        let mut published = stored.clone();
        published[0]["models"][0]["status"] = json!("deprecated");
        let catalog =
            vec![provider("OpenAI", &["gpt-4o", "gpt-5"], json!({})), provider("azure", &["gpt-4o"], json!({}))];

        let providers = lifecycle_providers(&removed_models(&stored, &published), &[catalog.as_slice()]);

        let mut entries: Vec<(String, String, Value)> = providers
            .iter()
            .flat_map(|provider| {
                provider["models"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|model| {
                        (
                            provider["enum_value"]
                                .as_str()
                                .unwrap()
                                .to_string(),
                            model["value"]
                                .as_str()
                                .unwrap()
                                .to_string(),
                            model["status"].clone(),
                        )
                    })
            })
            .collect();
        entries.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));
        assert_eq!(
            entries,
            vec![
                ("OpenAI".to_string(), "gpt-5".to_string(), Value::Null),
                ("azure".to_string(), "gpt-4o".to_string(), Value::Null),
                ("openai".to_string(), "gpt-4o".to_string(), json!("deprecated")),
            ]
        );
    }

    fn priced(
        input: f64,
        label: &str,
    ) -> Vec<Value> {
        vec![json!({ "enum_value": "openai", "models": [
            { "value": "gpt-4o", "name": label, "cost_per_1k_input": input, "enabled": true },
            { "value": "gpt-5", "name": "GPT-5", "cost_per_1k_input": 0.001 },
        ] })]
    }

    #[test]
    fn local_edits_the_install_replaces_are_listed() {
        let baseline = priced(0.002, "GPT-4o");
        let mut stored = priced(0.003, "GPT-4o");
        stored[0]["models"][0]["enabled"] = json!(false);
        stored[0]["models"][0]["notes"] = json!("ours");
        let published = priced(0.0025, "GPT-4o");

        assert_eq!(
            overwritten_edits(&baseline, &stored, &published),
            vec![
                OverwrittenEdit {
                    provider: "openai".into(),
                    model: "gpt-4o".into(),
                    field: "cost_per_1k_input".into(),
                },
                OverwrittenEdit {
                    provider: "openai".into(),
                    model: "gpt-4o".into(),
                    field: "notes".into(),
                },
            ]
        );
    }

    #[test]
    fn an_edit_the_publication_keeps_or_an_unedited_model_is_not_listed() {
        let baseline = priced(0.002, "GPT-4o");
        assert!(overwritten_edits(&baseline, &priced(0.003, "GPT-4o"), &priced(0.003, "GPT-4o")).is_empty());
        assert!(overwritten_edits(&baseline, &baseline, &priced(0.0025, "GPT 4o")).is_empty());
        assert!(overwritten_edits(&[], &priced(0.003, "GPT-4o"), &priced(0.0025, "GPT-4o")).is_empty());
    }
}
