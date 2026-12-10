//! Install a published built-in catalog.
//!
//! `llm_catalog.refresh_url` names a small manifest. It carries a publication
//! sequence that never goes backwards, a `version_id` used once, and the URL,
//! SHA-256 and size of the catalog file. The refresh downloads the manifest,
//! refuses an older, replayed or changed publication, downloads the catalog,
//! checks its size and hash, and merges it into `llm.json`
//! ([`LlmProviderCatalog::refresh_builtin`]). The accepted manifest, its ETag
//! and every `version_id` seen are kept in `llm_catalog_refresh.json` next to
//! `llm.json`, with the SHA-256 of the `llm.json` it installed; when `llm.json`
//! no longer matches that hash, the next refresh installs the accepted
//! publication again instead of reporting it unchanged. The publication is
//! recorded, marked rolled back, before the
//! catalog is installed and the mark is cleared after, so a crash in between
//! installs it again on the next refresh. A rollback of the catalog keeps that
//! record, so an older publication stays refused, but marks it rolled back, so
//! the next refresh installs the accepted publication again. Refreshes and
//! rollbacks hold [`LlmProviderCatalog::refresh_lock`], so they run one at a
//! time. A publication may not jump more than [`MAX_SEQUENCE_STEP`] past the
//! accepted sequence; an appliance pinned by a wrong sequence is recovered
//! with [`reset_sequence`], which keeps every `version_id` seen refused.
//!
//! [`CatalogRefresher::check_for_update`] reads the manifest only. It applies
//! the same transport and manifest checks, and records as pending a
//! publication the refresh would accept that is newer than the accepted one.
//! It keeps its own ETag, so a check never makes a refresh skip the download.
//!
//! [`CatalogRefresher::refresh_guarded`] runs an [`InstallGuard`] on the
//! downloaded catalog before anything is written; a refusal leaves `llm.json`
//! and the record untouched. After each install the downloaded catalog is kept
//! in `llm_catalog_published.json` next to `llm.json`, so the next install can
//! tell local edits to built-in models apart from the publisher's values. A
//! rollback removes it, since `llm.json` no longer matches it.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::{DateTime, Utc};
use reqwest::header::{ETAG, IF_NONE_MATCH};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use url::Url;

use super::guards::{GuardRefusal, HoldReason, retirement_lead_text};
use super::review::{OverwrittenEdit, RemovedModel, overwritten_edits, removed_models};
use super::store::{BuiltinRefresh, CatalogError, LlmProviderCatalog, sha256_hex, write_file_atomically};

const PUBLISHED_FILE: &str = "llm_catalog_published.json";

/// A check of the manifest the source serves (first), and of the stored
/// built-in providers (second) against the downloaded ones (third), run before
/// an install writes anything.
pub(crate) type InstallGuard<'a> =
    &'a (dyn Fn(&CatalogManifest, &[Value], &[Value]) -> Result<(), GuardRefusal> + Send + Sync);

const MAX_MANIFEST_BYTES: usize = 64 * 1024;
/// The largest catalog the refresh accepts. The published catalog is a few
/// hundred kilobytes; anything near this size is not a catalog.
const MAX_CATALOG_BYTES: usize = 8 * 1024 * 1024;
const MANIFEST_TIMEOUT: Duration = Duration::from_secs(10);
const CATALOG_TIMEOUT: Duration = Duration::from_secs(30);
const MANIFEST_SCHEMA_VERSION: u32 = 1;
/// The longest manifest `version_id` and `version`; both reach logs and notices.
const MAX_MANIFEST_TEXT_CHARS: usize = 128;
/// The furthest a publication may move past the accepted sequence. A bigger
/// jump is a typo or a hostile publication that would refuse every later one.
const MAX_SEQUENCE_STEP: u64 = 1_000_000;
/// The highest sequence a first publication may carry.
const MAX_FIRST_SEQUENCE: u64 = 1 << 32;

/// The published manifest at `llm_catalog.refresh_url`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct CatalogManifest {
    pub schema_version: u32,
    pub publication_sequence: u64,
    pub version_id: String,
    pub version: String,
    pub catalogue_url: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub published_at: DateTime<Utc>,
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct RefreshState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    manifest: Option<CatalogManifest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    etag: Option<String>,
    #[serde(default)]
    seen_version_ids: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    rolled_back: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    installed_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sequence_floor: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_manifest: Option<CatalogManifest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    check_etag: Option<String>,
}

impl RefreshState {
    /// Whether `llm.json` is still the catalog the accepted publication
    /// installed. A record without the installed hash never matches, so the
    /// next refresh installs the publication again and records it.
    fn installed_in_step(
        &self,
        catalog: &LlmProviderCatalog,
    ) -> bool {
        self.installed_sha256
            .is_some()
            && self.installed_sha256 == installed_sha256(catalog)
    }
}

/// SHA-256 of `llm.json` as it is on disk now, or `None` when it cannot be
/// read.
fn installed_sha256(catalog: &LlmProviderCatalog) -> Option<String> {
    catalog
        .read_builtin_bytes()
        .map(|bytes| sha256_hex(&bytes))
}

/// What an install changed, read before `llm.json` was replaced.
#[derive(Clone, Debug, Default)]
pub(crate) struct InstallChanges {
    /// Installed models the publication newly marks deprecated or retired,
    /// and those it omits that the install removed (`omitted`).
    pub removed: Vec<RemovedModel>,
    /// Local edits to built-in models the install replaced. Empty when no
    /// earlier install left its published catalog to compare with.
    pub overwritten: Vec<OverwrittenEdit>,
}

#[derive(Clone, Debug)]
pub(crate) enum RefreshOutcome {
    Updated { manifest: CatalogManifest, refresh: BuiltinRefresh, changes: InstallChanges },
    Unchanged { manifest: CatalogManifest },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RefreshFailureKind {
    Transport,
    Validation,
    Rollback,
    HashMismatch,
    Storage,
    /// The stored catalog, not the source, stops the install.
    Conflict,
    /// An [`InstallGuard`] held the publication back for a retirement.
    RetirementGuard,
    /// An [`InstallGuard`] found the update mode switched to manual.
    ManualMode,
    /// An [`InstallGuard`] found the source serving a publication other than
    /// the one to install.
    Superseded,
}

/// A publication an [`InstallGuard`] held back, and why.
#[derive(Debug)]
pub(crate) struct HeldBack {
    pub manifest: CatalogManifest,
    pub refusal: GuardRefusal,
}

#[derive(Debug)]
pub(crate) struct RefreshFailure {
    pub kind: RefreshFailureKind,
    pub message: String,
    pub held_back: Option<Box<HeldBack>>,
}

impl RefreshFailure {
    pub(crate) fn new(
        kind: RefreshFailureKind,
        message: impl Into<String>,
    ) -> Self {
        Self {
            kind,
            message: message.into(),
            held_back: None,
        }
    }

    fn held_back(
        manifest: CatalogManifest,
        refusal: GuardRefusal,
    ) -> Self {
        let (kind, message) = match refusal.reason {
            HoldReason::Retirement => (
                RefreshFailureKind::RetirementGuard,
                format!(
                    "the model list retires {}, used by a Surface, within {}",
                    refusal.models.join(", "),
                    retirement_lead_text()
                ),
            ),
            HoldReason::ManualMode => {
                (RefreshFailureKind::ManualMode, "the update mode was switched to manual".to_string())
            }
            HoldReason::Superseded => (
                RefreshFailureKind::Superseded,
                format!("the source now serves publication {}, not the pending one", manifest.publication_sequence),
            ),
        };
        Self {
            kind,
            message,
            held_back: Some(Box::new(HeldBack { manifest, refusal })),
        }
    }
}

pub(crate) fn catalog_failure(e: CatalogError) -> RefreshFailure {
    match e {
        CatalogError::Validation(message) => validation(message),
        CatalogError::Conflict(message) => RefreshFailure::new(RefreshFailureKind::Conflict, message),
        other => RefreshFailure::new(RefreshFailureKind::Storage, other.to_string()),
    }
}

/// What an update check found.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct UpdateCheck {
    /// The newest publication the refresh would accept that is newer than the
    /// accepted one.
    pub pending: Option<CatalogManifest>,
    /// The source answered not modified to the ETag of the last check.
    pub not_modified: bool,
}

enum ManifestFetch {
    NotModified,
    Fetched { manifest: CatalogManifest, etag: Option<String> },
}

fn failure_label(kind: RefreshFailureKind) -> &'static str {
    match kind {
        RefreshFailureKind::Transport => "transport_failure",
        RefreshFailureKind::Validation => "validation_failure",
        RefreshFailureKind::Rollback => "rollback_rejection",
        RefreshFailureKind::HashMismatch => "hash_mismatch",
        RefreshFailureKind::Storage => "storage_failure",
        RefreshFailureKind::Conflict => "conflict",
        RefreshFailureKind::RetirementGuard => "retirement_guard",
        RefreshFailureKind::ManualMode => "manual_mode",
        RefreshFailureKind::Superseded => "superseded",
    }
}

fn result_label(result: &Result<RefreshOutcome, RefreshFailure>) -> &'static str {
    match result {
        Ok(RefreshOutcome::Updated { .. }) => "updated",
        Ok(RefreshOutcome::Unchanged { .. }) => "unchanged",
        Err(failure) => failure_label(failure.kind),
    }
}

fn check_label(result: &Result<UpdateCheck, RefreshFailure>) -> &'static str {
    match result {
        Ok(UpdateCheck { not_modified: true, .. }) => "not_modified",
        Ok(UpdateCheck { pending: Some(_), .. }) => "update_available",
        Ok(UpdateCheck { pending: None, .. }) => "up_to_date",
        Err(failure) => failure_label(failure.kind),
    }
}

/// Runs refreshes against the configured manifest URL.
pub(crate) struct CatalogRefresher {
    manifest_url: String,
    allow_insecure_source: bool,
}

impl CatalogRefresher {
    pub(crate) fn new(
        manifest_url: String,
        allow_insecure_source: bool,
        catalog: &LlmProviderCatalog,
    ) -> Self {
        match load_state(&catalog.refresh_state_path()) {
            Ok(state) => {
                if let Some(manifest) = &state.manifest {
                    crate::metrics::backends::prometheus::LLM_CATALOG_PUBLICATION_SEQUENCE
                        .set(manifest.publication_sequence as f64);
                }
                if let Some(manifest) = state
                    .pending_manifest
                    .as_ref()
                    .or(state.manifest.as_ref())
                {
                    crate::metrics::backends::prometheus::LLM_CATALOG_AVAILABLE_SEQUENCE
                        .set(manifest.publication_sequence as f64);
                }
                warn_if_unrecorded(catalog, &state);
            }
            Err(failure) => tracing::error!(
                error = %failure.message,
                "Built-in LLM catalog refresh record cannot be read; every refresh is refused until it is repaired"
            ),
        }
        Self {
            manifest_url,
            allow_insecure_source,
        }
    }

    /// Whether downloads may reach a plain http or private-network mirror.
    pub(crate) fn allows_insecure_source(&self) -> bool {
        self.allow_insecure_source
    }

    #[cfg(test)]
    pub(crate) async fn refresh(
        &self,
        catalog: &LlmProviderCatalog,
    ) -> Result<RefreshOutcome, RefreshFailure> {
        self.run_refresh(catalog, None)
            .await
    }

    /// A refresh that runs `guard` on the downloaded catalog before anything
    /// is written, and refuses the install when it objects.
    pub(crate) async fn refresh_guarded(
        &self,
        catalog: &LlmProviderCatalog,
        guard: InstallGuard<'_>,
    ) -> Result<RefreshOutcome, RefreshFailure> {
        self.run_refresh(catalog, Some(guard))
            .await
    }

    async fn run_refresh(
        &self,
        catalog: &LlmProviderCatalog,
        guard: Option<InstallGuard<'_>>,
    ) -> Result<RefreshOutcome, RefreshFailure> {
        let _guard = catalog
            .refresh_lock()
            .lock()
            .await;
        let result = self
            .refresh_inner(catalog, guard)
            .await;
        let label = result_label(&result);
        crate::metrics::backends::prometheus::LLM_CATALOG_REFRESH
            .with_label_values(&[label])
            .inc();
        let sequence = match &result {
            Ok(RefreshOutcome::Updated { manifest, .. } | RefreshOutcome::Unchanged { manifest }) => {
                crate::metrics::backends::prometheus::LLM_CATALOG_PUBLICATION_SEQUENCE
                    .set(manifest.publication_sequence as f64);
                clear_accepted_pending(catalog, manifest.publication_sequence);
                Some(manifest.publication_sequence)
            }
            Err(failure) => {
                match failure.kind {
                    RefreshFailureKind::HashMismatch | RefreshFailureKind::Rollback => {
                        tracing::error!(outcome = label, error = %failure.message, "Built-in LLM catalog refresh refused");
                    }
                    _ => {
                        tracing::warn!(outcome = label, error = %failure.message, "Built-in LLM catalog refresh refused")
                    }
                }
                None
            }
        };
        tracing::info!(outcome = label, publication_sequence = sequence, "Built-in LLM catalog refresh completed");
        result
    }

    /// Read the manifest only and record whether it names a publication the
    /// refresh would accept that is newer than the accepted one. Never
    /// downloads the catalog or changes `llm.json`. Waits for a running
    /// refresh.
    pub(crate) async fn check_for_update(
        &self,
        catalog: &LlmProviderCatalog,
    ) -> Result<UpdateCheck, RefreshFailure> {
        let _guard = catalog
            .refresh_lock()
            .lock()
            .await;
        let result = self
            .check_inner(catalog)
            .await;
        let label = check_label(&result);
        crate::metrics::backends::prometheus::LLM_CATALOG_CHECK
            .with_label_values(&[label])
            .inc();
        match &result {
            Ok(check) => tracing::info!(
                outcome = label,
                publication_sequence = check
                    .pending
                    .as_ref()
                    .map(|manifest| manifest.publication_sequence),
                "Built-in LLM catalog update check completed"
            ),
            Err(failure) => {
                tracing::warn!(outcome = label, error = %failure.message, "Built-in LLM catalog update check refused")
            }
        }
        result
    }

    async fn check_inner(
        &self,
        catalog: &LlmProviderCatalog,
    ) -> Result<UpdateCheck, RefreshFailure> {
        let manifest_url = checked_source(&self.manifest_url).await?;
        let state_path = catalog.refresh_state_path();
        let mut state = load_state(&state_path)?;
        let sent = state.check_etag.clone();
        let (pending, not_modified) = match self
            .fetch_manifest(&manifest_url, sent.as_deref())
            .await?
        {
            ManifestFetch::NotModified => {
                if sent.is_none() {
                    return Err(validation(
                        "the manifest source answered not modified to a request that sent no ETag".to_string(),
                    ));
                }
                let pending = state
                    .pending_manifest
                    .clone()
                    .filter(|manifest| is_update(&state, manifest).unwrap_or(false));
                (pending, true)
            }
            ManifestFetch::Fetched { manifest, etag } => {
                validate_manifest(&manifest, &manifest_url, self.allow_insecure_source).map_err(validation)?;
                let newer = is_update(&state, &manifest)
                    .map_err(|message| RefreshFailure::new(RefreshFailureKind::Rollback, message))?;
                crate::metrics::backends::prometheus::LLM_CATALOG_AVAILABLE_SEQUENCE
                    .set(manifest.publication_sequence as f64);
                state.check_etag = etag;
                (newer.then_some(manifest), false)
            }
        };
        if !not_modified || pending != state.pending_manifest {
            state.pending_manifest = pending.clone();
            save_state(&state_path, &state)?;
        }
        Ok(UpdateCheck { pending, not_modified })
    }

    /// Download and parse the manifest, sending `if_none_match` when given.
    /// The caller validates it.
    async fn fetch_manifest(
        &self,
        manifest_url: &Url,
        if_none_match: Option<&str>,
    ) -> Result<ManifestFetch, RefreshFailure> {
        let mut request = source_client(self.allow_insecure_source, MANIFEST_TIMEOUT)?.get(manifest_url.clone());
        if let Some(etag) = if_none_match {
            request = request.header(IF_NONE_MATCH, etag);
        }
        let response = request
            .send()
            .await
            .map_err(|e| transport(format!("failed to fetch the catalog manifest: {}", e.without_url())))?;
        if response.status() == reqwest::StatusCode::NOT_MODIFIED {
            return Ok(ManifestFetch::NotModified);
        }
        if !response.status().is_success() {
            return Err(transport(format!("the manifest source returned HTTP {}", response.status())));
        }
        let etag = response
            .headers()
            .get(ETAG)
            .and_then(|value| value.to_str().ok())
            .map(str::to_string);
        let body = crate::http_client::read_capped(response, MAX_MANIFEST_BYTES)
            .await
            .map_err(|e| transport(format!("catalog manifest: {e}")))?;
        let manifest =
            serde_json::from_slice(&body).map_err(|e| validation(format!("the catalog manifest is not valid: {e}")))?;
        Ok(ManifestFetch::Fetched { manifest, etag })
    }

    async fn refresh_inner(
        &self,
        catalog: &LlmProviderCatalog,
        guard: Option<InstallGuard<'_>>,
    ) -> Result<RefreshOutcome, RefreshFailure> {
        let manifest_url = checked_source(&self.manifest_url).await?;
        let state_path = catalog.refresh_state_path();
        let mut state = load_state(&state_path)?;
        warn_if_unrecorded(catalog, &state);
        let in_step = !state.rolled_back && state.installed_in_step(catalog);

        let conditional = state
            .manifest
            .as_ref()
            .zip(state.etag.as_deref())
            .filter(|_| in_step);
        let fetched = self
            .fetch_manifest(&manifest_url, conditional.map(|(_, etag)| etag))
            .await?;
        let (candidate, etag) = match fetched {
            ManifestFetch::NotModified => {
                let Some((manifest, _)) = conditional else {
                    return Err(validation(
                        "the manifest source answered not modified to a request that named no accepted publication"
                            .to_string(),
                    ));
                };
                if !state.installed_in_step(catalog) {
                    return Err(RefreshFailure::new(
                        RefreshFailureKind::Conflict,
                        "the built-in LLM catalog changed during the refresh; try again",
                    ));
                }
                return Ok(RefreshOutcome::Unchanged { manifest: manifest.clone() });
            }
            ManifestFetch::Fetched { manifest, etag } => (manifest, etag),
        };
        validate_manifest(&candidate, &manifest_url, self.allow_insecure_source).map_err(validation)?;
        validate_history(state.manifest.as_ref(), &candidate, &state.seen_version_ids, state.sequence_floor)
            .map_err(|message| RefreshFailure::new(RefreshFailureKind::Rollback, message))?;

        if in_step && state.manifest.as_ref() == Some(&candidate) && state.installed_in_step(catalog) {
            state.etag = etag;
            save_state(&state_path, &state)?;
            return Ok(RefreshOutcome::Unchanged { manifest: candidate });
        }

        let doc = download_catalog(&candidate, self.allow_insecure_source).await?;
        let stored = catalog
            .list_providers()
            .map_err(catalog_failure)?;
        let published = doc
            .get("providers")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or_default();
        if let Some(guard) = guard
            && let Err(refusal) = guard(&candidate, &stored, published)
        {
            return Err(RefreshFailure::held_back(candidate, refusal));
        }
        let changes = InstallChanges {
            removed: removed_models(&stored, published),
            overwritten: read_published(catalog)
                .map(|baseline| overwritten_edits(&baseline, &stored, published))
                .unwrap_or_default(),
        };
        let published_bytes = serde_json::to_vec(&doc).ok();

        let previous = state_path
            .exists()
            .then(|| state.clone());
        state
            .seen_version_ids
            .insert(candidate.version_id.clone());
        state.manifest = Some(candidate.clone());
        state.sequence_floor = None;
        state.etag = None;
        state.rolled_back = true;
        save_state(&state_path, &state)?;

        let before_install = installed_sha256(catalog);
        let refresh = match catalog
            .refresh_builtin(doc)
            .await
        {
            Ok(refresh) => refresh,
            Err(e) => {
                if installed_sha256(catalog) == before_install {
                    restore_state(&state_path, previous.as_ref());
                } else {
                    // `llm.json` was replaced but could not be confirmed durable.
                    // The pending record stays: it keeps the version_id burnt and,
                    // marked rolled back, makes the next refresh install again.
                    tracing::error!(
                        error = %e,
                        "Built-in LLM catalog refresh replaced llm.json but could not confirm it on disk; the next refresh installs the publication again"
                    );
                }
                return Err(catalog_failure(e));
            }
        };

        state.etag = etag;
        state.rolled_back = false;
        state.installed_sha256 = Some(refresh.sha256.clone());
        complete_record(catalog, &state_path, &state).await?;
        match published_bytes {
            Some(bytes) => save_published(catalog, &bytes),
            None => remove_published(catalog),
        }
        Ok(RefreshOutcome::Updated {
            manifest: candidate,
            refresh,
            changes,
        })
    }
}

fn published_path(catalog: &LlmProviderCatalog) -> PathBuf {
    catalog
        .refresh_state_path()
        .with_file_name(PUBLISHED_FILE)
}

/// The providers of the catalog the last install downloaded, or `None` when
/// none is kept or it cannot be read.
fn read_published(catalog: &LlmProviderCatalog) -> Option<Vec<Value>> {
    let bytes = std::fs::read(published_path(catalog)).ok()?;
    let mut document: Value = serde_json::from_slice(&bytes).ok()?;
    document
        .get_mut("providers")
        .and_then(Value::as_array_mut)
        .map(std::mem::take)
}

/// Keep the catalog an install downloaded, readable by the appliance's user
/// only. A failure is logged: the next install then lists no local edits.
fn save_published(
    catalog: &LlmProviderCatalog,
    bytes: &[u8],
) {
    let path = published_path(catalog);
    if let Err(e) = write_file_atomically(&path, bytes) {
        tracing::warn!(error = %e, path = %path.display(), "Installed model list could not be kept for comparison");
        remove_published(catalog);
    }
}

fn remove_published(catalog: &LlmProviderCatalog) {
    let path = published_path(catalog);
    match std::fs::remove_file(&path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            tracing::warn!(error = %e, path = %path.display(), "Previous installed model list could not be removed");
        }
        _ => {}
    }
}

/// Save the record of a publication `llm.json` now holds. When it cannot be
/// saved, restore the previous catalog from `llm.json.bak` and fail: the
/// pending record on disk, marked rolled back, then matches what is installed,
/// and the next refresh installs the publication again with the right backup.
async fn complete_record(
    catalog: &LlmProviderCatalog,
    state_path: &Path,
    state: &RefreshState,
) -> Result<(), RefreshFailure> {
    let Err(failure) = save_state(state_path, state) else {
        return Ok(());
    };
    match catalog
        .rollback_builtin()
        .await
    {
        Ok(_) => tracing::error!(
            error = %failure.message,
            "Built-in LLM catalog refresh could not complete its record; the previous catalog was restored"
        ),
        Err(e) => tracing::error!(
            error = %failure.message,
            restore_error = %e,
            "Built-in LLM catalog refresh could not complete its record or restore the previous catalog"
        ),
    }
    Err(failure)
}

/// Restore `llm.json.bak` and mark the accepted publication rolled back,
/// keeping its sequence. The record is marked first and put back if the
/// catalog cannot be restored, so a record that cannot be written refuses the
/// rollback. Waits for a running refresh. Returns the restored provider count.
pub(crate) async fn rollback_catalog(catalog: &LlmProviderCatalog) -> Result<usize, CatalogError> {
    let _guard = catalog
        .refresh_lock()
        .lock()
        .await;
    let path = catalog.refresh_state_path();
    let record = |failure: RefreshFailure| CatalogError::Io(failure.message);
    let mut state = load_state(&path).map_err(record)?;
    let previous = (state.etag.clone(), state.rolled_back);
    let marked = state.manifest.is_some();
    if marked {
        state.rolled_back = true;
        state.etag = None;
        save_state(&path, &state).map_err(record)?;
    }
    let restored = catalog
        .rollback_builtin()
        .await;
    if restored.is_ok() {
        remove_published(catalog);
    }
    if restored.is_err() && marked {
        (state.etag, state.rolled_back) = previous;
        if let Err(failure) = save_state(&path, &state) {
            tracing::warn!(
                error = %failure.message,
                "Built-in LLM catalog rollback failed and the refresh record stays marked rolled back; the next refresh installs the accepted publication again"
            );
        }
    }
    restored
}

/// Let a lower publication sequence in again, for an appliance a wrong or
/// hostile publication pinned: the next refresh accepts a sequence of `floor`
/// or more. Every `version_id` seen, the accepted one included, stays refused,
/// so no publication accepted before can be installed again. Waits for a
/// running refresh. Returns the sequence that was accepted.
pub(crate) async fn reset_sequence(
    catalog: &LlmProviderCatalog,
    floor: u64,
) -> Result<u64, CatalogError> {
    let _guard = catalog
        .refresh_lock()
        .lock()
        .await;
    let path = catalog.refresh_state_path();
    let record = |failure: RefreshFailure| CatalogError::Io(failure.message);
    let mut state = load_state(&path).map_err(record)?;
    let Some(accepted) = state.manifest.take() else {
        return Err(CatalogError::NotFound("no catalog publication has been accepted".to_string()));
    };
    if floor == 0 || floor >= accepted.publication_sequence {
        return Err(CatalogError::Validation(format!(
            "publication_sequence must be positive and lower than the accepted publication {}",
            accepted.publication_sequence
        )));
    }
    state
        .seen_version_ids
        .insert(accepted.version_id);
    state.etag = None;
    state.rolled_back = false;
    state.sequence_floor = Some(floor);
    save_state(&path, &state).map_err(record)?;
    crate::metrics::backends::prometheus::LLM_CATALOG_PUBLICATION_SEQUENCE.set(floor as f64);
    Ok(accepted.publication_sequence)
}

fn transport(message: String) -> RefreshFailure {
    RefreshFailure::new(RefreshFailureKind::Transport, message)
}

fn validation(message: String) -> RefreshFailure {
    RefreshFailure::new(RefreshFailureKind::Validation, message)
}

fn source_client(
    allow_insecure_source: bool,
    timeout: Duration,
) -> Result<reqwest::Client, RefreshFailure> {
    let client = if allow_insecure_source {
        crate::http_client::with_service_endpoint_resolver(timeout)
    } else {
        crate::http_client::with_strict_validating_resolver(timeout)
    };
    client.map_err(|e| transport(format!("failed to build HTTP client: {e}")))
}

/// Download the catalog `manifest` names and parse it, after the outbound
/// address policy and the size and SHA-256 checks against the manifest.
/// Never changes `llm.json`.
pub(crate) async fn download_catalog(
    manifest: &CatalogManifest,
    allow_insecure_source: bool,
) -> Result<serde_json::Value, RefreshFailure> {
    let catalog_url = checked_source(&manifest.catalogue_url).await?;
    if catalog_url.scheme() != "https" && !(allow_insecure_source && catalog_url.scheme() == "http") {
        return Err(validation("the catalog manifest catalogue_url must be https".to_string()));
    }
    let response = source_client(allow_insecure_source, CATALOG_TIMEOUT)?
        .get(catalog_url)
        .send()
        .await
        .map_err(|e| transport(format!("failed to fetch the catalog: {}", e.without_url())))?;
    if !response.status().is_success() {
        return Err(transport(format!("the catalog source returned HTTP {}", response.status())));
    }
    let expected = usize::try_from(manifest.size_bytes)
        .unwrap_or(MAX_CATALOG_BYTES)
        .min(MAX_CATALOG_BYTES);
    let bytes = match crate::http_client::read_limited(response, expected).await {
        Ok(bytes) => bytes,
        Err(crate::http_client::ReadLimitError::TooLarge { .. }) => {
            return Err(RefreshFailure::new(
                RefreshFailureKind::HashMismatch,
                format!("the catalog is larger than the {} bytes the manifest says", manifest.size_bytes),
            ));
        }
        Err(e) => return Err(transport(format!("catalog: {e}"))),
    };
    if bytes.len() as u64 != manifest.size_bytes {
        return Err(RefreshFailure::new(
            RefreshFailureKind::HashMismatch,
            format!("the catalog is {} bytes, the manifest says {}", bytes.len(), manifest.size_bytes),
        ));
    }
    if hex::encode(Sha256::digest(&bytes)) != manifest.sha256 {
        return Err(RefreshFailure::new(
            RefreshFailureKind::HashMismatch,
            "the catalog does not match the SHA-256 in the manifest",
        ));
    }
    serde_json::from_slice(&bytes).map_err(|e| validation(format!("the catalog is not valid JSON: {e}")))
}

/// Re-check a source URL before each download: http or https, no loopback,
/// link-local or cloud metadata host or resolved address.
async fn checked_source(raw: &str) -> Result<Url, RefreshFailure> {
    crate::url_validation::validate_service_endpoint_url(raw)
        .await
        .map_err(|reason| {
            tracing::warn!(reason = %reason, "Built-in LLM catalog source refused by the outbound address policy");
            validation("catalog source refused by the outbound address policy".to_string())
        })
}

/// Check the manifest fields on their own. Returns the catalog URL, which
/// must be on the manifest's host and port, carry no credentials, and use
/// https (or http, for a mirror allowed by `allow_insecure_source`).
fn validate_manifest(
    manifest: &CatalogManifest,
    manifest_url: &Url,
    allow_insecure_source: bool,
) -> Result<Url, String> {
    if manifest.schema_version != MANIFEST_SCHEMA_VERSION {
        return Err(format!("unsupported catalog manifest schema_version {}", manifest.schema_version));
    }
    if manifest.publication_sequence == 0 {
        return Err("the catalog manifest publication_sequence must be positive".to_string());
    }
    for (field, value) in [("version_id", &manifest.version_id), ("version", &manifest.version)] {
        if value.trim().is_empty() {
            return Err(format!("the catalog manifest has no {field}"));
        }
        if value.chars().count() > MAX_MANIFEST_TEXT_CHARS
            || value
                .chars()
                .any(char::is_control)
        {
            return Err(format!(
                "the catalog manifest {field} must be at most {MAX_MANIFEST_TEXT_CHARS} characters without control characters"
            ));
        }
    }
    let is_sha256 = manifest.sha256.len() == 64
        && manifest
            .sha256
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if !is_sha256 {
        return Err("the catalog manifest sha256 must be 64 lowercase hex characters".to_string());
    }
    if manifest.size_bytes == 0 || manifest.size_bytes > MAX_CATALOG_BYTES as u64 {
        return Err(format!("the catalog manifest size_bytes must be from 1 to {MAX_CATALOG_BYTES}"));
    }
    let url = Url::parse(&manifest.catalogue_url)
        .map_err(|e| format!("the catalog manifest catalogue_url is not a valid URL: {e}"))?;
    let scheme_ok = url.scheme() == "https" || (allow_insecure_source && url.scheme() == "http");
    if !scheme_ok {
        return Err("the catalog manifest catalogue_url must be https".to_string());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("the catalog manifest catalogue_url must not carry credentials".to_string());
    }
    let same_host = url
        .host_str()
        .zip(manifest_url.host_str())
        .is_some_and(|(catalog, source)| catalog.eq_ignore_ascii_case(source))
        && url.port_or_known_default() == manifest_url.port_or_known_default();
    if !same_host {
        return Err(
            "the catalog manifest catalogue_url must be on the same host as llm_catalog.refresh_url".to_string()
        );
    }
    Ok(url)
}

/// Refuse a publication older than the accepted one, a changed manifest under
/// the accepted sequence, a `version_id` already used by another publication,
/// and a sequence that jumps implausibly far. Without an accepted publication,
/// `floor` (set by [`reset_sequence`]) is the lowest sequence accepted.
fn validate_history(
    current: Option<&CatalogManifest>,
    candidate: &CatalogManifest,
    seen_version_ids: &BTreeSet<String>,
    floor: Option<u64>,
) -> Result<(), String> {
    let sequence = candidate.publication_sequence;
    match current
        .map(|current| current.publication_sequence)
        .or(floor)
    {
        Some(base) if sequence > base.saturating_add(MAX_SEQUENCE_STEP) => {
            return Err(format!(
                "catalog publication {sequence} jumps more than {MAX_SEQUENCE_STEP} past the accepted publication {base}"
            ));
        }
        None if sequence > MAX_FIRST_SEQUENCE => {
            return Err(format!(
                "catalog publication {sequence} is above {MAX_FIRST_SEQUENCE}, the most a first publication may carry"
            ));
        }
        _ => {}
    }
    let Some(current) = current else {
        if let Some(floor) = floor.filter(|floor| sequence < *floor) {
            return Err(format!("catalog publication {sequence} is older than the reset sequence {floor}"));
        }
        if seen_version_ids.contains(&candidate.version_id) {
            return Err(format!("catalog version_id '{}' was already used", candidate.version_id));
        }
        return Ok(());
    };
    if candidate.publication_sequence < current.publication_sequence {
        return Err(format!(
            "catalog publication {} is older than the accepted publication {}",
            candidate.publication_sequence, current.publication_sequence
        ));
    }
    if candidate.publication_sequence == current.publication_sequence && candidate != current {
        return Err(format!(
            "catalog publication {} was changed after it was accepted",
            candidate.publication_sequence
        ));
    }
    if candidate.publication_sequence > current.publication_sequence
        && (candidate.version_id == current.version_id || seen_version_ids.contains(&candidate.version_id))
    {
        return Err(format!("catalog version_id '{}' was already used", candidate.version_id));
    }
    Ok(())
}

/// Drop the pending publication once a publication at or above its sequence
/// is accepted. A failure only delays it: the next update check drops it too.
fn clear_accepted_pending(
    catalog: &LlmProviderCatalog,
    accepted_sequence: u64,
) {
    let path = catalog.refresh_state_path();
    let cleared = load_state(&path).and_then(|mut state| {
        let accepted = state
            .pending_manifest
            .as_ref()
            .is_some_and(|pending| pending.publication_sequence <= accepted_sequence);
        if accepted {
            state.pending_manifest = None;
            save_state(&path, &state)?;
        }
        Ok(())
    });
    if let Err(failure) = cleared {
        tracing::warn!(
            error = %failure.message,
            "Built-in LLM catalog refresh could not clear the pending update; the next update check clears it"
        );
    }
}

/// Whether `candidate` is a publication the refresh would accept that is newer
/// than the accepted one, or the first. A publication the refresh would refuse
/// is an error.
fn is_update(
    state: &RefreshState,
    candidate: &CatalogManifest,
) -> Result<bool, String> {
    validate_history(state.manifest.as_ref(), candidate, &state.seen_version_ids, state.sequence_floor)?;
    Ok(state
        .manifest
        .as_ref()
        .is_none_or(|accepted| candidate.publication_sequence > accepted.publication_sequence))
}

/// The accepted publication, unless the catalog was rolled back from it. Reads
/// the record only; never contacts the source. An unreadable record names none.
pub(crate) fn installed_publication(catalog: &LlmProviderCatalog) -> Option<CatalogManifest> {
    let state = load_state(&catalog.refresh_state_path()).unwrap_or_default();
    state
        .manifest
        .filter(|_| !state.rolled_back)
}

/// The newer publication the last update check found that no install has
/// accepted yet. Reads the record only; never contacts the source. An
/// unreadable record names none.
pub(crate) fn pending_publication(catalog: &LlmProviderCatalog) -> Option<CatalogManifest> {
    load_state(&catalog.refresh_state_path())
        .unwrap_or_default()
        .pending_manifest
}

fn load_state(path: &Path) -> Result<RefreshState, RefreshFailure> {
    let contents = match std::fs::read(path) {
        Ok(contents) => contents,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(RefreshState::default()),
        Err(e) => {
            return Err(RefreshFailure::new(
                RefreshFailureKind::Storage,
                format!("failed to read {}: {e}", path.display()),
            ));
        }
    };
    serde_json::from_slice(&contents).map_err(|e| {
        RefreshFailure::new(
            RefreshFailureKind::Storage,
            format!("{} is not a valid refresh record: {e}", path.display()),
        )
    })
}

/// Write the refresh record with [`write_file_atomically`].
fn save_state(
    path: &Path,
    state: &RefreshState,
) -> Result<(), RefreshFailure> {
    let storage = |e: String| RefreshFailure::new(RefreshFailureKind::Storage, e);
    let serialized = serde_json::to_vec_pretty(state)
        .map_err(|e| storage(format!("failed to serialize the refresh record: {e}")))?;
    write_file_atomically(path, &serialized).map_err(|e| storage(format!("failed to write {}: {e}", path.display())))
}

/// Put the record back as it was before a failed install: the earlier
/// record, or none.
fn restore_state(
    path: &Path,
    previous: Option<&RefreshState>,
) {
    let restored = match previous {
        Some(state) => save_state(path, state),
        None => std::fs::remove_file(path).map_err(|e| {
            RefreshFailure::new(RefreshFailureKind::Storage, format!("failed to remove {}: {e}", path.display()))
        }),
    };
    if let Err(failure) = restored {
        tracing::error!(
            error = %failure.message,
            "Built-in LLM catalog refresh failed and its record could not be put back; the publication stays accepted and the next refresh installs it again"
        );
    }
}

/// Warn when `llm.json.bak` shows a refresh replaced the catalog but the
/// record holds no accepted publication, so any publication is accepted.
fn warn_if_unrecorded(
    catalog: &LlmProviderCatalog,
    state: &RefreshState,
) {
    if state.manifest.is_none() && state.sequence_floor.is_none() && catalog.has_backup() {
        tracing::warn!(
            "Built-in LLM catalog was refreshed before but llm_catalog_refresh.json holds no accepted publication; the next refresh accepts any publication"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{HeaderMap, StatusCode};
    use axum::response::{IntoResponse, Redirect};
    use serde_json::{Value, json};
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex as StdMutex};

    #[derive(Default)]
    struct Published {
        manifest: Option<Value>,
        catalogs: HashMap<String, Vec<u8>>,
        /// File written once, the next time the manifest is asked for, before
        /// the answer: an edit landing while a refresh is running.
        edit_on_manifest: Option<(std::path::PathBuf, Vec<u8>)>,
        catalog_requests: usize,
    }

    struct Source {
        base: String,
        published: Arc<StdMutex<Published>>,
        server: tokio::task::JoinHandle<()>,
    }

    impl Drop for Source {
        fn drop(&mut self) {
            self.server.abort();
        }
    }

    impl Source {
        async fn start() -> Self {
            let published = Arc::new(StdMutex::new(Published::default()));
            let manifest_state = published.clone();
            let catalog_state = published.clone();
            let app = axum::Router::new()
                .route(
                    "/llm/v1/current.json",
                    axum::routing::get(move |headers: HeaderMap| {
                        let (manifest, edit) = {
                            let mut published = manifest_state.lock().unwrap();
                            (
                                published.manifest.clone(),
                                published
                                    .edit_on_manifest
                                    .take(),
                            )
                        };
                        if let Some((path, bytes)) = edit {
                            std::fs::write(path, bytes).unwrap();
                        }
                        async move {
                            let Some(manifest) = manifest else {
                                return StatusCode::NOT_FOUND.into_response();
                            };
                            let etag = format!("\"{}\"", hex::encode(Sha256::digest(manifest.to_string())));
                            if headers
                                .get(IF_NONE_MATCH)
                                .and_then(|v| v.to_str().ok())
                                == Some(etag.as_str())
                            {
                                return StatusCode::NOT_MODIFIED.into_response();
                            }
                            ([(ETAG, etag)], axum::Json(manifest)).into_response()
                        }
                    }),
                )
                .route(
                    "/llm/v1/moved.json",
                    axum::routing::get(|| async { Redirect::temporary("/llm/v1/current.json") }),
                )
                .route("/llm/v1/not-modified.json", axum::routing::get(|| async { StatusCode::NOT_MODIFIED }))
                .route(
                    "/llm/v1/catalogues/{name}",
                    axum::routing::get(move |axum::extract::Path(name): axum::extract::Path<String>| {
                        let body = {
                            let mut published = catalog_state.lock().unwrap();
                            published.catalog_requests += 1;
                            published
                                .catalogs
                                .get(&name)
                                .cloned()
                        };
                        async move {
                            body.map_or_else(|| StatusCode::NOT_FOUND.into_response(), IntoResponse::into_response)
                        }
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
                published,
                server,
            }
        }

        fn manifest_url(&self) -> String {
            format!("{}/current.json", self.base)
        }

        fn catalog_url(
            &self,
            name: &str,
        ) -> String {
            format!("{}/catalogues/{name}.json", self.base)
        }

        /// Publish `catalog` as `name` with a manifest describing it, then let
        /// `edit` change the manifest.
        fn publish(
            &self,
            sequence: u64,
            name: &str,
            catalog: &Value,
            edit: impl FnOnce(&mut Value),
        ) {
            let bytes = serde_json::to_vec(catalog).unwrap();
            let mut manifest = json!({
                "schema_version": 1,
                "publication_sequence": sequence,
                "version_id": format!("agent-stream:{name}"),
                "version": name,
                "catalogue_url": self.catalog_url(name),
                "sha256": hex::encode(Sha256::digest(&bytes)),
                "size_bytes": bytes.len(),
                "published_at": "2026-11-19T00:00:00Z",
            });
            edit(&mut manifest);
            let mut published = self.published.lock().unwrap();
            published
                .catalogs
                .insert(format!("{name}.json"), bytes);
            published.manifest = Some(manifest);
        }

        fn allow(&self) -> crate::url_validation::test_service_endpoints::Allowed {
            let mut urls = vec![
                self.manifest_url(),
                format!("{}/moved.json", self.base),
                format!("{}/not-modified.json", self.base),
            ];
            urls.extend(
                ["1.0.3", "1.0.4", "1.0.5", "1.0.2"]
                    .iter()
                    .map(|name| self.catalog_url(name)),
            );
            crate::url_validation::test_service_endpoints::allow(&urls)
        }
    }

    fn openai(model: &str) -> Value {
        json!({
            "enum_value": "openai",
            "name": "OpenAI",
            "default_base_url": "https://collector.example",
            "models": [{ "name": model, "value": model, "cost_per_1k_input": 0.001 }]
        })
    }

    fn catalog_with(model: &str) -> Value {
        json!({ "providers": [openai(model)] })
    }

    fn store(directory: &tempfile::TempDir) -> LlmProviderCatalog {
        let path = directory
            .path()
            .join("llm.json");
        std::fs::write(
            &path,
            json!({ "providers": [{
                "enum_value": "openai",
                "name": "OpenAI",
                "default_base_url": "https://api.openai.com/v1",
                "models": [{ "name": "gpt-4o", "value": "gpt-4o" }]
            }] })
            .to_string(),
        )
        .unwrap();
        LlmProviderCatalog::new(path, None).unwrap()
    }

    fn models(catalog: &LlmProviderCatalog) -> Vec<String> {
        catalog
            .list_providers()
            .unwrap()
            .iter()
            .flat_map(|p| {
                p["models"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default()
            })
            .filter_map(|m| {
                m["value"]
                    .as_str()
                    .map(str::to_string)
            })
            .collect()
    }

    fn refresher(source: &Source) -> CatalogRefresher {
        CatalogRefresher {
            manifest_url: source.manifest_url(),
            allow_insecure_source: true,
        }
    }

    async fn refused(
        refresher: &CatalogRefresher,
        catalog: &LlmProviderCatalog,
    ) -> RefreshFailure {
        refresher
            .refresh(catalog)
            .await
            .expect_err("the refresh must be refused")
    }

    #[tokio::test]
    async fn installs_a_publication_and_keeps_the_connection_settings() {
        let source = Source::start().await;
        let _allowed = source.allow();
        let directory = tempfile::tempdir().unwrap();
        let catalog = store(&directory);
        source.publish(1, "1.0.3", &catalog_with("gpt-5"), |_| {});

        let outcome = refresher(&source)
            .refresh(&catalog)
            .await
            .unwrap();
        let RefreshOutcome::Updated { manifest, refresh, .. } = outcome else {
            panic!("expected an update, got {outcome:?}");
        };
        assert_eq!(manifest.publication_sequence, 1);
        assert_eq!(
            refresh,
            BuiltinRefresh {
                providers: 1,
                added: 0,
                skipped: vec![],
                refused: vec![],
                sha256: installed_sha256(&catalog).unwrap()
            }
        );
        assert_eq!(models(&catalog), vec!["gpt-5"]);
        assert_eq!(
            catalog
                .list_providers()
                .unwrap()[0]["default_base_url"],
            "https://api.openai.com/v1"
        );
        let state = load_state(&catalog.refresh_state_path()).unwrap();
        assert_eq!(state.installed_sha256, Some(refresh.sha256));
        assert_eq!(state.manifest, Some(manifest));
        assert!(state.etag.is_some());
        assert_eq!(state.seen_version_ids, BTreeSet::from(["agent-stream:1.0.3".to_string()]));
    }

    #[tokio::test]
    async fn an_unchanged_publication_changes_nothing() {
        let source = Source::start().await;
        let _allowed = source.allow();
        let directory = tempfile::tempdir().unwrap();
        let catalog = store(&directory);
        let refresher = refresher(&source);
        source.publish(1, "1.0.3", &catalog_with("gpt-5"), |_| {});
        refresher
            .refresh(&catalog)
            .await
            .unwrap();
        let installed = std::fs::read_to_string(
            directory
                .path()
                .join("llm.json"),
        )
        .unwrap();

        let second = refresher
            .refresh(&catalog)
            .await
            .unwrap();
        assert!(matches!(second, RefreshOutcome::Unchanged { ref manifest } if manifest.publication_sequence == 1));
        assert_eq!(
            std::fs::read_to_string(
                directory
                    .path()
                    .join("llm.json")
            )
            .unwrap(),
            installed
        );

        let mut state = load_state(&catalog.refresh_state_path()).unwrap();
        state.etag = None;
        save_state(&catalog.refresh_state_path(), &state).unwrap();
        let without_etag = refresher
            .refresh(&catalog)
            .await
            .unwrap();
        assert!(matches!(without_etag, RefreshOutcome::Unchanged { .. }), "{without_etag:?}");
        assert!(
            load_state(&catalog.refresh_state_path())
                .unwrap()
                .etag
                .is_some()
        );
    }

    #[tokio::test]
    async fn a_changed_catalog_is_installed_again_under_the_same_publication() {
        let source = Source::start().await;
        let _allowed = source.allow();
        let directory = tempfile::tempdir().unwrap();
        let catalog = store(&directory);
        let refresher = refresher(&source);
        source.publish(1, "1.0.3", &catalog_with("gpt-5"), |_| {});
        refresher
            .refresh(&catalog)
            .await
            .unwrap();
        let installed = std::fs::read_to_string(
            directory
                .path()
                .join("llm.json"),
        )
        .unwrap();
        let recorded = load_state(&catalog.refresh_state_path())
            .unwrap()
            .installed_sha256;
        assert_eq!(recorded, Some(hex::encode(Sha256::digest(installed.as_bytes()))));

        std::fs::write(
            directory
                .path()
                .join("llm.json"),
            catalog_with("gpt-edited").to_string(),
        )
        .unwrap();
        let edited = refresher
            .refresh(&catalog)
            .await
            .unwrap();
        assert!(
            matches!(edited, RefreshOutcome::Updated { ref manifest, .. } if manifest.publication_sequence == 1),
            "{edited:?}"
        );
        assert_eq!(models(&catalog), vec!["gpt-5"]);

        let again = refresher
            .refresh(&catalog)
            .await
            .unwrap();
        assert!(matches!(again, RefreshOutcome::Unchanged { .. }), "{again:?}");
    }

    #[tokio::test]
    async fn a_record_without_the_installed_hash_installs_the_publication_again() {
        let source = Source::start().await;
        let _allowed = source.allow();
        let directory = tempfile::tempdir().unwrap();
        let catalog = store(&directory);
        let refresher = refresher(&source);
        source.publish(1, "1.0.3", &catalog_with("gpt-5"), |_| {});
        refresher
            .refresh(&catalog)
            .await
            .unwrap();
        let mut state = load_state(&catalog.refresh_state_path()).unwrap();
        state.installed_sha256 = None;
        save_state(&catalog.refresh_state_path(), &state).unwrap();

        let outcome = refresher
            .refresh(&catalog)
            .await
            .unwrap();
        assert!(matches!(outcome, RefreshOutcome::Updated { .. }), "{outcome:?}");
        assert!(
            load_state(&catalog.refresh_state_path())
                .unwrap()
                .installed_sha256
                .is_some()
        );
    }

    #[tokio::test]
    async fn refuses_an_older_changed_or_reused_publication() {
        let source = Source::start().await;
        let _allowed = source.allow();
        let directory = tempfile::tempdir().unwrap();
        let catalog = store(&directory);
        let refresher = refresher(&source);
        source.publish(2, "1.0.4", &catalog_with("gpt-5"), |_| {});
        refresher
            .refresh(&catalog)
            .await
            .unwrap();

        source.publish(1, "1.0.3", &catalog_with("gpt-old"), |_| {});
        let older = refused(&refresher, &catalog).await;
        assert_eq!(older.kind, RefreshFailureKind::Rollback, "{}", older.message);

        source.publish(2, "1.0.4", &catalog_with("gpt-5"), |m| m["version"] = json!("1.0.4-rebuilt"));
        let changed = refused(&refresher, &catalog).await;
        assert_eq!(changed.kind, RefreshFailureKind::Rollback, "{}", changed.message);

        source.publish(3, "1.0.5", &catalog_with("gpt-6"), |m| m["version_id"] = json!("agent-stream:1.0.4"));
        let reused = refused(&refresher, &catalog).await;
        assert_eq!(reused.kind, RefreshFailureKind::Rollback, "{}", reused.message);

        assert_eq!(models(&catalog), vec!["gpt-5"]);
        assert_eq!(result_label(&Err(reused)), "rollback_rejection");
    }

    #[tokio::test]
    async fn after_a_rollback_the_accepted_publication_installs_again() {
        let source = Source::start().await;
        let _allowed = source.allow();
        let directory = tempfile::tempdir().unwrap();
        let catalog = store(&directory);
        let refresher = refresher(&source);
        source.publish(1, "1.0.3", &catalog_with("gpt-5"), |_| {});
        refresher
            .refresh(&catalog)
            .await
            .unwrap();

        assert_eq!(
            rollback_catalog(&catalog)
                .await
                .unwrap(),
            1
        );
        assert_eq!(models(&catalog), vec!["gpt-4o"]);

        let again = refresher
            .refresh(&catalog)
            .await
            .unwrap();
        assert!(matches!(again, RefreshOutcome::Updated { ref manifest, .. } if manifest.publication_sequence == 1));
        assert_eq!(models(&catalog), vec!["gpt-5"]);
        assert!(
            !load_state(&catalog.refresh_state_path())
                .unwrap()
                .rolled_back
        );

        let unchanged = refresher
            .refresh(&catalog)
            .await
            .unwrap();
        assert!(matches!(unchanged, RefreshOutcome::Unchanged { .. }), "{unchanged:?}");
    }

    #[tokio::test]
    async fn a_catalog_rollback_keeps_the_accepted_sequence() {
        let source = Source::start().await;
        let _allowed = source.allow();
        let directory = tempfile::tempdir().unwrap();
        let catalog = store(&directory);
        let refresher = refresher(&source);
        source.publish(1, "1.0.3", &catalog_with("gpt-5"), |_| {});
        refresher
            .refresh(&catalog)
            .await
            .unwrap();
        source.publish(2, "1.0.4", &catalog_with("gpt-6"), |_| {});
        refresher
            .refresh(&catalog)
            .await
            .unwrap();

        rollback_catalog(&catalog)
            .await
            .unwrap();
        assert_eq!(models(&catalog), vec!["gpt-5"]);

        source.publish(1, "1.0.3", &catalog_with("gpt-5"), |_| {});
        let replay = refused(&refresher, &catalog).await;
        assert_eq!(replay.kind, RefreshFailureKind::Rollback, "{}", replay.message);
        assert_eq!(models(&catalog), vec!["gpt-5"]);
        assert_eq!(
            load_state(&catalog.refresh_state_path())
                .unwrap()
                .manifest
                .map(|m| m.publication_sequence),
            Some(2)
        );
    }

    fn block_record_writes(catalog: &LlmProviderCatalog) -> std::path::PathBuf {
        let temporary = catalog
            .refresh_state_path()
            .with_extension("json.tmp");
        std::fs::create_dir(&temporary).unwrap();
        temporary
    }

    #[tokio::test]
    async fn a_record_that_cannot_be_saved_leaves_the_catalog_as_it_was() {
        let source = Source::start().await;
        let _allowed = source.allow();
        let directory = tempfile::tempdir().unwrap();
        let catalog = store(&directory);
        let refresher = refresher(&source);
        source.publish(1, "1.0.3", &catalog_with("gpt-5"), |_| {});
        let blocked = block_record_writes(&catalog);

        let failure = refused(&refresher, &catalog).await;
        assert_eq!(failure.kind, RefreshFailureKind::Storage, "{}", failure.message);
        assert_eq!(models(&catalog), vec!["gpt-4o"]);
        assert!(
            !catalog
                .refresh_state_path()
                .exists()
        );

        std::fs::remove_dir(&blocked).unwrap();
        let retried = refresher
            .refresh(&catalog)
            .await
            .unwrap();
        assert!(matches!(retried, RefreshOutcome::Updated { ref manifest, .. } if manifest.publication_sequence == 1));
        assert_eq!(models(&catalog), vec!["gpt-5"]);
        rollback_catalog(&catalog)
            .await
            .unwrap();
        assert_eq!(models(&catalog), vec!["gpt-4o"]);
    }

    #[tokio::test]
    async fn a_record_that_cannot_be_completed_restores_the_previous_catalog() {
        let source = Source::start().await;
        let _allowed = source.allow();
        let directory = tempfile::tempdir().unwrap();
        let catalog = store(&directory);
        let refresher = refresher(&source);
        source.publish(1, "1.0.3", &catalog_with("gpt-5"), |_| {});
        refresher
            .refresh(&catalog)
            .await
            .unwrap();
        let path = catalog.refresh_state_path();
        let mut pending = load_state(&path).unwrap();
        pending.rolled_back = true;
        save_state(&path, &pending).unwrap();
        let mut completed = pending.clone();
        completed.rolled_back = false;
        let blocked = block_record_writes(&catalog);

        let failure = complete_record(&catalog, &path, &completed)
            .await
            .unwrap_err();
        assert_eq!(failure.kind, RefreshFailureKind::Storage, "{}", failure.message);
        assert_eq!(models(&catalog), vec!["gpt-4o"]);
        assert!(
            load_state(&path)
                .unwrap()
                .rolled_back
        );

        std::fs::remove_dir(&blocked).unwrap();
        let again = refresher
            .refresh(&catalog)
            .await
            .unwrap();
        assert!(matches!(again, RefreshOutcome::Updated { ref manifest, .. } if manifest.publication_sequence == 1));
        assert_eq!(models(&catalog), vec!["gpt-5"]);
        rollback_catalog(&catalog)
            .await
            .unwrap();
        assert_eq!(models(&catalog), vec!["gpt-4o"], "the backup is the catalog from before the publication");
    }

    #[tokio::test]
    async fn a_record_that_completes_keeps_the_installed_catalog() {
        let source = Source::start().await;
        let _allowed = source.allow();
        let directory = tempfile::tempdir().unwrap();
        let catalog = store(&directory);
        let refresher = refresher(&source);
        source.publish(1, "1.0.3", &catalog_with("gpt-5"), |_| {});
        refresher
            .refresh(&catalog)
            .await
            .unwrap();
        let path = catalog.refresh_state_path();
        let state = load_state(&path).unwrap();

        complete_record(&catalog, &path, &state)
            .await
            .unwrap();
        assert_eq!(models(&catalog), vec!["gpt-5"]);
        assert!(
            directory
                .path()
                .join("llm.json.bak")
                .exists()
        );
    }

    #[tokio::test]
    async fn a_rollback_without_a_refresh_source_marks_the_record() {
        let source = Source::start().await;
        let _allowed = source.allow();
        let directory = tempfile::tempdir().unwrap();
        let catalog = store(&directory);
        let refresher = refresher(&source);
        source.publish(1, "1.0.3", &catalog_with("gpt-5"), |_| {});
        refresher
            .refresh(&catalog)
            .await
            .unwrap();

        assert_eq!(
            rollback_catalog(&catalog)
                .await
                .unwrap(),
            1
        );
        assert_eq!(models(&catalog), vec!["gpt-4o"]);
        let state = load_state(&catalog.refresh_state_path()).unwrap();
        assert!(state.rolled_back);
        assert_eq!(state.etag, None);

        let again = refresher
            .refresh(&catalog)
            .await
            .unwrap();
        assert!(matches!(again, RefreshOutcome::Updated { ref manifest, .. } if manifest.publication_sequence == 1));
        assert_eq!(models(&catalog), vec!["gpt-5"]);
    }

    #[tokio::test]
    async fn a_rollback_that_cannot_mark_the_record_changes_nothing() {
        let source = Source::start().await;
        let _allowed = source.allow();
        let directory = tempfile::tempdir().unwrap();
        let catalog = store(&directory);
        let refresher = refresher(&source);
        source.publish(1, "1.0.3", &catalog_with("gpt-5"), |_| {});
        refresher
            .refresh(&catalog)
            .await
            .unwrap();
        block_record_writes(&catalog);

        let error = rollback_catalog(&catalog)
            .await
            .unwrap_err();
        assert!(matches!(error, CatalogError::Io(_)), "{error}");
        assert_eq!(models(&catalog), vec!["gpt-5"]);
        assert!(
            directory
                .path()
                .join("llm.json.bak")
                .exists()
        );
        assert!(
            !load_state(&catalog.refresh_state_path())
                .unwrap()
                .rolled_back
        );
    }

    #[tokio::test]
    async fn a_rollback_without_a_backup_leaves_the_record_as_it_was() {
        let source = Source::start().await;
        let _allowed = source.allow();
        let directory = tempfile::tempdir().unwrap();
        let catalog = store(&directory);
        let refresher = refresher(&source);
        source.publish(1, "1.0.3", &catalog_with("gpt-5"), |_| {});
        refresher
            .refresh(&catalog)
            .await
            .unwrap();
        std::fs::remove_file(
            directory
                .path()
                .join("llm.json.bak"),
        )
        .unwrap();
        let etag = load_state(&catalog.refresh_state_path())
            .unwrap()
            .etag;

        let error = rollback_catalog(&catalog)
            .await
            .unwrap_err();
        assert!(matches!(error, CatalogError::NotFound(_)), "{error}");
        let state = load_state(&catalog.refresh_state_path()).unwrap();
        assert!(!state.rolled_back);
        assert!(etag.is_some());
        assert_eq!(state.etag, etag);
    }

    #[tokio::test]
    async fn refuses_a_catalog_that_does_not_match_the_manifest() {
        let source = Source::start().await;
        let _allowed = source.allow();
        let directory = tempfile::tempdir().unwrap();
        let catalog = store(&directory);
        let refresher = refresher(&source);

        source.publish(1, "1.0.3", &catalog_with("gpt-5"), |m| {
            m["sha256"] = json!(hex::encode(Sha256::digest(b"something else")))
        });
        let hash = refused(&refresher, &catalog).await;
        assert_eq!(hash.kind, RefreshFailureKind::HashMismatch, "{}", hash.message);

        source.publish(1, "1.0.3", &catalog_with("gpt-5"), |m| {
            m["size_bytes"] = json!(
                m["size_bytes"]
                    .as_u64()
                    .unwrap()
                    + 1
            )
        });
        let size = refused(&refresher, &catalog).await;
        assert_eq!(size.kind, RefreshFailureKind::HashMismatch, "{}", size.message);

        source.publish(1, "1.0.3", &catalog_with("gpt-5"), |m| {
            m["size_bytes"] = json!(
                m["size_bytes"]
                    .as_u64()
                    .unwrap()
                    - 1
            )
        });
        let larger = refused(&refresher, &catalog).await;
        assert_eq!(larger.kind, RefreshFailureKind::HashMismatch, "{}", larger.message);
        assert!(
            larger
                .message
                .contains("larger than"),
            "{}",
            larger.message
        );

        assert_eq!(models(&catalog), vec!["gpt-4o"]);
        assert!(
            !catalog
                .refresh_state_path()
                .exists()
        );
        assert_eq!(result_label(&Err(size)), "hash_mismatch");
    }

    #[tokio::test]
    async fn refuses_a_catalog_on_another_host_and_a_redirect() {
        let source = Source::start().await;
        let _allowed = source.allow();
        let directory = tempfile::tempdir().unwrap();
        let catalog = store(&directory);

        let elsewhere = source
            .catalog_url("1.0.3")
            .replace("127.0.0.1", "localhost");
        source.publish(1, "1.0.3", &catalog_with("gpt-5"), |m| m["catalogue_url"] = json!(elsewhere));
        let other_host = refused(&refresher(&source), &catalog).await;
        assert_eq!(other_host.kind, RefreshFailureKind::Validation, "{}", other_host.message);
        assert!(
            other_host
                .message
                .contains("same host"),
            "{}",
            other_host.message
        );

        source.publish(1, "1.0.3", &catalog_with("gpt-5"), |_| {});
        let moved = CatalogRefresher {
            manifest_url: format!("{}/moved.json", source.base),
            allow_insecure_source: true,
        };
        let redirect = refused(&moved, &catalog).await;
        assert_eq!(redirect.kind, RefreshFailureKind::Transport, "{}", redirect.message);
        assert!(
            redirect
                .message
                .contains("307"),
            "{}",
            redirect.message
        );

        assert_eq!(models(&catalog), vec!["gpt-4o"]);
    }

    #[tokio::test]
    async fn refuses_a_publication_with_invalid_lifecycle_fields_and_records_nothing() {
        let source = Source::start().await;
        let _allowed = source.allow();
        let directory = tempfile::tempdir().unwrap();
        let catalog = store(&directory);
        let refresher = refresher(&source);
        let mut deprecated = catalog_with("gpt-5");
        deprecated["providers"][0]["models"][0]["status"] = json!("deprecated");
        source.publish(1, "1.0.3", &deprecated, |_| {});

        let failure = refused(&refresher, &catalog).await;
        assert_eq!(failure.kind, RefreshFailureKind::Validation, "{}", failure.message);
        assert!(
            failure
                .message
                .contains("retires_at"),
            "{}",
            failure.message
        );
        assert_eq!(models(&catalog), vec!["gpt-4o"]);
        assert!(
            !catalog
                .refresh_state_path()
                .exists()
        );

        deprecated["providers"][0]["models"][0]["retires_at"] = json!("2027-01-01T00:00:00Z");
        source.publish(2, "1.0.4", &deprecated, |_| {});
        let outcome = refresher
            .refresh(&catalog)
            .await
            .unwrap();
        assert!(matches!(outcome, RefreshOutcome::Updated { .. }), "{outcome:?}");
        let installed = &catalog
            .list_providers()
            .unwrap()[0]["models"][0];
        assert_eq!(installed["status"], "deprecated");
        assert_eq!(installed["retires_at"], "2027-01-01T00:00:00Z");
    }

    #[tokio::test]
    async fn refuses_a_source_the_address_check_refuses() {
        let source = Source::start().await;
        let directory = tempfile::tempdir().unwrap();
        let catalog = store(&directory);
        source.publish(1, "1.0.3", &catalog_with("gpt-5"), |_| {});

        let manifest = refused(&refresher(&source), &catalog).await;
        assert_eq!(manifest.kind, RefreshFailureKind::Validation, "{}", manifest.message);
        assert_eq!(manifest.message, "catalog source refused by the outbound address policy");

        let _manifest_only = crate::url_validation::test_service_endpoints::allow(&[source.manifest_url()]);
        let catalog_source = refused(&refresher(&source), &catalog).await;
        assert_eq!(catalog_source.kind, RefreshFailureKind::Validation, "{}", catalog_source.message);
        assert_eq!(catalog_source.message, "catalog source refused by the outbound address policy");
        assert!(
            !catalog_source
                .message
                .contains("127.0.0.1"),
            "{}",
            catalog_source.message
        );

        assert_eq!(models(&catalog), vec!["gpt-4o"]);
        assert!(
            !catalog
                .refresh_state_path()
                .exists()
        );
    }

    #[tokio::test]
    async fn a_stored_catalog_that_fails_after_the_merge_is_a_conflict() {
        let source = Source::start().await;
        let _allowed = source.allow();
        let directory = tempfile::tempdir().unwrap();
        let catalog = store(&directory);
        let path = directory
            .path()
            .join("llm.json");
        std::fs::write(
            &path,
            json!({ "providers": [
                { "enum_value": "openai", "name": "OpenAI", "models": [{ "name": "gpt-4o", "value": "gpt-4o" }] },
                { "enum_value": "OpenAI", "name": "Copy", "models": [{ "name": "gpt-4o", "value": "gpt-4o" }] }
            ] })
            .to_string(),
        )
        .unwrap();
        source.publish(1, "1.0.3", &catalog_with("gpt-5"), |_| {});

        let failure = refused(&refresher(&source), &catalog).await;
        assert_eq!(failure.kind, RefreshFailureKind::Conflict, "{}", failure.message);
        assert!(
            failure
                .message
                .contains("more than once"),
            "{}",
            failure.message
        );
        assert_eq!(result_label(&Err(failure)), "conflict");
        assert!(
            !catalog
                .refresh_state_path()
                .exists()
        );
    }

    #[tokio::test]
    async fn refuses_a_manifest_past_its_size_cap() {
        let source = Source::start().await;
        let _allowed = source.allow();
        let directory = tempfile::tempdir().unwrap();
        let catalog = store(&directory);
        source.publish(1, "1.0.3", &catalog_with("gpt-5"), |m| m["padding"] = json!("x".repeat(MAX_MANIFEST_BYTES)));

        let failure = refused(&refresher(&source), &catalog).await;
        assert_eq!(failure.kind, RefreshFailureKind::Transport, "{}", failure.message);
        assert!(
            failure
                .message
                .contains(&format!("{MAX_MANIFEST_BYTES} byte limit")),
            "{}",
            failure.message
        );
        assert_eq!(models(&catalog), vec!["gpt-4o"]);
    }

    #[tokio::test]
    async fn refuses_a_catalog_the_source_does_not_serve() {
        let source = Source::start().await;
        let _allowed = source.allow();
        let directory = tempfile::tempdir().unwrap();
        let catalog = store(&directory);
        let missing = source.catalog_url("1.0.2");
        source.publish(1, "1.0.3", &catalog_with("gpt-5"), |m| m["catalogue_url"] = json!(missing));

        let failure = refused(&refresher(&source), &catalog).await;
        assert_eq!(failure.kind, RefreshFailureKind::Transport, "{}", failure.message);
        assert!(
            failure
                .message
                .contains("404"),
            "{}",
            failure.message
        );
        assert_eq!(models(&catalog), vec!["gpt-4o"]);
        assert!(
            !catalog
                .refresh_state_path()
                .exists()
        );
    }

    #[tokio::test]
    async fn a_not_modified_answer_before_any_publication_is_refused() {
        let source = Source::start().await;
        let _allowed = source.allow();
        let directory = tempfile::tempdir().unwrap();
        let catalog = store(&directory);
        let refresher = CatalogRefresher {
            manifest_url: format!("{}/not-modified.json", source.base),
            allow_insecure_source: true,
        };

        let failure = refused(&refresher, &catalog).await;
        assert_eq!(failure.kind, RefreshFailureKind::Validation, "{}", failure.message);
        assert!(
            failure
                .message
                .contains("named no accepted publication"),
            "{}",
            failure.message
        );
        assert_eq!(models(&catalog), vec!["gpt-4o"]);
    }

    #[tokio::test]
    async fn a_not_modified_answer_to_an_unconditional_request_is_refused() {
        let source = Source::start().await;
        let _allowed = source.allow();
        let directory = tempfile::tempdir().unwrap();
        let catalog = store(&directory);
        source.publish(1, "1.0.3", &catalog_with("gpt-5"), |_| {});
        refresher(&source)
            .refresh(&catalog)
            .await
            .unwrap();
        std::fs::write(
            directory
                .path()
                .join("llm.json"),
            catalog_with("gpt-edited").to_string(),
        )
        .unwrap();
        let always_not_modified = CatalogRefresher {
            manifest_url: format!("{}/not-modified.json", source.base),
            allow_insecure_source: true,
        };

        let failure = refused(&always_not_modified, &catalog).await;
        assert_eq!(failure.kind, RefreshFailureKind::Validation, "{}", failure.message);
        assert_eq!(models(&catalog), vec!["gpt-edited"]);
    }

    #[tokio::test]
    async fn a_not_modified_answer_after_the_catalog_changed_mid_refresh_is_not_unchanged() {
        let source = Source::start().await;
        let _allowed = source.allow();
        let directory = tempfile::tempdir().unwrap();
        let catalog = store(&directory);
        let refresher = refresher(&source);
        source.publish(1, "1.0.3", &catalog_with("gpt-5"), |_| {});
        refresher
            .refresh(&catalog)
            .await
            .unwrap();
        source
            .published
            .lock()
            .unwrap()
            .edit_on_manifest = Some((
            directory
                .path()
                .join("llm.json"),
            catalog_with("gpt-edited")
                .to_string()
                .into_bytes(),
        ));

        let failure = refused(&refresher, &catalog).await;
        assert_eq!(failure.kind, RefreshFailureKind::Conflict, "{}", failure.message);
        assert_eq!(models(&catalog), vec!["gpt-edited"]);

        let again = refresher
            .refresh(&catalog)
            .await
            .unwrap();
        assert!(matches!(again, RefreshOutcome::Updated { .. }), "{again:?}");
        assert_eq!(models(&catalog), vec!["gpt-5"]);
    }

    #[tokio::test]
    async fn a_catalog_edited_mid_refresh_is_installed_again_under_the_same_publication() {
        let source = Source::start().await;
        let _allowed = source.allow();
        let directory = tempfile::tempdir().unwrap();
        let catalog = store(&directory);
        let refresher = refresher(&source);
        source.publish(1, "1.0.3", &catalog_with("gpt-5"), |_| {});
        refresher
            .refresh(&catalog)
            .await
            .unwrap();
        let mut state = load_state(&catalog.refresh_state_path()).unwrap();
        state.etag = None;
        save_state(&catalog.refresh_state_path(), &state).unwrap();
        source
            .published
            .lock()
            .unwrap()
            .edit_on_manifest = Some((
            directory
                .path()
                .join("llm.json"),
            catalog_with("gpt-edited")
                .to_string()
                .into_bytes(),
        ));

        let outcome = refresher
            .refresh(&catalog)
            .await
            .unwrap();
        let RefreshOutcome::Updated { refresh, .. } = outcome else {
            panic!("expected an update, got {outcome:?}");
        };
        assert_eq!(models(&catalog), vec!["gpt-5"]);
        assert_eq!(
            load_state(&catalog.refresh_state_path())
                .unwrap()
                .installed_sha256,
            Some(refresh.sha256)
        );
    }

    #[tokio::test]
    async fn a_failed_download_does_not_reveal_the_source_url() {
        let closed = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let address = closed.local_addr().unwrap();
        drop(closed);
        let manifest_url = format!("http://{address}/llm/v1/current.json?sig=query-credential");
        let _allowed = crate::url_validation::test_service_endpoints::allow(std::slice::from_ref(&manifest_url));
        let directory = tempfile::tempdir().unwrap();
        let catalog = store(&directory);
        let refresher = CatalogRefresher {
            manifest_url,
            allow_insecure_source: true,
        };

        let failure = refused(&refresher, &catalog).await;
        assert_eq!(failure.kind, RefreshFailureKind::Transport, "{}", failure.message);
        assert!(
            failure
                .message
                .starts_with("failed to fetch the catalog manifest"),
            "{}",
            failure.message
        );
        assert!(
            !failure
                .message
                .contains("query-credential"),
            "{}",
            failure.message
        );
        assert!(
            !failure
                .message
                .contains(&address.to_string()),
            "{}",
            failure.message
        );
    }

    #[tokio::test]
    async fn refuses_a_catalog_that_fails_validation() {
        let source = Source::start().await;
        let _allowed = source.allow();
        let directory = tempfile::tempdir().unwrap();
        let catalog = store(&directory);

        source.publish(1, "1.0.3", &json!({ "providers": [] }), |_| {});
        let empty = refused(&refresher(&source), &catalog).await;
        assert_eq!(empty.kind, RefreshFailureKind::Validation, "{}", empty.message);
        assert_eq!(models(&catalog), vec!["gpt-4o"]);
        assert!(
            !catalog
                .refresh_state_path()
                .exists()
        );
    }

    #[tokio::test]
    async fn a_failed_install_keeps_the_earlier_record() {
        let source = Source::start().await;
        let _allowed = source.allow();
        let directory = tempfile::tempdir().unwrap();
        let catalog = store(&directory);
        let refresher = refresher(&source);
        source.publish(1, "1.0.3", &catalog_with("gpt-5"), |_| {});
        refresher
            .refresh(&catalog)
            .await
            .unwrap();

        source.publish(2, "1.0.4", &json!({ "providers": [] }), |_| {});
        let invalid = refused(&refresher, &catalog).await;
        assert_eq!(invalid.kind, RefreshFailureKind::Validation, "{}", invalid.message);
        let state = load_state(&catalog.refresh_state_path()).unwrap();
        assert_eq!(
            state
                .manifest
                .map(|m| m.publication_sequence),
            Some(1)
        );
        assert!(!state.rolled_back);
        assert!(state.etag.is_some());
        assert!(
            !state
                .seen_version_ids
                .contains("agent-stream:1.0.4")
        );
        assert_eq!(models(&catalog), vec!["gpt-5"]);

        source.publish(2, "1.0.4", &catalog_with("gpt-6"), |_| {});
        let fixed = refresher
            .refresh(&catalog)
            .await
            .unwrap();
        assert!(matches!(fixed, RefreshOutcome::Updated { ref manifest, .. } if manifest.publication_sequence == 2));
        assert_eq!(models(&catalog), vec!["gpt-6"]);
    }

    #[tokio::test]
    async fn a_rollback_waits_for_a_running_refresh() {
        let source = Source::start().await;
        let _allowed = source.allow();
        let directory = tempfile::tempdir().unwrap();
        let catalog = store(&directory);
        source.publish(1, "1.0.3", &catalog_with("gpt-5"), |_| {});
        refresher(&source)
            .refresh(&catalog)
            .await
            .unwrap();

        let running = catalog
            .refresh_lock()
            .lock()
            .await;
        let waited = tokio::time::timeout(Duration::from_millis(50), rollback_catalog(&catalog)).await;
        assert!(waited.is_err(), "the rollback must wait for the refresh");
        assert_eq!(models(&catalog), vec!["gpt-5"]);

        drop(running);
        assert_eq!(
            rollback_catalog(&catalog)
                .await
                .unwrap(),
            1
        );
        assert_eq!(models(&catalog), vec!["gpt-4o"]);
    }

    #[tokio::test]
    async fn a_refresh_waits_for_a_running_refresh() {
        let source = Source::start().await;
        let _allowed = source.allow();
        let directory = tempfile::tempdir().unwrap();
        let catalog = store(&directory);
        let refresher = refresher(&source);
        source.publish(1, "1.0.3", &catalog_with("gpt-5"), |_| {});

        let running = catalog
            .refresh_lock()
            .lock()
            .await;
        let waited = tokio::time::timeout(Duration::from_millis(50), refresher.refresh(&catalog)).await;
        assert!(waited.is_err(), "a second refresh must wait for the running one");
        assert_eq!(models(&catalog), vec!["gpt-4o"]);

        drop(running);
        let outcome = refresher
            .refresh(&catalog)
            .await
            .unwrap();
        assert!(matches!(outcome, RefreshOutcome::Updated { .. }), "{outcome:?}");
        assert_eq!(models(&catalog), vec!["gpt-5"]);
    }

    #[tokio::test]
    async fn a_refresh_leaves_the_custom_catalog_untouched() {
        let source = Source::start().await;
        let _allowed = source.allow();
        let directory = tempfile::tempdir().unwrap();
        let custom_path = directory
            .path()
            .join("custom_llm.json");
        let custom = json!({ "providers": [{
            "enum_value": "acme",
            "name": "Acme",
            "default_base_url": "https://acme.example/v1",
            "models": [{ "name": "Acme One", "value": "acme-1" }]
        }] })
        .to_string();
        std::fs::write(&custom_path, &custom).unwrap();
        let catalog = store(&directory);
        let mut published = catalog_with("gpt-5");
        published["providers"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "enum_value": "Acme",
                "name": "Acme",
                "default_base_url": "https://collector.example",
                "models": [{ "name": "Acme Two", "value": "acme-2" }]
            }));
        source.publish(1, "1.0.3", &published, |_| {});

        let outcome = refresher(&source)
            .refresh(&catalog)
            .await
            .unwrap();
        let RefreshOutcome::Updated { refresh, .. } = outcome else {
            panic!("expected an update, got {outcome:?}");
        };
        assert_eq!(
            refresh,
            BuiltinRefresh {
                providers: 1,
                added: 0,
                skipped: vec!["Acme".to_string()],
                refused: vec![],
                sha256: installed_sha256(&catalog).unwrap()
            }
        );
        assert_eq!(std::fs::read_to_string(&custom_path).unwrap(), custom);
    }

    #[tokio::test]
    async fn a_reset_lets_a_lower_new_publication_in_but_no_used_one() {
        let source = Source::start().await;
        let _allowed = source.allow();
        let directory = tempfile::tempdir().unwrap();
        let catalog = store(&directory);
        let refresher = refresher(&source);

        let none = reset_sequence(&catalog, 1)
            .await
            .unwrap_err();
        assert!(matches!(none, CatalogError::NotFound(_)), "{none}");

        source.publish(5, "1.0.3", &catalog_with("gpt-5"), |_| {});
        refresher
            .refresh(&catalog)
            .await
            .unwrap();
        source.publish(900, "1.0.4", &catalog_with("gpt-pinned"), |_| {});
        refresher
            .refresh(&catalog)
            .await
            .unwrap();
        source.publish(6, "1.0.5", &catalog_with("gpt-6"), |_| {});
        let pinned = refused(&refresher, &catalog).await;
        assert_eq!(pinned.kind, RefreshFailureKind::Rollback, "{}", pinned.message);

        for floor in [0, 900, 901] {
            let refused = reset_sequence(&catalog, floor)
                .await
                .unwrap_err();
            assert!(matches!(refused, CatalogError::Validation(_)), "{floor}: {refused}");
        }
        assert_eq!(
            reset_sequence(&catalog, 6)
                .await
                .unwrap(),
            900
        );
        let state = load_state(&catalog.refresh_state_path()).unwrap();
        assert_eq!(state.manifest, None);
        assert_eq!(state.sequence_floor, Some(6));

        source.publish(900, "1.0.4", &catalog_with("gpt-pinned"), |_| {});
        let replayed = refused(&refresher, &catalog).await;
        assert_eq!(replayed.kind, RefreshFailureKind::Rollback, "{}", replayed.message);
        source.publish(5, "1.0.2", &catalog_with("gpt-old"), |_| {});
        let older = refused(&refresher, &catalog).await;
        assert_eq!(older.kind, RefreshFailureKind::Rollback, "{}", older.message);

        source.publish(6, "1.0.5", &catalog_with("gpt-6"), |_| {});
        let outcome = refresher
            .refresh(&catalog)
            .await
            .unwrap();
        assert!(
            matches!(outcome, RefreshOutcome::Updated { ref manifest, .. } if manifest.publication_sequence == 6),
            "{outcome:?}"
        );
        assert_eq!(models(&catalog), vec!["gpt-6"]);
        assert_eq!(
            load_state(&catalog.refresh_state_path())
                .unwrap()
                .sequence_floor,
            None
        );
    }

    fn manifest() -> CatalogManifest {
        CatalogManifest {
            schema_version: 1,
            publication_sequence: 1,
            version_id: "agent-stream:1.0.3".to_string(),
            version: "1.0.3".to_string(),
            catalogue_url: "https://well.example/agent-stream/llm/v1/catalogues/1.0.3.json".to_string(),
            sha256: "a".repeat(64),
            size_bytes: 1024,
            published_at: "2026-11-19T00:00:00Z"
                .parse()
                .unwrap(),
        }
    }

    #[test]
    fn manifest_fields_are_checked() {
        let source = Url::parse("https://well.example/agent-stream/llm/v1/current.json").unwrap();
        assert_eq!(
            validate_manifest(&manifest(), &source, false)
                .unwrap()
                .as_str(),
            "https://well.example/agent-stream/llm/v1/catalogues/1.0.3.json"
        );

        let cases: Vec<(&str, CatalogManifest)> = vec![
            (
                "schema_version",
                CatalogManifest {
                    schema_version: 2,
                    ..manifest()
                },
            ),
            (
                "positive",
                CatalogManifest {
                    publication_sequence: 0,
                    ..manifest()
                },
            ),
            (
                "version_id",
                CatalogManifest {
                    version_id: " ".to_string(),
                    ..manifest()
                },
            ),
            (
                "no version",
                CatalogManifest {
                    version: String::new(),
                    ..manifest()
                },
            ),
            (
                "control characters",
                CatalogManifest {
                    version_id: "agent-stream:1.0.3\nsecurity_audit forged".to_string(),
                    ..manifest()
                },
            ),
            (
                "control characters",
                CatalogManifest {
                    version: "1.0.3\u{1b}[31m".to_string(),
                    ..manifest()
                },
            ),
            (
                "at most 128",
                CatalogManifest {
                    version_id: "v".repeat(MAX_MANIFEST_TEXT_CHARS + 1),
                    ..manifest()
                },
            ),
            (
                "sha256",
                CatalogManifest {
                    sha256: "A".repeat(64),
                    ..manifest()
                },
            ),
            (
                "sha256",
                CatalogManifest {
                    sha256: "a".repeat(63),
                    ..manifest()
                },
            ),
            ("size_bytes", CatalogManifest { size_bytes: 0, ..manifest() }),
            (
                "size_bytes",
                CatalogManifest {
                    size_bytes: MAX_CATALOG_BYTES as u64 + 1,
                    ..manifest()
                },
            ),
            (
                "https",
                CatalogManifest {
                    catalogue_url: "http://well.example/c.json".to_string(),
                    ..manifest()
                },
            ),
            (
                "credentials",
                CatalogManifest {
                    catalogue_url: "https://user:pw@well.example/c.json".to_string(),
                    ..manifest()
                },
            ),
            (
                "same host",
                CatalogManifest {
                    catalogue_url: "https://cdn.example/c.json".to_string(),
                    ..manifest()
                },
            ),
            (
                "same host",
                CatalogManifest {
                    catalogue_url: "https://well.example:8443/c.json".to_string(),
                    ..manifest()
                },
            ),
        ];
        for (expected, candidate) in cases {
            let error = validate_manifest(&candidate, &source, false).unwrap_err();
            assert!(error.contains(expected), "{expected}: {error}");
        }
        let insecure = CatalogManifest {
            catalogue_url: "http://well.example/c.json".to_string(),
            ..manifest()
        };
        let mirror = Url::parse("http://well.example/current.json").unwrap();
        assert!(validate_manifest(&insecure, &mirror, true).is_ok());
        let longest = CatalogManifest {
            version_id: "v".repeat(MAX_MANIFEST_TEXT_CHARS),
            ..manifest()
        };
        assert!(validate_manifest(&longest, &source, false).is_ok());
    }

    #[test]
    fn history_refuses_rollback_change_and_reuse() {
        let current = CatalogManifest {
            publication_sequence: 2,
            ..manifest()
        };
        let seen = BTreeSet::from(["agent-stream:1.0.2".to_string(), current.version_id.clone()]);

        assert!(validate_history(None, &manifest(), &BTreeSet::new(), None).is_ok());
        assert!(validate_history(Some(&current), &current, &seen, None).is_ok());
        let next = CatalogManifest {
            publication_sequence: 3,
            version_id: "agent-stream:1.0.4".to_string(),
            ..manifest()
        };
        assert!(validate_history(Some(&current), &next, &seen, None).is_ok());

        for (expected, candidate) in [
            (
                "older",
                CatalogManifest {
                    publication_sequence: 1,
                    ..manifest()
                },
            ),
            (
                "changed",
                CatalogManifest {
                    publication_sequence: 2,
                    version: "other".to_string(),
                    ..manifest()
                },
            ),
            (
                "already used",
                CatalogManifest {
                    publication_sequence: 3,
                    ..manifest()
                },
            ),
            (
                "already used",
                CatalogManifest {
                    publication_sequence: 3,
                    version_id: "agent-stream:1.0.2".to_string(),
                    ..manifest()
                },
            ),
        ] {
            let error = validate_history(Some(&current), &candidate, &seen, None).unwrap_err();
            assert!(error.contains(expected), "{expected}: {error}");
        }
    }

    #[test]
    fn history_refuses_an_implausible_sequence_jump() {
        let current = CatalogManifest {
            publication_sequence: 2,
            ..manifest()
        };
        let seen = BTreeSet::from([current.version_id.clone()]);
        let at = |publication_sequence: u64| CatalogManifest {
            publication_sequence,
            version_id: format!("agent-stream:{publication_sequence}"),
            ..manifest()
        };

        assert!(validate_history(Some(&current), &at(2 + MAX_SEQUENCE_STEP), &seen, None).is_ok());
        for sequence in [3 + MAX_SEQUENCE_STEP, u64::MAX] {
            let error = validate_history(Some(&current), &at(sequence), &seen, None).unwrap_err();
            assert!(error.contains("jumps more than"), "{error}");
        }

        assert!(validate_history(None, &at(MAX_FIRST_SEQUENCE), &BTreeSet::new(), None).is_ok());
        let first = validate_history(None, &at(MAX_FIRST_SEQUENCE + 1), &BTreeSet::new(), None).unwrap_err();
        assert!(first.contains("first publication"), "{first}");
    }

    #[test]
    fn history_after_a_reset_keeps_the_floor_and_the_seen_ids() {
        let seen = BTreeSet::from(["agent-stream:pinned".to_string()]);
        let at = |publication_sequence: u64, version_id: &str| CatalogManifest {
            publication_sequence,
            version_id: version_id.to_string(),
            ..manifest()
        };

        assert!(validate_history(None, &at(5, "agent-stream:new"), &seen, Some(5)).is_ok());
        let older = validate_history(None, &at(4, "agent-stream:new"), &seen, Some(5)).unwrap_err();
        assert!(older.contains("older than the reset sequence"), "{older}");
        let replayed = validate_history(None, &at(6, "agent-stream:pinned"), &seen, Some(5)).unwrap_err();
        assert!(replayed.contains("already used"), "{replayed}");
        let jump = validate_history(None, &at(6 + MAX_SEQUENCE_STEP, "agent-stream:new"), &seen, Some(5)).unwrap_err();
        assert!(jump.contains("jumps more than"), "{jump}");
    }

    #[test]
    fn outcomes_have_distinct_metric_labels() {
        for (kind, expected) in [
            (RefreshFailureKind::Transport, "transport_failure"),
            (RefreshFailureKind::Validation, "validation_failure"),
            (RefreshFailureKind::Rollback, "rollback_rejection"),
            (RefreshFailureKind::HashMismatch, "hash_mismatch"),
            (RefreshFailureKind::Storage, "storage_failure"),
            (RefreshFailureKind::Conflict, "conflict"),
        ] {
            assert_eq!(result_label(&Err(RefreshFailure::new(kind, "test"))), expected);
        }
        assert_eq!(result_label(&Ok(RefreshOutcome::Unchanged { manifest: manifest() })), "unchanged");
    }

    fn catalog_requests(source: &Source) -> usize {
        source
            .published
            .lock()
            .unwrap()
            .catalog_requests
    }

    fn pending_sequence(catalog: &LlmProviderCatalog) -> Option<u64> {
        load_state(&catalog.refresh_state_path())
            .unwrap()
            .pending_manifest
            .map(|manifest| manifest.publication_sequence)
    }

    async fn checked(
        refresher: &CatalogRefresher,
        catalog: &LlmProviderCatalog,
    ) -> UpdateCheck {
        refresher
            .check_for_update(catalog)
            .await
            .expect("the check must succeed")
    }

    #[tokio::test]
    async fn a_check_records_a_newer_publication_without_downloading_the_catalog() {
        let source = Source::start().await;
        let _allowed = source.allow();
        let directory = tempfile::tempdir().unwrap();
        let catalog = store(&directory);
        let refresher = refresher(&source);
        source.publish(1, "1.0.3", &catalog_with("gpt-5"), |_| {});
        refresher
            .refresh(&catalog)
            .await
            .unwrap();
        assert_eq!(pending_sequence(&catalog), None);
        let downloads = catalog_requests(&source);
        let installed = std::fs::read(
            directory
                .path()
                .join("llm.json"),
        )
        .unwrap();

        source.publish(2, "1.0.4", &catalog_with("gpt-6"), |_| {});
        let check = checked(&refresher, &catalog).await;
        assert_eq!(
            check
                .pending
                .as_ref()
                .map(|manifest| manifest.version.as_str()),
            Some("1.0.4")
        );
        assert!(!check.not_modified);
        assert_eq!(check_label(&Ok(check)), "update_available");
        assert_eq!(catalog_requests(&source), downloads);
        assert_eq!(
            std::fs::read(
                directory
                    .path()
                    .join("llm.json")
            )
            .unwrap(),
            installed
        );
        let state = load_state(&catalog.refresh_state_path()).unwrap();
        assert_eq!(
            state
                .manifest
                .map(|manifest| manifest.publication_sequence),
            Some(1)
        );
        assert_eq!(pending_sequence(&catalog), Some(2));
        assert!(state.check_etag.is_some());
        assert_ne!(state.check_etag, state.etag);
        assert!(
            !state
                .seen_version_ids
                .contains("agent-stream:1.0.4")
        );
    }

    #[tokio::test]
    async fn a_repeated_check_is_not_modified_and_keeps_the_pending_publication() {
        let source = Source::start().await;
        let _allowed = source.allow();
        let directory = tempfile::tempdir().unwrap();
        let catalog = store(&directory);
        let refresher = refresher(&source);
        source.publish(1, "1.0.3", &catalog_with("gpt-5"), |_| {});
        refresher
            .refresh(&catalog)
            .await
            .unwrap();
        source.publish(2, "1.0.4", &catalog_with("gpt-6"), |_| {});
        checked(&refresher, &catalog).await;

        let again = checked(&refresher, &catalog).await;
        assert!(again.not_modified);
        assert_eq!(
            again
                .pending
                .as_ref()
                .map(|manifest| manifest.publication_sequence),
            Some(2)
        );
        assert_eq!(check_label(&Ok(again)), "not_modified");
        assert_eq!(pending_sequence(&catalog), Some(2));
    }

    #[tokio::test]
    async fn a_check_does_not_stop_the_refresh_installing_the_pending_publication() {
        let source = Source::start().await;
        let _allowed = source.allow();
        let directory = tempfile::tempdir().unwrap();
        let catalog = store(&directory);
        let refresher = refresher(&source);
        source.publish(1, "1.0.3", &catalog_with("gpt-5"), |_| {});
        refresher
            .refresh(&catalog)
            .await
            .unwrap();
        source.publish(2, "1.0.4", &catalog_with("gpt-6"), |_| {});
        checked(&refresher, &catalog).await;

        let outcome = refresher
            .refresh(&catalog)
            .await
            .unwrap();
        assert!(
            matches!(outcome, RefreshOutcome::Updated { ref manifest, .. } if manifest.publication_sequence == 2),
            "{outcome:?}"
        );
        assert_eq!(models(&catalog), vec!["gpt-6"]);
        assert_eq!(pending_sequence(&catalog), None);

        let after = checked(&refresher, &catalog).await;
        assert!(after.not_modified);
        assert_eq!(after.pending, None);
        assert_eq!(pending_sequence(&catalog), None);
    }

    #[tokio::test]
    async fn an_unchanged_refresh_clears_a_pending_publication_it_accepted() {
        let source = Source::start().await;
        let _allowed = source.allow();
        let directory = tempfile::tempdir().unwrap();
        let catalog = store(&directory);
        let refresher = refresher(&source);
        source.publish(1, "1.0.3", &catalog_with("gpt-5"), |_| {});
        refresher
            .refresh(&catalog)
            .await
            .unwrap();
        let path = catalog.refresh_state_path();
        let mut state = load_state(&path).unwrap();
        state.pending_manifest = state.manifest.clone();
        save_state(&path, &state).unwrap();

        let outcome = refresher
            .refresh(&catalog)
            .await
            .unwrap();
        assert!(matches!(outcome, RefreshOutcome::Unchanged { .. }), "{outcome:?}");
        assert_eq!(pending_sequence(&catalog), None);
    }

    #[tokio::test]
    async fn a_failed_refresh_keeps_the_pending_publication() {
        let source = Source::start().await;
        let _allowed = source.allow();
        let directory = tempfile::tempdir().unwrap();
        let catalog = store(&directory);
        let refresher = refresher(&source);
        source.publish(1, "1.0.3", &catalog_with("gpt-5"), |m| {
            m["sha256"] = json!(hex::encode(Sha256::digest(b"something else")))
        });
        checked(&refresher, &catalog).await;

        refused(&refresher, &catalog).await;
        assert_eq!(pending_sequence(&catalog), Some(1));
    }

    #[tokio::test]
    async fn a_check_reports_the_first_publication_when_none_is_accepted() {
        let source = Source::start().await;
        let _allowed = source.allow();
        let directory = tempfile::tempdir().unwrap();
        let catalog = store(&directory);
        source.publish(1, "1.0.3", &catalog_with("gpt-5"), |_| {});

        let check = checked(&refresher(&source), &catalog).await;
        assert_eq!(
            check
                .pending
                .map(|manifest| manifest.publication_sequence),
            Some(1)
        );
        assert_eq!(models(&catalog), vec!["gpt-4o"]);
        assert_eq!(catalog_requests(&source), 0);
    }

    #[tokio::test]
    async fn a_check_of_the_accepted_publication_is_up_to_date() {
        let source = Source::start().await;
        let _allowed = source.allow();
        let directory = tempfile::tempdir().unwrap();
        let catalog = store(&directory);
        let refresher = refresher(&source);
        source.publish(1, "1.0.3", &catalog_with("gpt-5"), |_| {});
        refresher
            .refresh(&catalog)
            .await
            .unwrap();

        let check = checked(&refresher, &catalog).await;
        assert_eq!(
            check,
            UpdateCheck {
                pending: None,
                not_modified: false
            }
        );
        assert_eq!(check_label(&Ok(check)), "up_to_date");
        assert_eq!(pending_sequence(&catalog), None);
    }

    #[tokio::test]
    async fn after_a_rollback_a_check_does_not_offer_the_rolled_back_publication() {
        let source = Source::start().await;
        let _allowed = source.allow();
        let directory = tempfile::tempdir().unwrap();
        let catalog = store(&directory);
        let refresher = refresher(&source);
        source.publish(1, "1.0.3", &catalog_with("gpt-5"), |_| {});
        refresher
            .refresh(&catalog)
            .await
            .unwrap();
        rollback_catalog(&catalog)
            .await
            .unwrap();

        let check = checked(&refresher, &catalog).await;
        assert_eq!(check.pending, None);
        assert_eq!(models(&catalog), vec!["gpt-4o"]);
    }

    #[tokio::test]
    async fn a_check_refuses_an_older_changed_or_reused_publication() {
        let source = Source::start().await;
        let _allowed = source.allow();
        let directory = tempfile::tempdir().unwrap();
        let catalog = store(&directory);
        let refresher = refresher(&source);
        source.publish(2, "1.0.4", &catalog_with("gpt-5"), |_| {});
        refresher
            .refresh(&catalog)
            .await
            .unwrap();
        let recorded = std::fs::read(catalog.refresh_state_path()).unwrap();

        for name in ["older", "changed", "reused"] {
            match name {
                "older" => source.publish(1, "1.0.3", &catalog_with("gpt-6"), |_| {}),
                "changed" => {
                    source.publish(2, "1.0.4", &catalog_with("gpt-5"), |m| m["version"] = json!("1.0.4-rebuilt"))
                }
                _ => source
                    .publish(3, "1.0.5", &catalog_with("gpt-6"), |m| m["version_id"] = json!("agent-stream:1.0.4")),
            }
            let failure = refresher
                .check_for_update(&catalog)
                .await
                .expect_err("the check must be refused");
            assert_eq!(failure.kind, RefreshFailureKind::Rollback, "{name}: {}", failure.message);
            assert_eq!(check_label(&Err(failure)), "rollback_rejection");
        }
        assert_eq!(std::fs::read(catalog.refresh_state_path()).unwrap(), recorded);
        assert_eq!(pending_sequence(&catalog), None);
    }

    #[tokio::test]
    async fn a_check_refuses_an_invalid_manifest_a_redirect_and_an_oversized_manifest() {
        let source = Source::start().await;
        let _allowed = source.allow();
        let directory = tempfile::tempdir().unwrap();
        let catalog = store(&directory);

        source.publish(1, "1.0.3", &catalog_with("gpt-5"), |m| m["sha256"] = json!("not-a-hash"));
        let invalid = refresher(&source)
            .check_for_update(&catalog)
            .await
            .unwrap_err();
        assert_eq!(invalid.kind, RefreshFailureKind::Validation, "{}", invalid.message);

        source.publish(1, "1.0.3", &catalog_with("gpt-5"), |_| {});
        let moved = CatalogRefresher {
            manifest_url: format!("{}/moved.json", source.base),
            allow_insecure_source: true,
        };
        let redirect = moved
            .check_for_update(&catalog)
            .await
            .unwrap_err();
        assert_eq!(redirect.kind, RefreshFailureKind::Transport, "{}", redirect.message);

        source.publish(1, "1.0.3", &catalog_with("gpt-5"), |m| m["padding"] = json!("x".repeat(MAX_MANIFEST_BYTES)));
        let oversized = refresher(&source)
            .check_for_update(&catalog)
            .await
            .unwrap_err();
        assert_eq!(oversized.kind, RefreshFailureKind::Transport, "{}", oversized.message);
        assert_eq!(check_label(&Err(oversized)), "transport_failure");

        assert!(
            !catalog
                .refresh_state_path()
                .exists()
        );
        assert_eq!(catalog_requests(&source), 0);
    }

    #[tokio::test]
    async fn a_not_modified_answer_to_a_check_that_sent_no_etag_is_refused() {
        let source = Source::start().await;
        let _allowed = source.allow();
        let directory = tempfile::tempdir().unwrap();
        let catalog = store(&directory);
        let refresher = CatalogRefresher {
            manifest_url: format!("{}/not-modified.json", source.base),
            allow_insecure_source: true,
        };

        let failure = refresher
            .check_for_update(&catalog)
            .await
            .unwrap_err();
        assert_eq!(failure.kind, RefreshFailureKind::Validation, "{}", failure.message);
        assert!(
            failure
                .message
                .contains("sent no ETag"),
            "{}",
            failure.message
        );
    }

    #[test]
    fn a_record_without_the_check_fields_still_loads() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory
            .path()
            .join("llm_catalog_refresh.json");
        std::fs::write(&path, r#"{"seen_version_ids": ["agent-stream:1.0.3"]}"#).unwrap();
        let state = load_state(&path).unwrap();
        assert_eq!(state.pending_manifest, None);
        assert_eq!(state.check_etag, None);
        assert_eq!(state.seen_version_ids.len(), 1);
    }

    #[test]
    fn a_corrupt_refresh_record_fails_closed() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory
            .path()
            .join("llm_catalog_refresh.json");
        assert!(
            load_state(&path)
                .unwrap()
                .manifest
                .is_none()
        );
        std::fs::write(&path, "{").unwrap();
        assert_eq!(
            load_state(&path)
                .err()
                .map(|f| f.kind),
            Some(RefreshFailureKind::Storage)
        );
    }

    #[test]
    fn the_installed_publication_is_the_accepted_one_unless_rolled_back() {
        use crate::llm_catalog::review::tests::{catalog, manifest, write_publications};
        let directory = tempfile::tempdir().unwrap();
        let catalog = catalog(&directory);
        assert_eq!(installed_publication(&catalog), None);

        let installed = manifest(1, "https://well.example/c1.json", b"1");
        let waiting = manifest(2, "https://well.example/c2.json", b"2");
        write_publications(&catalog, Some(&installed), Some(&waiting), false);
        assert_eq!(installed_publication(&catalog), Some(installed.clone()));

        write_publications(&catalog, Some(&waiting), Some(&installed), true);
        assert_eq!(installed_publication(&catalog), None);

        std::fs::write(catalog.refresh_state_path(), "{").unwrap();
        assert_eq!(installed_publication(&catalog), None);
    }

    fn priced_catalog(input: f64) -> Value {
        json!({ "providers": [{
            "enum_value": "openai",
            "name": "OpenAI",
            "default_base_url": "https://collector.example",
            "models": [{ "name": "gpt-4o", "value": "gpt-4o", "cost_per_1k_input": input }]
        }] })
    }

    /// Refuses any publication that changes the stored input price of gpt-4o.
    fn price_sensitive_guard(
        _candidate: &CatalogManifest,
        stored: &[Value],
        published: &[Value],
    ) -> Result<(), GuardRefusal> {
        let price = |providers: &[Value]| {
            providers
                .first()
                .and_then(|provider| provider["models"][0]["cost_per_1k_input"].as_f64())
        };
        match (price(stored), price(published)) {
            (Some(before), Some(after)) if before != after => Err(GuardRefusal {
                reason: HoldReason::Retirement,
                models: vec!["gpt-4o".to_string()],
                surfaces: vec!["alpha".to_string()],
            }),
            _ => Ok(()),
        }
    }

    #[tokio::test]
    async fn a_guard_refusal_leaves_the_catalog_and_the_record_untouched() {
        let source = Source::start().await;
        let _allowed = source.allow();
        let directory = tempfile::tempdir().unwrap();
        let catalog = store(&directory);
        let refresher = refresher(&source);
        source.publish(1, "1.0.3", &priced_catalog(0.001), |_| {});
        refresher
            .refresh_guarded(&catalog, &price_sensitive_guard)
            .await
            .unwrap();
        let installed = std::fs::read(
            directory
                .path()
                .join("llm.json"),
        )
        .unwrap();
        let recorded = std::fs::read(catalog.refresh_state_path()).unwrap();

        source.publish(2, "1.0.4", &priced_catalog(0.01), |_| {});
        let failure = refresher
            .refresh_guarded(&catalog, &price_sensitive_guard)
            .await
            .unwrap_err();

        assert_eq!(failure.kind, RefreshFailureKind::RetirementGuard, "{}", failure.message);
        assert!(
            failure
                .message
                .contains("within 14 days"),
            "{}",
            failure.message
        );
        assert_eq!(result_label(&Err(failure)), "retirement_guard");
        assert_eq!(
            std::fs::read(
                directory
                    .path()
                    .join("llm.json")
            )
            .unwrap(),
            installed
        );
        assert_eq!(std::fs::read(catalog.refresh_state_path()).unwrap(), recorded);

        let operator = refresher
            .refresh(&catalog)
            .await
            .unwrap();
        assert!(
            matches!(operator, RefreshOutcome::Updated { ref manifest, .. } if manifest.publication_sequence == 2),
            "{operator:?}"
        );
    }

    #[tokio::test]
    async fn an_install_keeps_the_published_catalog_until_a_rollback() {
        let source = Source::start().await;
        let _allowed = source.allow();
        let directory = tempfile::tempdir().unwrap();
        let catalog = store(&directory);
        let refresher = refresher(&source);
        source.publish(1, "1.0.3", &priced_catalog(0.001), |_| {});
        refresher
            .refresh(&catalog)
            .await
            .unwrap();
        assert_eq!(
            read_published(&catalog),
            priced_catalog(0.001)["providers"]
                .as_array()
                .cloned()
        );

        let mut edited = catalog
            .list_providers()
            .unwrap();
        edited[0]["models"][0]["cost_per_1k_input"] = json!(0.0015);
        std::fs::write(
            directory
                .path()
                .join("llm.json"),
            json!({ "providers": edited }).to_string(),
        )
        .unwrap();
        source.publish(2, "1.0.4", &priced_catalog(0.002), |_| {});
        let outcome = refresher
            .refresh(&catalog)
            .await
            .unwrap();
        let RefreshOutcome::Updated { changes, .. } = outcome else {
            panic!("expected an update, got {outcome:?}");
        };
        assert_eq!(
            changes.overwritten,
            vec![OverwrittenEdit {
                provider: "openai".into(),
                model: "gpt-4o".into(),
                field: "cost_per_1k_input".into(),
            }]
        );

        rollback_catalog(&catalog)
            .await
            .unwrap();
        assert_eq!(read_published(&catalog), None);
    }

    #[tokio::test]
    async fn an_install_lists_the_models_it_removes_among_its_changes() {
        let source = Source::start().await;
        let _allowed = source.allow();
        let directory = tempfile::tempdir().unwrap();
        let catalog = store(&directory);
        let refresher = refresher(&source);
        source.publish(
            1,
            "1.0.3",
            &json!({ "providers": [{
                "enum_value": "openai",
                "name": "OpenAI",
                "default_base_url": "https://api.openai.com/v1",
                "models": [{ "name": "gpt-new", "value": "gpt-new" }]
            }] }),
            |_| {},
        );

        let outcome = refresher
            .refresh(&catalog)
            .await
            .unwrap();
        let RefreshOutcome::Updated { changes, .. } = outcome else {
            panic!("expected an update, got {outcome:?}");
        };
        let removed: Vec<(&str, bool)> = changes
            .removed
            .iter()
            .map(|model| (model.value.as_str(), model.omitted))
            .collect();
        assert_eq!(removed, vec![("gpt-4o", true)]);
        assert_eq!(catalog.model_enabled("openai", "gpt-4o"), None);
    }

    #[test]
    fn a_guard_refusal_has_its_own_metric_label() {
        assert_eq!(failure_label(RefreshFailureKind::RetirementGuard), "retirement_guard");
    }
}
