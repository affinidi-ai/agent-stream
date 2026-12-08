//! Daily check for a newer built-in model catalog publication, and its
//! install in automatic update mode.
//!
//! Runs only on the Active instance. The first check runs a few minutes after
//! startup, then every 24 hours; each wait adds a random delay so appliances
//! do not all reach the manifest source at once. A check that finds a
//! publication with a higher sequence than the accepted one records it as
//! pending. In manual mode, the default, it tells the holders of
//! `llm_catalog.edit` once per publication and installs nothing. In automatic
//! mode it installs the publication, after the retirement guard passes, then
//! runs the [`PostInstall`] steps. Price changes never hold an install back.
//! Without a newer publication nothing is installed, so a rollback holds until
//! the next publication. A guard refusal or a failed install leaves `llm.json`
//! unchanged and notifies the holders of `llm_catalog.edit`; the next daily
//! check tries again. A switch to automatic mode installs a pending
//! publication at once, through the same guarded path. An install takes only
//! the publication the check found: when the source has moved on, nothing is
//! installed and the next check takes the new one up. Every install and guard
//! refusal is a `security_audit` event.

use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use tracing::{info, warn};

use super::guards::{self, GuardRefusal, HoldReason};
use super::install::PostInstall;
use super::notifications::UpdateNotice;
use super::refresh::{CatalogManifest, CatalogRefresher, RefreshFailureKind, RefreshOutcome, pending_publication};
use super::review::{AnnouncedPublication, UpdateMode, read_record, record_announced, record_check};
use super::store::LlmProviderCatalog;
use crate::auth_manager::middleware::RbacGuard;
use crate::integrations::FileSystemNotificationStore;
use crate::pipes::FileSystemPipeStore;
use crate::pipes::model_usage::ModelUsageIndex;

const CHECK_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);
const CHECK_JITTER: Duration = Duration::from_secs(60 * 60);
const FIRST_CHECK_DELAY: Duration = Duration::from_secs(3 * 60);
const FIRST_CHECK_JITTER: Duration = Duration::from_secs(2 * 60);
/// How long a Standby waits before it looks again whether it is Active.
const STANDBY_RECHECK: Duration = Duration::from_secs(5 * 60);
/// The actor of every automatic install in the audit log.
const AUTO_INSTALL_ACTOR: &str = "system:auto-install";

fn jitter(max: Duration) -> Duration {
    Duration::from_millis(rand::random_range(0..=max.as_millis() as u64))
}

/// Every wait, jitter included, for real-process tests: read from
/// `AS_TEST_MODE=true` and `AS_TEST_LLM_CATALOG_CHECK_SECONDS`. Compiled into
/// debug builds only, like the other test-mode variables.
#[cfg(debug_assertions)]
fn test_check_period(var: impl Fn(&str) -> Option<String>) -> Option<Duration> {
    if var("AS_TEST_MODE").as_deref() != Some("true") {
        return None;
    }
    var("AS_TEST_LLM_CATALOG_CHECK_SECONDS")?
        .trim()
        .parse::<u64>()
        .ok()
        .filter(|seconds| *seconds > 0)
        .map(Duration::from_secs)
}

#[cfg(not(debug_assertions))]
fn test_check_period(_var: impl Fn(&str) -> Option<String>) -> Option<Duration> {
    None
}

/// What one check did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AutoInstall {
    /// The check failed, found no newer publication, or the refresh found the
    /// publication already installed.
    Nothing,
    /// Manual mode: the publication waits for a catalog editor. `announced`
    /// is whether this check gave its first notice.
    Waiting {
        publication_sequence: u64,
        announced: bool,
    },
    Installed {
        publication_sequence: u64,
    },
    HeldBack(HoldReason),
    Failed(RefreshFailureKind),
}

fn audit(
    outcome: &str,
    manifest: &CatalogManifest,
) {
    tracing::warn!(
        target: "security_audit",
        event = "llm_catalog_auto_install",
        outcome,
        actor_id = AUTO_INSTALL_ACTOR,
        version_id = %manifest.version_id,
        publication_sequence = manifest.publication_sequence,
        catalog_sha256 = %manifest.sha256,
        "Built-in LLM catalog automatic install"
    );
}

/// The stored update mode. An unreadable record counts as manual, so the
/// check never installs on a mode it cannot read.
fn update_mode(catalog: &LlmProviderCatalog) -> UpdateMode {
    read_record(catalog)
        .map(|record| record.update_mode)
        .unwrap_or_else(|e| {
            warn!(error = %e, "Model list update mode cannot be read; the check installs nothing");
            UpdateMode::Manual
        })
}

/// The guard of an automatic install of `pending`. It runs under the refresh
/// lock before anything is written, so it reads the update mode again: a
/// switch to manual during the check holds the install back. A `candidate`
/// other than `pending` is held back too, so the install never takes a
/// publication nobody was told about. Then the retirement guard runs.
fn install_guard(
    catalog: &LlmProviderCatalog,
    pending: &CatalogManifest,
    candidate: &CatalogManifest,
    stored: &[Value],
    published: &[Value],
    usage: &ModelUsageIndex,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<(), GuardRefusal> {
    let refusal = |reason| GuardRefusal {
        reason,
        models: Vec::new(),
        surfaces: Vec::new(),
    };
    if update_mode(catalog) == UpdateMode::Manual {
        return Err(refusal(HoldReason::ManualMode));
    }
    if candidate != pending {
        return Err(refusal(HoldReason::Superseded));
    }
    guards::check(stored, published, usage, now)
}

pub(crate) struct UpdateCheckTask {
    refresher: CatalogRefresher,
    post_install: PostInstall,
}

impl UpdateCheckTask {
    /// A check of the manifest at `refresh_url`. Notices go to the users
    /// `gate` finds, and `pipe_store` holds the Surfaces the retirement guard
    /// and the post-install scan look at.
    pub(crate) fn new(
        catalog: Arc<LlmProviderCatalog>,
        refresh_url: String,
        allow_insecure_source: bool,
        notifications: Arc<FileSystemNotificationStore>,
        pipe_store: Option<Arc<FileSystemPipeStore>>,
        gate: &RbacGuard,
    ) -> Self {
        Self {
            refresher: CatalogRefresher::new(refresh_url, allow_insecure_source, &catalog),
            post_install: PostInstall {
                catalog,
                notifications: Some(notifications),
                users: gate.storage.clone(),
                rbac: gate.rbac_config.clone(),
                pipe_store,
            },
        }
    }

    async fn run(self) {
        let test_period = test_check_period(|name| std::env::var(name).ok());
        tokio::time::sleep(test_period.unwrap_or_else(|| FIRST_CHECK_DELAY + jitter(FIRST_CHECK_JITTER))).await;
        loop {
            if !crate::server::mode::is_ready_to_serve() {
                tokio::time::sleep(test_period.unwrap_or(STANDBY_RECHECK)).await;
                continue;
            }
            self.check_once().await;
            tokio::time::sleep(test_period.unwrap_or_else(|| CHECK_INTERVAL + jitter(CHECK_JITTER))).await;
        }
    }

    /// Check the manifest for a publication newer than the accepted one. In
    /// manual mode tell catalog editors about it; in automatic mode install
    /// it. A failed check is logged and counted by the check itself.
    pub(crate) async fn check_once(&self) -> AutoInstall {
        let catalog = &self.post_install.catalog;
        let Ok(check) = self
            .refresher
            .check_for_update(catalog)
            .await
        else {
            return AutoInstall::Nothing;
        };
        if let Err(e) = record_check(catalog, chrono::Utc::now()) {
            warn!(error = %e, "Model list update check time could not be recorded");
        }
        let Some(pending) = check.pending else {
            return AutoInstall::Nothing;
        };
        if update_mode(catalog) == UpdateMode::Manual {
            return announce(&self.post_install, pending).await;
        }
        install_guarded(&self.refresher, &self.post_install, pending).await
    }
}

/// Give catalog editors the `available` notice for `pending`, once per
/// publication: a publication the review record names as announced gets
/// none, so a deleted notice is not given again. The record names it only
/// once a notice was given.
async fn announce(
    post_install: &PostInstall,
    pending: CatalogManifest,
) -> AutoInstall {
    let catalog = &post_install.catalog;
    let publication_sequence = pending.publication_sequence;
    let publication = AnnouncedPublication {
        publication_sequence,
        version_id: pending.version_id.clone(),
    };
    let recorded = read_record(catalog).is_ok_and(|record| record.announced.as_ref() == Some(&publication));
    let announced = !recorded
        && post_install
            .notify(&UpdateNotice::available(pending))
            .await;
    if announced && let Err(e) = record_announced(catalog, publication) {
        warn!(error = %e, "Model list announcement could not be recorded");
    }
    AutoInstall::Waiting {
        publication_sequence,
        announced,
    }
}

/// Install `pending`, the publication the last check found, behind
/// [`install_guard`], then run the [`PostInstall`] steps. A switch to manual
/// before the install writes announces the publication instead. When the
/// source has moved on to another publication, nothing is installed and the
/// next check takes it up. A guard refusal or a failed install leaves
/// `llm.json` unchanged and notifies the holders of `llm_catalog.edit`.
async fn install_guarded(
    refresher: &CatalogRefresher,
    post_install: &PostInstall,
    pending: CatalogManifest,
) -> AutoInstall {
    let catalog = &post_install.catalog;
    let usage = post_install.usage().await;
    let guard = |candidate: &CatalogManifest, stored: &[Value], published: &[Value]| -> Result<(), GuardRefusal> {
        install_guard(catalog, &pending, candidate, stored, published, &usage, chrono::Utc::now())
    };
    match refresher
        .refresh_guarded(catalog, &guard)
        .await
    {
        Ok(outcome) => {
            let installed = match &outcome {
                RefreshOutcome::Updated { manifest, .. } => {
                    audit("installed", manifest);
                    AutoInstall::Installed {
                        publication_sequence: manifest.publication_sequence,
                    }
                }
                RefreshOutcome::Unchanged { .. } => AutoInstall::Nothing,
            };
            post_install
                .run(&outcome, true)
                .await;
            installed
        }
        Err(failure) => match failure.held_back {
            Some(held_back) if held_back.refusal.reason == HoldReason::ManualMode => {
                announce(post_install, held_back.manifest).await
            }
            Some(held_back) if held_back.refusal.reason == HoldReason::Superseded => {
                info!(
                    pending_sequence = pending.publication_sequence,
                    served_sequence = held_back
                        .manifest
                        .publication_sequence,
                    "Built-in LLM catalog install skipped; the source serves another publication"
                );
                AutoInstall::Nothing
            }
            Some(held_back) => {
                audit("retirement_guard", &held_back.manifest);
                post_install
                    .notify(&UpdateNotice::held_back(held_back.manifest.clone(), &held_back.refusal))
                    .await;
                AutoInstall::HeldBack(held_back.refusal.reason)
            }
            None => {
                post_install
                    .notify(&UpdateNotice::failed(pending, failure.kind))
                    .await;
                AutoInstall::Failed(failure.kind)
            }
        },
    }
}

/// After a switch to automatic mode, install the publication a check recorded
/// as pending, through the same guarded path as the daily check. Installs
/// nothing when no publication is pending, or on a Standby: only the Active
/// instance writes shared state in the background, and its next check
/// installs the publication.
pub(crate) async fn install_pending(
    refresher: &CatalogRefresher,
    post_install: &PostInstall,
) -> AutoInstall {
    if !crate::server::mode::is_ready_to_serve() {
        info!("Built-in LLM catalog install skipped; this instance is not Active");
        return AutoInstall::Nothing;
    }
    match pending_publication(&post_install.catalog) {
        Some(pending) => install_guarded(refresher, post_install, pending).await,
        None => AutoInstall::Nothing,
    }
}

/// Start the daily update check when `refresh_url` is set and not blank.
/// Returns whether it was started.
pub fn spawn_update_check(
    catalog: Arc<LlmProviderCatalog>,
    refresh_url: Option<String>,
    allow_insecure_source: bool,
    notifications: Arc<FileSystemNotificationStore>,
    pipe_store: Option<Arc<FileSystemPipeStore>>,
    gate: &RbacGuard,
) -> bool {
    let Some(url) = refresh_url.filter(|u| !u.trim().is_empty()) else {
        return false;
    };
    tokio::spawn(UpdateCheckTask::new(catalog, url, allow_insecure_source, notifications, pipe_store, gate).run());
    true
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::auth::types::{UserRole, UserStatus};
    use crate::integrations::NotificationStore;
    use crate::llm_catalog::notifications::tests::{add_user, fixture};
    use crate::llm_catalog::refresh::pending_publication;
    use crate::llm_catalog::review::set_update_mode;
    use crate::llm_catalog::router::tests::security_audit_events;
    use crate::rbac::RbacConfig;
    use axum::http::StatusCode;
    use axum::response::IntoResponse;
    use serde_json::json;
    use sha2::{Digest, Sha256};
    use std::collections::HashMap;
    use std::sync::Mutex as StdMutex;

    /// A local Affinidi Well serving model list publications.
    pub(crate) struct Well {
        base: String,
        files: Arc<StdMutex<HashMap<String, Vec<u8>>>>,
        server: tokio::task::JoinHandle<()>,
    }

    impl Drop for Well {
        fn drop(&mut self) {
            self.server.abort();
        }
    }

    impl Well {
        pub(crate) async fn start() -> Self {
            let files: Arc<StdMutex<HashMap<String, Vec<u8>>>> = Arc::default();
            let served = files.clone();
            let app =
                axum::Router::new().route(
                    "/llm/v1/{*path}",
                    axum::routing::get(move |axum::extract::Path(path): axum::extract::Path<String>| {
                        let body = served
                            .lock()
                            .unwrap()
                            .get(&path)
                            .cloned();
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
                files,
                server,
            }
        }

        pub(crate) fn manifest_url(&self) -> String {
            format!("{}/current.json", self.base)
        }

        fn catalog_url(
            &self,
            sequence: u64,
        ) -> String {
            format!("{}/catalogues/{sequence}.json", self.base)
        }

        pub(crate) fn allow(&self) -> crate::url_validation::test_service_endpoints::Allowed {
            let mut urls = vec![self.manifest_url()];
            urls.extend((0..=5).map(|sequence| self.catalog_url(sequence)));
            crate::url_validation::test_service_endpoints::allow(&urls)
        }

        fn publish_manifest(
            &self,
            manifest: Value,
        ) {
            self.files
                .lock()
                .unwrap()
                .insert("current.json".to_string(), serde_json::to_vec(&manifest).unwrap());
        }

        pub(crate) fn publish(
            &self,
            sequence: u64,
            input_price: f64,
        ) {
            self.publish_models(
                sequence,
                json!([{ "name": "gpt-4o", "value": "gpt-4o", "cost_per_1k_input": input_price }]),
            );
        }

        /// Publish an OpenAI provider holding `models`.
        pub(crate) fn publish_models(
            &self,
            sequence: u64,
            models: Value,
        ) -> CatalogManifest {
            self.publish_document(
                sequence,
                &json!({ "providers": [{
                    "enum_value": "openai",
                    "name": "OpenAI",
                    "default_base_url": "https://api.openai.com/v1",
                    "models": models
                }] }),
            )
        }

        /// Serve `document` as publication `sequence` and return its manifest.
        pub(crate) fn publish_document(
            &self,
            sequence: u64,
            document: &Value,
        ) -> CatalogManifest {
            let bytes = serde_json::to_vec(document).unwrap();
            let manifest = json!({
                "schema_version": 1,
                "publication_sequence": sequence,
                "version_id": format!("agent-stream:{sequence}"),
                "version": format!("1.0.{sequence}"),
                "catalogue_url": self.catalog_url(sequence),
                "sha256": hex::encode(Sha256::digest(&bytes)),
                "size_bytes": bytes.len(),
                "published_at": "2026-11-19T00:00:00Z",
            });
            self.publish_manifest(manifest.clone());
            self.files
                .lock()
                .unwrap()
                .insert(format!("catalogues/{sequence}.json"), bytes);
            serde_json::from_value(manifest).unwrap()
        }
    }

    /// An OpenAI model `gpt-4o` that retires three days from now.
    pub(crate) fn gpt_4o_retiring_soon() -> Value {
        json!([{
            "name": "gpt-4o",
            "value": "gpt-4o",
            "status": "deprecated",
            "retires_at": chrono::Utc::now() + chrono::Duration::days(3),
        }])
    }

    /// A Surface store holding one Surface that uses `gpt-4o`.
    pub(crate) async fn pipes_using_gpt_4o(directory: &tempfile::TempDir) -> Arc<FileSystemPipeStore> {
        let store = FileSystemPipeStore::new(
            directory
                .path()
                .to_string_lossy()
                .into_owned(),
        )
        .await
        .unwrap();
        store
            .save(crate::llm_catalog::guards::tests::surface_using("alpha", "gpt-4o"))
            .await
            .unwrap();
        Arc::new(store)
    }

    fn catalog(directory: &tempfile::TempDir) -> Arc<LlmProviderCatalog> {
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
        Arc::new(LlmProviderCatalog::new(path, None).unwrap())
    }

    async fn task(
        well: &Well,
        directory: &tempfile::TempDir,
        mode: UpdateMode,
    ) -> (UpdateCheckTask, tempfile::TempDir) {
        let f = fixture().await;
        add_user(&f.users, "admin", UserRole::Administrator, UserStatus::Approved).await;
        add_user(&f.users, "user", UserRole::User, UserStatus::Approved).await;
        let catalog = catalog(directory);
        set_update_mode(&catalog, mode).unwrap();
        let task = UpdateCheckTask {
            refresher: CatalogRefresher::new(well.manifest_url(), true, &catalog),
            post_install: PostInstall {
                catalog,
                notifications: Some(Arc::new(f.store)),
                users: Arc::new(f.users),
                rbac: Arc::new(RbacConfig::default()),
                pipe_store: None,
            },
        };
        (task, f._temp)
    }

    async fn outcomes(
        task: &UpdateCheckTask,
        user_id: &str,
    ) -> Vec<String> {
        let mut outcomes: Vec<String> = task
            .post_install
            .notifications
            .as_ref()
            .unwrap()
            .list_for_user(user_id, false)
            .await
            .unwrap()
            .into_iter()
            .filter_map(|n| {
                n.metadata["outcome"]
                    .as_str()
                    .map(|outcome| {
                        format!(
                            "{}:{outcome}",
                            n.metadata["version"]
                                .as_str()
                                .unwrap_or_default()
                        )
                    })
            })
            .collect();
        outcomes.sort();
        outcomes
    }

    fn input_price(task: &UpdateCheckTask) -> Option<f64> {
        task.post_install
            .catalog
            .list_providers()
            .unwrap()[0]["models"][0]["cost_per_1k_input"]
            .as_f64()
    }

    #[tokio::test]
    async fn a_newer_publication_installs_itself_and_tells_every_user_once() {
        let well = Well::start().await;
        let _allowed = well.allow();
        well.publish(2, 0.001);
        let directory = tempfile::tempdir().unwrap();
        let (task, _users) = task(&well, &directory, UpdateMode::Automatic).await;

        let before = chrono::Utc::now();
        let (installed, events) = security_audit_events(task.check_once()).await;
        assert_eq!(installed, AutoInstall::Installed { publication_sequence: 2 });
        assert_eq!(input_price(&task), Some(0.001));
        assert_eq!(outcomes(&task, "admin").await, vec!["1.0.2:installed"]);
        assert_eq!(outcomes(&task, "user").await, vec!["1.0.2:installed"]);
        let checked = crate::llm_catalog::review::read_record(&task.post_install.catalog)
            .unwrap()
            .last_checked_at
            .unwrap();
        assert!(checked >= before);

        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(events[0]["event"], "llm_catalog_auto_install");
        assert_eq!(events[0]["outcome"], "installed");
        assert_eq!(events[0]["actor_id"], AUTO_INSTALL_ACTOR);
        assert_eq!(events[0]["version_id"], "agent-stream:2");
        assert_eq!(events[0]["publication_sequence"], "2");
        assert_eq!(events[0]["catalog_sha256"].len(), 64);

        let (again, events) = security_audit_events(task.check_once()).await;
        assert_eq!(again, AutoInstall::Nothing, "no install without a newer sequence");
        assert!(events.is_empty(), "{events:?}");
        assert_eq!(
            outcomes(&task, "admin")
                .await
                .len(),
            1
        );
    }

    #[tokio::test]
    async fn a_sharp_price_change_still_installs_itself() {
        let well = Well::start().await;
        let _allowed = well.allow();
        well.publish(2, 0.001);
        let directory = tempfile::tempdir().unwrap();
        let (task, _users) = task(&well, &directory, UpdateMode::Automatic).await;
        task.check_once().await;

        for (sequence, price) in [(3, 0.1), (4, 0.0)] {
            well.publish(sequence, price);
            assert_eq!(task.check_once().await, AutoInstall::Installed { publication_sequence: sequence });
            assert_eq!(input_price(&task), Some(price));
        }
        assert_eq!(outcomes(&task, "admin").await, vec!["1.0.2:installed", "1.0.3:installed", "1.0.4:installed"]);
    }

    #[tokio::test]
    async fn a_failed_install_tells_catalog_editors_and_changes_nothing() {
        let well = Well::start().await;
        let _allowed = well.allow();
        well.publish(2, 0.001);
        well.files
            .lock()
            .unwrap()
            .insert("catalogues/2.json".to_string(), b"{}".to_vec());
        let directory = tempfile::tempdir().unwrap();
        let (task, _users) = task(&well, &directory, UpdateMode::Automatic).await;

        assert_eq!(task.check_once().await, AutoInstall::Failed(RefreshFailureKind::HashMismatch));
        assert_eq!(input_price(&task), None);
        assert_eq!(outcomes(&task, "admin").await, vec!["1.0.2:failed"]);
        assert!(
            outcomes(&task, "user")
                .await
                .is_empty()
        );
    }

    #[tokio::test]
    async fn test_manual_mode_holds_a_newer_publication_and_tells_catalog_editors_once() {
        let well = Well::start().await;
        let _allowed = well.allow();
        well.publish(2, 0.001);
        let directory = tempfile::tempdir().unwrap();
        let (task, _users) = task(&well, &directory, UpdateMode::Manual).await;
        let catalog = &task.post_install.catalog;
        let before = std::fs::read(
            catalog
                .refresh_state_path()
                .with_file_name("llm.json"),
        )
        .unwrap();

        let (waiting, events) = security_audit_events(task.check_once()).await;

        assert_eq!(
            waiting,
            AutoInstall::Waiting {
                publication_sequence: 2,
                announced: true,
            }
        );
        assert!(events.is_empty(), "{events:?}");
        assert_eq!(input_price(&task), None);
        assert_eq!(
            std::fs::read(
                catalog
                    .refresh_state_path()
                    .with_file_name("llm.json")
            )
            .unwrap(),
            before
        );
        assert_eq!(pending_publication(catalog).map(|pending| pending.publication_sequence), Some(2));
        assert_eq!(outcomes(&task, "admin").await, vec!["1.0.2:available"]);
        assert!(
            outcomes(&task, "user")
                .await
                .is_empty()
        );

        assert_eq!(
            task.check_once().await,
            AutoInstall::Waiting {
                publication_sequence: 2,
                announced: false,
            }
        );
        assert_eq!(outcomes(&task, "admin").await, vec!["1.0.2:available"], "a second check sends no notice");

        well.publish(3, 0.002);
        assert_eq!(
            task.check_once().await,
            AutoInstall::Waiting {
                publication_sequence: 3,
                announced: true,
            }
        );
        assert_eq!(outcomes(&task, "admin").await, vec!["1.0.2:available", "1.0.3:available"]);
        assert_eq!(input_price(&task), None);
    }

    #[tokio::test]
    async fn test_a_deleted_available_notice_is_not_given_again_for_the_same_publication() {
        let well = Well::start().await;
        let _allowed = well.allow();
        well.publish(2, 0.001);
        let directory = tempfile::tempdir().unwrap();
        let (task, _users) = task(&well, &directory, UpdateMode::Manual).await;
        task.check_once().await;
        let store = task
            .post_install
            .notifications
            .as_ref()
            .unwrap();
        for notice in store
            .list_for_user("admin", false)
            .await
            .unwrap()
        {
            store
                .delete("admin", &notice.id)
                .await
                .unwrap();
        }

        assert_eq!(
            task.check_once().await,
            AutoInstall::Waiting {
                publication_sequence: 2,
                announced: false,
            }
        );
        assert!(
            outcomes(&task, "admin")
                .await
                .is_empty(),
            "a deleted notice stays deleted"
        );

        well.publish(3, 0.002);
        assert_eq!(
            task.check_once().await,
            AutoInstall::Waiting {
                publication_sequence: 3,
                announced: true,
            }
        );
        assert_eq!(outcomes(&task, "admin").await, vec!["1.0.3:available"]);
        assert_eq!(
            read_record(&task.post_install.catalog)
                .unwrap()
                .announced,
            Some(AnnouncedPublication {
                publication_sequence: 3,
                version_id: "agent-stream:3".to_string(),
            })
        );
    }

    #[test]
    fn test_the_install_guard_holds_back_once_the_mode_is_manual() {
        let directory = tempfile::tempdir().unwrap();
        let catalog = catalog(&directory);
        let usage = ModelUsageIndex::default();
        let now = chrono::Utc::now();
        let pending = crate::llm_catalog::notifications::tests::manifest(2);

        set_update_mode(&catalog, UpdateMode::Automatic).unwrap();
        assert_eq!(install_guard(&catalog, &pending, &pending, &[], &[], &usage, now), Ok(()));

        set_update_mode(&catalog, UpdateMode::Manual).unwrap();
        assert_eq!(
            install_guard(&catalog, &pending, &pending, &[], &[], &usage, now),
            Err(GuardRefusal {
                reason: HoldReason::ManualMode,
                models: Vec::new(),
                surfaces: Vec::new(),
            })
        );
    }

    #[test]
    fn test_the_install_guard_holds_back_a_publication_other_than_the_pending_one() {
        let directory = tempfile::tempdir().unwrap();
        let catalog = catalog(&directory);
        set_update_mode(&catalog, UpdateMode::Automatic).unwrap();
        let pending = crate::llm_catalog::notifications::tests::manifest(2);
        let served = crate::llm_catalog::notifications::tests::manifest(3);

        assert_eq!(
            install_guard(&catalog, &pending, &served, &[], &[], &ModelUsageIndex::default(), chrono::Utc::now()),
            Err(GuardRefusal {
                reason: HoldReason::Superseded,
                models: Vec::new(),
                surfaces: Vec::new(),
            })
        );
    }

    #[test]
    fn test_a_standby_installs_no_pending_publication() {
        use crate::server::mode::{
            MODE_TEST_LOCK, ServerMode, current_activation_generation, mark_activation_ready, set_server_mode,
        };
        let _mode = MODE_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let well = Well::start().await;
                let _allowed = well.allow();
                well.publish(2, 0.001);
                let directory = tempfile::tempdir().unwrap();
                let (task, _users) = task(&well, &directory, UpdateMode::Manual).await;
                task.check_once().await;
                set_update_mode(&task.post_install.catalog, UpdateMode::Automatic).unwrap();

                set_server_mode(ServerMode::Standby);
                let on_standby = install_pending(&task.refresher, &task.post_install).await;
                let price_on_standby = input_price(&task);
                set_server_mode(ServerMode::Active);
                assert!(mark_activation_ready(current_activation_generation()));
                let on_active = install_pending(&task.refresher, &task.post_install).await;

                assert_eq!(on_standby, AutoInstall::Nothing);
                assert_eq!(price_on_standby, None);
                assert_eq!(on_active, AutoInstall::Installed { publication_sequence: 2 });
            });
    }

    #[tokio::test]
    async fn test_installing_a_pending_publication_the_source_replaced_installs_nothing() {
        let well = Well::start().await;
        let _allowed = well.allow();
        well.publish(2, 0.001);
        let directory = tempfile::tempdir().unwrap();
        let (task, _users) = task(&well, &directory, UpdateMode::Manual).await;
        task.check_once().await;
        set_update_mode(&task.post_install.catalog, UpdateMode::Automatic).unwrap();
        well.publish(3, 0.002);

        let installed = install_pending(&task.refresher, &task.post_install).await;

        assert_eq!(installed, AutoInstall::Nothing);
        assert_eq!(input_price(&task), None);
    }

    #[tokio::test]
    async fn test_a_switch_to_manual_before_the_write_installs_nothing() {
        let well = Well::start().await;
        let _allowed = well.allow();
        well.publish(2, 0.001);
        let directory = tempfile::tempdir().unwrap();
        let (task, _users) = task(&well, &directory, UpdateMode::Automatic).await;
        let catalog = &task.post_install.catalog;
        let usage = ModelUsageIndex::default();
        let switch_then_guard =
            |candidate: &CatalogManifest, stored: &[Value], published: &[Value]| -> Result<(), GuardRefusal> {
                set_update_mode(catalog, UpdateMode::Manual).unwrap();
                install_guard(catalog, candidate, candidate, stored, published, &usage, chrono::Utc::now())
            };

        let failure = task
            .refresher
            .refresh_guarded(catalog, &switch_then_guard)
            .await
            .unwrap_err();

        assert_eq!(failure.kind, RefreshFailureKind::ManualMode);
        assert_eq!(
            failure
                .held_back
                .map(|held_back| held_back
                    .manifest
                    .publication_sequence),
            Some(2)
        );
        assert_eq!(input_price(&task), None);
    }

    #[tokio::test]
    async fn test_an_unreadable_mode_installs_nothing() {
        let well = Well::start().await;
        let _allowed = well.allow();
        well.publish(2, 0.001);
        let directory = tempfile::tempdir().unwrap();
        let (task, _users) = task(&well, &directory, UpdateMode::Automatic).await;
        let record = task
            .post_install
            .catalog
            .refresh_state_path()
            .with_file_name("llm_catalog_review.json");
        std::fs::write(record, r#"{"update_mode":"sometimes"}"#).unwrap();

        assert!(matches!(task.check_once().await, AutoInstall::Waiting { publication_sequence: 2, .. }));
        assert_eq!(input_price(&task), None);
    }

    #[tokio::test]
    async fn test_a_switch_to_automatic_installs_the_pending_publication() {
        let well = Well::start().await;
        let _allowed = well.allow();
        well.publish(2, 0.001);
        let directory = tempfile::tempdir().unwrap();
        let (task, _users) = task(&well, &directory, UpdateMode::Manual).await;
        task.check_once().await;
        set_update_mode(&task.post_install.catalog, UpdateMode::Automatic).unwrap();

        let (installed, events) = security_audit_events(install_pending(&task.refresher, &task.post_install)).await;

        assert_eq!(installed, AutoInstall::Installed { publication_sequence: 2 });
        assert_eq!(input_price(&task), Some(0.001));
        assert_eq!(pending_publication(&task.post_install.catalog), None);
        assert_eq!(outcomes(&task, "admin").await, vec!["1.0.2:available", "1.0.2:installed"]);
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(events[0]["outcome"], "installed");
        assert_eq!(events[0]["actor_id"], AUTO_INSTALL_ACTOR);
    }

    #[tokio::test]
    async fn test_a_switch_to_automatic_holds_back_a_pending_publication_the_guard_refuses() {
        let well = Well::start().await;
        let _allowed = well.allow();
        well.publish_models(2, gpt_4o_retiring_soon());
        let directory = tempfile::tempdir().unwrap();
        let pipes = tempfile::tempdir().unwrap();
        let (mut task, _users) = task(&well, &directory, UpdateMode::Manual).await;
        task.post_install.pipe_store = Some(pipes_using_gpt_4o(&pipes).await);
        task.check_once().await;
        set_update_mode(&task.post_install.catalog, UpdateMode::Automatic).unwrap();

        let (held, events) = security_audit_events(install_pending(&task.refresher, &task.post_install)).await;

        assert_eq!(held, AutoInstall::HeldBack(HoldReason::Retirement));
        let models = task
            .post_install
            .catalog
            .list_providers()
            .unwrap();
        assert_eq!(models[0]["models"][0].get("status"), None, "llm.json should be unchanged");
        assert_eq!(
            pending_publication(&task.post_install.catalog).map(|pending| pending.publication_sequence),
            Some(2)
        );
        assert_eq!(outcomes(&task, "admin").await, vec!["1.0.2:available", "1.0.2:held_back"]);
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(events[0]["outcome"], "retirement_guard");
    }

    #[tokio::test]
    async fn test_a_switch_to_automatic_with_nothing_pending_installs_nothing() {
        let well = Well::start().await;
        let _allowed = well.allow();
        well.publish(2, 0.001);
        let directory = tempfile::tempdir().unwrap();
        let (task, _users) = task(&well, &directory, UpdateMode::Automatic).await;

        let (nothing, events) = security_audit_events(install_pending(&task.refresher, &task.post_install)).await;

        assert_eq!(nothing, AutoInstall::Nothing);
        assert_eq!(input_price(&task), None);
        assert!(events.is_empty(), "{events:?}");
        assert!(
            outcomes(&task, "admin")
                .await
                .is_empty()
        );
    }

    #[tokio::test]
    async fn a_failed_check_installs_nothing() {
        let well = Well::start().await;
        let _allowed = well.allow();
        let directory = tempfile::tempdir().unwrap();
        let (task, _users) = task(&well, &directory, UpdateMode::Automatic).await;

        assert_eq!(task.check_once().await, AutoInstall::Nothing);
        assert!(
            outcomes(&task, "admin")
                .await
                .is_empty()
        );
        assert_eq!(
            crate::llm_catalog::review::read_record(&task.post_install.catalog)
                .unwrap()
                .last_checked_at,
            None
        );

        well.publish_manifest(json!({ "schema_version": 1, "publication_sequence": 0 }));
        assert_eq!(task.check_once().await, AutoInstall::Nothing);
        assert!(
            outcomes(&task, "admin")
                .await
                .is_empty()
        );
    }

    #[test]
    fn jitter_stays_within_its_bound() {
        let max = Duration::from_secs(2);
        for _ in 0..100 {
            assert!(jitter(max) <= max);
        }
        assert_eq!(jitter(Duration::ZERO), Duration::ZERO);
    }

    #[test]
    fn the_test_check_period_needs_test_mode_and_a_positive_number() {
        let period = |vars: &[(&str, &str)]| {
            let vars: Vec<(String, String)> = vars
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            test_check_period(move |name| {
                vars.iter()
                    .find(|(k, _)| k == name)
                    .map(|(_, v)| v.clone())
            })
        };
        assert_eq!(
            period(&[("AS_TEST_MODE", "true"), ("AS_TEST_LLM_CATALOG_CHECK_SECONDS", " 2 ")]),
            Some(Duration::from_secs(2))
        );
        assert_eq!(period(&[("AS_TEST_LLM_CATALOG_CHECK_SECONDS", "2")]), None);
        assert_eq!(period(&[("AS_TEST_MODE", "1"), ("AS_TEST_LLM_CATALOG_CHECK_SECONDS", "2")]), None);
        assert_eq!(period(&[("AS_TEST_MODE", "true"), ("AS_TEST_LLM_CATALOG_CHECK_SECONDS", "0")]), None);
        assert_eq!(period(&[("AS_TEST_MODE", "true"), ("AS_TEST_LLM_CATALOG_CHECK_SECONDS", "soon")]), None);
        assert_eq!(period(&[("AS_TEST_MODE", "true")]), None);
    }

    #[tokio::test]
    async fn a_blank_refresh_url_starts_nothing() {
        let f = fixture().await;
        let directory = tempfile::tempdir().unwrap();
        let gate = RbacGuard::new(Arc::new(f.users), Arc::new(RbacConfig::default()));
        let store = Arc::new(f.store);
        assert!(!spawn_update_check(catalog(&directory), None, false, store.clone(), None, &gate));
        assert!(!spawn_update_check(catalog(&directory), Some("  ".into()), false, store, None, &gate));
    }
}
