//! Daily check for a newer built-in model catalog publication.
//!
//! Runs only on the Active instance. The first check runs a few minutes after
//! startup, then every 24 hours; each wait adds a random delay so appliances
//! do not all reach the manifest source at once. A check that finds a pending
//! publication gives every holder of `llm_catalog.edit` its update
//! notification. The check never installs anything.

use std::sync::Arc;
use std::time::Duration;

use tracing::{info, warn};

use super::notifications::ensure_update_notifications;
use super::refresh::CatalogRefresher;
use super::review::record_check;
use super::store::LlmProviderCatalog;
use crate::auth::storage::PasskeyStorage;
use crate::auth_manager::middleware::RbacGuard;
use crate::integrations::FileSystemNotificationStore;
use crate::rbac::RbacConfig;

const CHECK_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);
const CHECK_JITTER: Duration = Duration::from_secs(60 * 60);
const FIRST_CHECK_DELAY: Duration = Duration::from_secs(3 * 60);
const FIRST_CHECK_JITTER: Duration = Duration::from_secs(2 * 60);
/// How long a Standby waits before it looks again whether it is Active.
const STANDBY_RECHECK: Duration = Duration::from_secs(5 * 60);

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

pub(crate) struct UpdateCheckTask {
    refresher: CatalogRefresher,
    catalog: Arc<LlmProviderCatalog>,
    notifications: Arc<FileSystemNotificationStore>,
    users: Arc<PasskeyStorage>,
    rbac: Arc<RbacConfig>,
}

impl UpdateCheckTask {
    /// A check of the manifest at `refresh_url` whose recipients are the
    /// users `gate` finds holding `llm_catalog.edit`.
    pub(crate) fn new(
        catalog: Arc<LlmProviderCatalog>,
        refresh_url: String,
        allow_insecure_source: bool,
        notifications: Arc<FileSystemNotificationStore>,
        gate: &RbacGuard,
    ) -> Self {
        Self {
            refresher: CatalogRefresher::new(refresh_url, allow_insecure_source, &catalog),
            catalog,
            notifications,
            users: gate.storage.clone(),
            rbac: gate.rbac_config.clone(),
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

    /// Check the manifest and notify the holders of `llm_catalog.edit` who
    /// have no notification for the pending publication. Returns how many
    /// notifications were created. A failed check is logged and counted by
    /// the check itself.
    pub(crate) async fn check_once(&self) -> usize {
        let Ok(check) = self
            .refresher
            .check_for_update(&self.catalog)
            .await
        else {
            return 0;
        };
        if let Err(e) = record_check(&self.catalog, chrono::Utc::now()) {
            warn!(error = %e, "Model list update check time could not be recorded");
        }
        let Some(pending) = check.pending else {
            return 0;
        };
        match ensure_update_notifications(self.notifications.as_ref(), &self.users, &self.rbac, &pending).await {
            Ok(created) => {
                info!(
                    created,
                    publication_sequence = pending.publication_sequence,
                    "Model list update notifications given"
                );
                created
            }
            Err(e) => {
                warn!(error = %e, "Model list update notifications could not be given");
                0
            }
        }
    }
}

/// Start the daily update check when `refresh_url` is set and not blank.
/// Recipients are the users `gate` finds holding `llm_catalog.edit`. Returns
/// whether the check was started.
pub fn spawn_update_check(
    catalog: Arc<LlmProviderCatalog>,
    refresh_url: Option<String>,
    allow_insecure_source: bool,
    notifications: Arc<FileSystemNotificationStore>,
    gate: &RbacGuard,
) -> bool {
    let Some(url) = refresh_url.filter(|u| !u.trim().is_empty()) else {
        return false;
    };
    tokio::spawn(UpdateCheckTask::new(catalog, url, allow_insecure_source, notifications, gate).run());
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::types::{UserRole, UserStatus};
    use crate::integrations::NotificationStore;
    use crate::llm_catalog::notifications::tests::{add_user, fixture};
    use axum::http::StatusCode;
    use axum::response::IntoResponse;
    use serde_json::{Value, json};
    use std::sync::Mutex as StdMutex;

    struct Well {
        base: String,
        manifest: Arc<StdMutex<Option<Value>>>,
        server: tokio::task::JoinHandle<()>,
    }

    impl Drop for Well {
        fn drop(&mut self) {
            self.server.abort();
        }
    }

    impl Well {
        async fn start() -> Self {
            let manifest: Arc<StdMutex<Option<Value>>> = Arc::default();
            let served = manifest.clone();
            let app = axum::Router::new().route(
                "/llm/v1/current.json",
                axum::routing::get(move || {
                    let manifest = served.lock().unwrap().clone();
                    async move {
                        manifest
                            .map_or_else(|| StatusCode::NOT_FOUND.into_response(), |m| axum::Json(m).into_response())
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
                manifest,
                server,
            }
        }

        fn manifest_url(&self) -> String {
            format!("{}/current.json", self.base)
        }

        fn publish(
            &self,
            sequence: u64,
        ) {
            *self.manifest.lock().unwrap() = Some(json!({
                "schema_version": 1,
                "publication_sequence": sequence,
                "version_id": format!("agent-stream:{sequence}"),
                "version": format!("1.0.{sequence}"),
                "catalogue_url": format!("{}/catalogues/c.json", self.base),
                "sha256": "a".repeat(64),
                "size_bytes": 1024,
                "published_at": "2026-11-19T00:00:00Z",
            }));
        }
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
    ) -> (UpdateCheckTask, tempfile::TempDir) {
        let f = fixture().await;
        add_user(&f.users, "admin", UserRole::Administrator, UserStatus::Approved).await;
        add_user(&f.users, "user", UserRole::User, UserStatus::Approved).await;
        let catalog = catalog(directory);
        let task = UpdateCheckTask {
            refresher: CatalogRefresher::new(well.manifest_url(), true, &catalog),
            catalog,
            notifications: Arc::new(f.store),
            users: Arc::new(f.users),
            rbac: Arc::new(RbacConfig::default()),
        };
        (task, f._temp)
    }

    async fn notified(
        task: &UpdateCheckTask,
        user_id: &str,
    ) -> usize {
        task.notifications
            .list_for_user(user_id, false)
            .await
            .unwrap()
            .len()
    }

    #[tokio::test]
    async fn a_newer_publication_notifies_catalog_editors_once() {
        let well = Well::start().await;
        let _allowed = crate::url_validation::test_service_endpoints::allow(&[well.manifest_url()]);
        well.publish(2);
        let directory = tempfile::tempdir().unwrap();
        let (task, _users) = task(&well, &directory).await;

        let before = chrono::Utc::now();
        assert_eq!(task.check_once().await, 1);
        assert_eq!(notified(&task, "admin").await, 1);
        assert_eq!(notified(&task, "user").await, 0);
        let checked = crate::llm_catalog::review::read_record(&task.catalog)
            .unwrap()
            .last_checked_at
            .unwrap();
        assert!(checked >= before);

        assert_eq!(task.check_once().await, 0);
        assert_eq!(notified(&task, "admin").await, 1);
    }

    #[tokio::test]
    async fn a_failed_check_notifies_nobody() {
        let well = Well::start().await;
        let _allowed = crate::url_validation::test_service_endpoints::allow(&[well.manifest_url()]);
        let directory = tempfile::tempdir().unwrap();
        let (task, _users) = task(&well, &directory).await;

        assert_eq!(task.check_once().await, 0);
        assert_eq!(notified(&task, "admin").await, 0);
        assert_eq!(
            crate::llm_catalog::review::read_record(&task.catalog)
                .unwrap()
                .last_checked_at,
            None
        );
    }

    #[tokio::test]
    async fn an_invalid_manifest_notifies_nobody() {
        let well = Well::start().await;
        let _allowed = crate::url_validation::test_service_endpoints::allow(&[well.manifest_url()]);
        well.publish(0);
        let directory = tempfile::tempdir().unwrap();
        let (task, _users) = task(&well, &directory).await;

        assert_eq!(task.check_once().await, 0);
        assert_eq!(notified(&task, "admin").await, 0);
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
        assert!(!spawn_update_check(catalog(&directory), None, false, store.clone(), &gate));
        assert!(!spawn_update_check(catalog(&directory), Some("  ".into()), false, store, &gate));
    }
}
