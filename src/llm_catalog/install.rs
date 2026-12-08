//! The steps after a model list install, the same whether an operator ran it
//! through `POST /api/v1/llm-providers/refresh` or the daily check did.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use tracing::{info, warn};

use super::lifecycle_notices::Announced;
use super::notifications::{
    RetiringModel, UpdateNotice, mark_update_notifications_read, named_models, notify_update, update_notified,
};
use super::refresh::RefreshOutcome;
use super::review::lifecycle_providers;
use super::store::LlmProviderCatalog;
use crate::auth::storage::PasskeyStorage;
use crate::auth::types::UserStatus;
use crate::integrations::FileSystemNotificationStore;
use crate::pipes::FileSystemPipeStore;
use crate::pipes::model_lifecycle::{AffectedPipe, affected_pipes};
use crate::pipes::model_usage::{ModelUsageIndex, scan, scan_after_catalog_publish};
use crate::rbac::{Feature, RbacConfig};

/// Each model the `affected` Surfaces use, with its earliest retirement date
/// and the name of every Surface using it, once per Surface.
fn retiring_models(affected: &[AffectedPipe]) -> Vec<RetiringModel> {
    let mut models: BTreeMap<&str, RetiringModel> = BTreeMap::new();
    for pipe in affected {
        let mut named: BTreeSet<&str> = BTreeSet::new();
        for reference in &pipe.references {
            let model = models
                .entry(reference.model.as_str())
                .or_insert_with(|| RetiringModel {
                    model: reference.model.clone(),
                    retires_at: None,
                    surfaces: Vec::new(),
                });
            model.retires_at = match (model.retires_at, reference.lifecycle.retires_at) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
            if named.insert(reference.model.as_str()) {
                model
                    .surfaces
                    .push(pipe.pipe_name.clone());
            }
        }
    }
    models.into_values().collect()
}

/// The models whose deprecated stage `notice` reported, and the `uninformed`
/// users it could not name them to: those it names once it was `delivered`
/// and the users are known, none otherwise, so a notice that could not be
/// given, or that users already held in an earlier form, never silences their
/// own deprecated-stage notices.
fn announced_models(
    notice: &UpdateNotice,
    delivered: bool,
    uninformed: Option<BTreeSet<String>>,
) -> Announced {
    let Some(uninformed) = uninformed.filter(|_| delivered) else {
        return Announced::default();
    };
    Announced {
        models: named_models(notice)
            .iter()
            .map(|model| model.model.clone())
            .collect(),
        uninformed,
    }
}

pub(crate) struct PostInstall {
    pub catalog: Arc<LlmProviderCatalog>,
    /// `None` skips settling and giving notifications.
    pub notifications: Option<Arc<FileSystemNotificationStore>>,
    pub users: Arc<PasskeyStorage>,
    pub rbac: Arc<RbacConfig>,
    /// `None` skips the model usage scan and lifecycle notices.
    pub pipe_store: Option<Arc<FileSystemPipeStore>>,
}

impl PostInstall {
    /// The model usage of every Surface on the appliance; empty without a
    /// Surface store.
    pub(crate) async fn usage(&self) -> ModelUsageIndex {
        match &self.pipe_store {
            Some(pipe_store) => scan(&pipe_store.list().await),
            None => ModelUsageIndex::default(),
        }
    }

    /// After `outcome`: mark read the model list notifications it settles,
    /// and after an install, give every user its installed notice, scan the
    /// Surfaces' model usage and give the lifecycle notices now due. The
    /// installed notice tells users who may view Surfaces that theirs use a
    /// newly deprecated model, so the deprecated stage of each model it names
    /// sends those users no notice of its own; the lifecycle run lock is held
    /// from the notice through that run. `automatic` is whether the daily check, not an operator, ran the
    /// install. Failures are logged; the install stands.
    pub(crate) async fn run(
        &self,
        outcome: &RefreshOutcome,
        automatic: bool,
    ) {
        let (RefreshOutcome::Updated { manifest, .. } | RefreshOutcome::Unchanged { manifest }) = outcome;
        self.settle(manifest.publication_sequence)
            .await;
        let RefreshOutcome::Updated { manifest, changes, .. } = outcome else {
            return;
        };
        let usage = match &self.pipe_store {
            Some(pipe_store) => scan_after_catalog_publish(pipe_store, &manifest.version_id).await,
            None => ModelUsageIndex::default(),
        };
        let affected = affected_pipes(&usage, &lifecycle_providers(&changes.removed)).pipes;
        let retiring = retiring_models(&affected);
        let surfaces: Vec<String> = affected
            .into_iter()
            .map(|pipe| pipe.pipe_name)
            .collect();
        let notice = UpdateNotice::installed(
            manifest.clone(),
            automatic,
            changes
                .removed
                .iter()
                .map(|model| model.value.clone())
                .collect(),
            surfaces,
            changes.overwritten.clone(),
        )
        .with_retiring(retiring);
        // Held from the installed notice through the run that honours it, so
        // the daily run or another install's run cannot send a deprecated-stage
        // notice for a model this notice names in between.
        let run = super::lifecycle_notices::lock_runs().await;
        let delivered = self.notify(&notice).await;
        let announced = announced_models(
            &notice,
            delivered,
            self.users_without_surfaces()
                .await,
        );
        if let (Some(pipe_store), Some(notifications)) = (&self.pipe_store, &self.notifications) {
            super::lifecycle_notices::run_lifecycle_notices_locked(
                &run,
                &self.catalog,
                pipe_store,
                notifications,
                &self.users,
                &announced,
            )
            .await;
        }
    }

    async fn settle(
        &self,
        accepted_sequence: u64,
    ) {
        let Some(store) = self.notifications.as_ref() else {
            return;
        };
        match mark_update_notifications_read(store.as_ref(), accepted_sequence).await {
            Ok(marked) => info!(marked, accepted_sequence, "Model list notifications marked read"),
            Err(e) => warn!(error = %e, "Model list notifications could not be marked read"),
        }
    }

    /// The approved users whose role may not view Surfaces. The installed
    /// notice names affected models only to the others, so these users still
    /// get their own deprecated-stage notice. `None` when users cannot be read.
    async fn users_without_surfaces(&self) -> Option<BTreeSet<String>> {
        let user_ids = match self.users.list_users().await {
            Ok(user_ids) => user_ids,
            Err(e) => {
                warn!(error = %e, "Users could not be read for model list notices");
                return None;
            }
        };
        let mut uninformed = BTreeSet::new();
        for user_id in user_ids {
            let user = match self
                .users
                .load_user_by_id(&user_id)
                .await
            {
                Ok(Some(user)) => user,
                Ok(None) => continue,
                Err(e) => {
                    warn!(error = %e, "Users could not be read for model list notices");
                    return None;
                }
            };
            if user.status == UserStatus::Approved
                && user.deleted_at.is_none()
                && !self
                    .rbac
                    .has_permission(&user.role, &Feature::PipesView)
            {
                uninformed.insert(user.user_id);
            }
        }
        Some(uninformed)
    }

    /// Give `notice` to its recipients and return whether every recipient
    /// now holds this notice, not one given earlier for the same publication
    /// whose message may name other models. A failure is logged.
    pub(crate) async fn notify(
        &self,
        notice: &UpdateNotice,
    ) -> bool {
        let Some(store) = self.notifications.as_ref() else {
            return false;
        };
        let fresh = match update_notified(store.as_ref(), notice).await {
            Ok(notified) => notified.is_empty(),
            Err(e) => {
                warn!(error = %e, "Model list notifications could not be read");
                false
            }
        };
        match notify_update(store.as_ref(), &self.users, &self.rbac, notice).await {
            Ok(created) => {
                info!(
                    created,
                    publication_sequence = notice
                        .manifest
                        .publication_sequence,
                    "Model list notifications given"
                );
                fresh
            }
            Err(e) => {
                warn!(error = %e, "Model list notifications could not be given");
                false
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::types::{UserRole, UserStatus};
    use crate::llm_catalog::notifications::tests::{Fixture, add_user, fixture, manifest, retiring};

    fn notice() -> UpdateNotice {
        UpdateNotice::installed(manifest(4), true, Vec::new(), vec!["Surface alpha".into()], Vec::new())
            .with_retiring(vec![retiring("gpt-old", Some("2027-01-15T00:00:00Z"), &["Surface alpha"])])
    }

    #[test]
    fn test_a_delivered_notice_announces_the_models_it_names() {
        let uninformed = BTreeSet::from(["owner".to_string()]);
        assert_eq!(
            announced_models(&notice(), true, Some(uninformed.clone())),
            Announced {
                models: BTreeSet::from(["gpt-old".to_string()]),
                uninformed,
            }
        );
    }

    #[test]
    fn test_an_undelivered_notice_announces_no_model() {
        assert_eq!(announced_models(&notice(), false, Some(BTreeSet::new())), Announced::default());
    }

    #[test]
    fn test_a_notice_announces_no_model_when_users_cannot_be_read() {
        assert_eq!(announced_models(&notice(), true, None), Announced::default());
    }

    /// A `PostInstall` giving notifications to one approved administrator,
    /// with the fixture that keeps its storage alive.
    async fn post_install() -> (PostInstall, tempfile::TempDir) {
        let Fixture { users, store, _temp } = fixture().await;
        add_user(&users, "admin", UserRole::Administrator, UserStatus::Approved).await;
        let catalog_path = _temp.path().join("llm.json");
        std::fs::write(&catalog_path, r#"{ "providers": [] }"#).unwrap();
        let post_install = PostInstall {
            catalog: Arc::new(LlmProviderCatalog::new(catalog_path, None).unwrap()),
            notifications: Some(Arc::new(store)),
            users: Arc::new(users),
            rbac: Arc::new(RbacConfig::default()),
            pipe_store: None,
        };
        (post_install, _temp)
    }

    #[tokio::test]
    async fn test_users_without_surfaces_empty_under_default_rbac() {
        let (post_install, _temp) = post_install().await;
        add_user(&post_install.users, "owner", UserRole::User, UserStatus::Approved).await;

        assert_eq!(
            post_install
                .users_without_surfaces()
                .await,
            Some(BTreeSet::new())
        );
    }

    #[tokio::test]
    async fn test_users_without_surfaces_lists_roles_that_cannot_view_surfaces() {
        let (mut post_install, _temp) = post_install().await;
        add_user(&post_install.users, "owner", UserRole::User, UserStatus::Approved).await;
        add_user(&post_install.users, "pending", UserRole::User, UserStatus::New).await;
        let mut rbac = RbacConfig::default();
        rbac.permissions
            .insert("pipes.view".to_string(), "poweruser".to_string());
        post_install.rbac = Arc::new(rbac);

        assert_eq!(
            post_install
                .users_without_surfaces()
                .await,
            Some(BTreeSet::from(["owner".to_string()]))
        );
    }

    #[tokio::test]
    async fn test_notify_first_install_returns_true() {
        let (post_install, _temp) = post_install().await;

        assert!(
            post_install
                .notify(&notice())
                .await
        );
    }

    #[tokio::test]
    async fn test_notify_reinstall_of_the_same_publication_returns_false() {
        let (post_install, _temp) = post_install().await;
        assert!(
            post_install
                .notify(&notice())
                .await
        );

        assert!(
            !post_install
                .notify(&notice())
                .await
        );
    }

    /// Post-install steps for an appliance with one approved administrator,
    /// with a notification store when `with_store`. The first directory holds
    /// the users and notifications, the second the catalog.
    async fn post_install(with_store: bool) -> (PostInstall, tempfile::TempDir, tempfile::TempDir) {
        use crate::auth::types::{UserRole, UserStatus};
        use crate::llm_catalog::notifications::tests::{add_user, fixture};
        let f = fixture().await;
        add_user(&f.users, "admin", UserRole::Administrator, UserStatus::Approved).await;
        let directory = tempfile::tempdir().unwrap();
        let catalog = crate::llm_catalog::review::tests::catalog(&directory);
        let notifications = with_store.then(|| Arc::new(f.store));
        let post_install = PostInstall {
            catalog: Arc::new(catalog),
            notifications,
            users: Arc::new(f.users),
            rbac: Arc::new(RbacConfig::default()),
            pipe_store: None,
        };
        (post_install, f._temp, directory)
    }

    #[tokio::test]
    async fn test_notify_is_true_for_a_first_notice_to_an_empty_store() {
        let (post_install, _users, _catalog) = post_install(true).await;

        assert!(
            post_install
                .notify(&notice())
                .await
        );
    }

    #[tokio::test]
    async fn test_notify_is_false_for_a_publication_already_announced() {
        let (post_install, _users, _catalog) = post_install(true).await;
        post_install
            .notify(&notice())
            .await;

        assert!(
            !post_install
                .notify(&notice())
                .await
        );
    }

    #[tokio::test]
    async fn test_notify_without_a_store_is_false() {
        let (post_install, _users, _catalog) = post_install(false).await;

        assert!(
            !post_install
                .notify(&notice())
                .await
        );
    }

    #[tokio::test]
    async fn test_notify_is_false_when_the_store_cannot_be_written() {
        let (post_install, users, _catalog) = post_install(true).await;
        let notifications = users
            .path()
            .join("notifications");
        std::fs::remove_dir_all(&notifications).unwrap();
        std::fs::write(&notifications, "not a directory").unwrap();

        assert!(
            !post_install
                .notify(&notice())
                .await
        );
    }
}
