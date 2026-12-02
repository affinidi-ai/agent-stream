//! The steps after a model list install, the same whether an operator ran it
//! through `POST /api/v1/llm-providers/refresh` or the daily check did.

use std::collections::BTreeSet;
use std::sync::Arc;

use tracing::{info, warn};

use super::notifications::{UpdateNotice, mark_update_notifications_read, notify_update};
use super::refresh::RefreshOutcome;
use super::review::lifecycle_providers;
use super::store::LlmProviderCatalog;
use crate::auth::storage::PasskeyStorage;
use crate::integrations::FileSystemNotificationStore;
use crate::pipes::FileSystemPipeStore;
use crate::pipes::model_lifecycle::affected_pipes;
use crate::pipes::model_usage::{ModelUsageIndex, scan, scan_after_catalog_publish};
use crate::rbac::RbacConfig;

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
    /// installed notice tells users their Surfaces use a newly deprecated
    /// model, so the deprecated stage of those models sends no notice of its
    /// own. `automatic` is whether the daily check, not an operator, ran the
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
        let announced: BTreeSet<String> = affected
            .iter()
            .flat_map(|pipe| &pipe.references)
            .map(|reference| reference.model.clone())
            .collect();
        let retires_by = affected
            .iter()
            .flat_map(|pipe| &pipe.references)
            .filter_map(|reference| reference.lifecycle.retires_at)
            .min();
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
        .with_surface_models(announced.len(), retires_by);
        self.notify(&notice).await;
        if let (Some(pipe_store), Some(notifications)) = (&self.pipe_store, &self.notifications) {
            super::lifecycle_notices::run_lifecycle_notices(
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

    /// Give `notice` to its recipients. A failure is logged.
    pub(crate) async fn notify(
        &self,
        notice: &UpdateNotice,
    ) {
        let Some(store) = self.notifications.as_ref() else {
            return;
        };
        match notify_update(store.as_ref(), &self.users, &self.rbac, notice).await {
            Ok(created) => info!(
                created,
                publication_sequence = notice
                    .manifest
                    .publication_sequence,
                "Model list notifications given"
            ),
            Err(e) => warn!(error = %e, "Model list notifications could not be given"),
        }
    }
}
