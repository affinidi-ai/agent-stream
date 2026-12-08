//! Staged notices for Surfaces that use a deprecated or retired catalog model.
//!
//! A notice names the Surface, the model and the retirement date, asks for
//! another model without suggesting one, and links to the configuration holding
//! the model; its metadata still carries the catalog's replacement. It is sent at
//! four stages: when the model is deprecated, 30 days and 7 days before its
//! retirement, and on retirement day. A run sends only the stage a Surface and
//! model are in now, once: the stages already sent are recorded in
//! `model_lifecycle_notices.json`, so running again repeats nothing. A
//! recipient who already has the notice for that stage is skipped, so a run
//! that stopped part way sends no one a second copy.
//!
//! Recipients are the users who may manage the Surface: its owner and every
//! administrator, approved and not deleted. The same stage also fires
//! `model.deprecated`, `model.retiring` or `model.retired` to the integrations
//! the Surface maps to that event, including the appliance-wide
//! `[surface_defaults]` ones, once, after the stage is recorded.
//!
//! After a model catalog install, the installed notice already tells users
//! that their Surfaces use a newly deprecated model, so the deprecated stage of
//! those models sends no notification of its own; its event still fires and
//! it is recorded as sent.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tracing::{info, warn};

use super::store::{LlmProviderCatalog, ModelLifecycle, ModelStatus, write_file_atomically};
use crate::auth::storage::PasskeyStorage;
use crate::auth::types::{UserRole, UserStatus};
use crate::integrations::event_stamp::EventStamp;
use crate::integrations::pipe_integration_triggers::{ModelLifecycleEvent, trigger_pipe_model_lifecycle};
use crate::integrations::types::{Notification, NotificationAction, NotificationType};
use crate::integrations::{FileSystemNotificationStore, NotificationStore};
use crate::pipes::FileSystemPipeStore;
use crate::pipes::config::{PipeConfig, PipeIntegrationMapping};
use crate::pipes::model_lifecycle::{AffectedPipe, ModelLifecycleUsage, affected_pipes};
use crate::pipes::model_usage::scan;

const RUN_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);
const FIRST_RUN_DELAY: Duration = Duration::from_secs(5 * 60);
const STANDBY_RECHECK: Duration = Duration::from_secs(5 * 60);
const MAX_DISPLAY_CHARS: usize = 128;

/// Serialises runs, so the daily run and a run after a catalog install never
/// send the same stage twice.
static RUN_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub(crate) enum NoticeStage {
    Deprecated,
    #[serde(rename = "retiring_30_days")]
    Retiring30Days,
    #[serde(rename = "retiring_7_days")]
    Retiring7Days,
    Retired,
}

impl NoticeStage {
    fn as_str(self) -> &'static str {
        match self {
            NoticeStage::Deprecated => "deprecated",
            NoticeStage::Retiring30Days => "retiring_30_days",
            NoticeStage::Retiring7Days => "retiring_7_days",
            NoticeStage::Retired => "retired",
        }
    }

    /// The integration event a Surface's webhooks receive at this stage.
    fn event_type(self) -> &'static str {
        match self {
            NoticeStage::Deprecated => "model.deprecated",
            NoticeStage::Retiring30Days | NoticeStage::Retiring7Days => "model.retiring",
            NoticeStage::Retired => "model.retired",
        }
    }
}

/// The stage a model with `lifecycle` is in at `now`, or `None` while it is
/// active.
pub(crate) fn notice_stage(
    lifecycle: &ModelLifecycle,
    now: DateTime<Utc>,
) -> Option<NoticeStage> {
    if lifecycle.status == ModelStatus::Active {
        return None;
    }
    let Some(retires_at) = lifecycle.retires_at else {
        return (lifecycle.status == ModelStatus::Retired).then_some(NoticeStage::Retired);
    };
    if lifecycle.status == ModelStatus::Retired || now >= retires_at {
        return Some(NoticeStage::Retired);
    }
    let left = retires_at - now;
    Some(if left <= chrono::Duration::days(7) {
        NoticeStage::Retiring7Days
    } else if left <= chrono::Duration::days(30) {
        NoticeStage::Retiring30Days
    } else {
        NoticeStage::Deprecated
    })
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct SentNotice {
    pipe_id: String,
    model: String,
    stage: NoticeStage,
}

#[derive(Serialize, Deserialize, Default, Debug)]
struct SentNotices {
    #[serde(default)]
    sent: BTreeSet<SentNotice>,
}

/// The record at `path`; an absent file holds none. A record that cannot be
/// read or parsed is an error, so a run never sends every stage again.
fn read_sent(path: &Path) -> Result<SentNotices> {
    match std::fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes).with_context(|| format!("{} is not valid", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(SentNotices::default()),
        Err(e) => Err(e).with_context(|| format!("{} cannot be read", path.display())),
    }
}

fn write_sent(
    path: &Path,
    sent: &SentNotices,
) -> Result<()> {
    write_file_atomically(path, &serde_json::to_vec_pretty(sent)?)
        .with_context(|| format!("{} cannot be written", path.display()))
}

fn display_text(text: &str) -> String {
    text.trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_DISPLAY_CHARS)
        .collect()
}

/// One notice: one Surface and one model in it.
struct Notice<'a> {
    pipe: &'a AffectedPipe,
    model: &'a str,
    lifecycle: &'a ModelLifecycle,
    config_url: &'a str,
    stage: NoticeStage,
}

impl Notice<'_> {
    fn notification(
        &self,
        user_id: &str,
    ) -> Notification {
        let model = display_text(self.model);
        let surface = display_text(&self.pipe.pipe_name);
        let date = self
            .lifecycle
            .retires_at
            .map(|at| {
                at.format("%Y-%m-%d")
                    .to_string()
            });
        let replacement = self
            .lifecycle
            .replacement
            .as_deref()
            .map(display_text);
        let title = match self.stage {
            NoticeStage::Deprecated => format!("Model {model} is deprecated"),
            NoticeStage::Retiring30Days => format!("Model {model} retires in 30 days"),
            NoticeStage::Retiring7Days => format!("Model {model} retires in 7 days"),
            NoticeStage::Retired => format!("Model {model} is retired"),
        };
        let message = match (self.stage, date.as_deref()) {
            (NoticeStage::Retired, Some(date)) => format!(
                "Model {model} was retired on {date}. Requests to Surface \"{surface}\" fail until you choose another model."
            ),
            (NoticeStage::Retired, None) => format!(
                "Model {model} is retired. Requests to Surface \"{surface}\" fail until you choose another model."
            ),
            (NoticeStage::Retiring7Days, Some(date)) => format!(
                "Surface \"{surface}\" stops working on {date} unless you choose another model. Its model {model} retires on that date."
            ),
            (_, Some(date)) => format!(
                "Surface \"{surface}\" still works. Its model {model} retires on {date}. Choose another model for it before then to avoid interruption."
            ),
            (_, None) => format!(
                "Surface \"{surface}\" still works. Its model {model} is deprecated. Choose another model for it."
            ),
        };
        let mut notification = Notification::new(
            NotificationType::System,
            title,
            message,
            json!({
                "action": NotificationAction::ModelLifecycle,
                "pipe_id": self.pipe.pipe_id,
                "model": model,
                "stage": self.stage,
                "retires_at": self.lifecycle.retires_at,
                "replacement": replacement,
                "config_url": self.config_url,
            }),
        );
        notification.user_id = user_id.to_string();
        notification
    }
}

/// The notice of every Surface and model in `usage` at `now`, one per Surface
/// and model, linking to the first configuration that holds the model.
fn notices(
    usage: &ModelLifecycleUsage,
    now: DateTime<Utc>,
) -> Vec<Notice<'_>> {
    let mut notices = Vec::new();
    for pipe in &usage.pipes {
        let mut by_model: BTreeMap<&str, Notice<'_>> = BTreeMap::new();
        for reference in &pipe.references {
            let Some(stage) = notice_stage(&reference.lifecycle, now) else {
                continue;
            };
            by_model
                .entry(reference.model.as_str())
                .or_insert(Notice {
                    pipe,
                    model: &reference.model,
                    lifecycle: &reference.lifecycle,
                    config_url: &reference.config_url,
                    stage,
                });
        }
        notices.extend(by_model.into_values());
    }
    notices
}

struct Recipients {
    administrators: Vec<String>,
    approved: BTreeSet<String>,
}

impl Recipients {
    async fn load(users: &PasskeyStorage) -> Result<Self> {
        let mut administrators = Vec::new();
        let mut approved = BTreeSet::new();
        for user_id in users.list_users().await? {
            let Some(user) = users
                .load_user_by_id(&user_id)
                .await?
            else {
                continue;
            };
            if user.status != UserStatus::Approved || user.deleted_at.is_some() {
                continue;
            }
            if user.role == UserRole::Administrator {
                administrators.push(user.user_id.clone());
            }
            approved.insert(user.user_id);
        }
        Ok(Self { administrators, approved })
    }

    fn for_pipe<'a>(
        &'a self,
        owner: Option<&'a str>,
    ) -> BTreeSet<&'a str> {
        self.administrators
            .iter()
            .map(String::as_str)
            .chain(owner.filter(|owner| self.approved.contains(*owner)))
            .collect()
    }
}

/// Who hears about a Surface besides the administrators: its owner, and the
/// integrations it maps to the model lifecycle events.
#[derive(Default)]
pub(crate) struct SurfaceContacts {
    pub owner: Option<String>,
    pub integrations: Vec<PipeIntegrationMapping>,
}

/// The contacts of each Surface in `pipes`, keyed by Surface id, after
/// `with_defaults` adds the appliance-wide integrations to it.
fn surface_contacts(
    pipes: Vec<PipeConfig>,
    with_defaults: impl Fn(PipeConfig) -> PipeConfig,
) -> BTreeMap<String, SurfaceContacts> {
    pipes
        .into_iter()
        .map(|pipe| {
            let pipe = with_defaults(pipe);
            (
                pipe.id,
                SurfaceContacts {
                    owner: pipe.owner_user_id,
                    integrations: pipe.integrations,
                },
            )
        })
        .collect()
}

/// Delivers a notice's lifecycle event to the integrations its Surface maps.
pub(crate) trait LifecycleEvents {
    async fn fire(
        &self,
        integrations: &[PipeIntegrationMapping],
        event_type: &str,
        event: &ModelLifecycleEvent,
    );
}

impl LifecycleEvents for FileSystemNotificationStore {
    async fn fire(
        &self,
        integrations: &[PipeIntegrationMapping],
        event_type: &str,
        event: &ModelLifecycleEvent,
    ) {
        trigger_pipe_model_lifecycle(self, integrations, event_type, event).await;
    }
}

/// Every lifecycle notification already given, read or unread, as its notice
/// and user. A deleted one counts as none.
async fn already_notified(store: &FileSystemNotificationStore) -> Result<BTreeSet<(SentNotice, String)>> {
    let action = json!(NotificationAction::ModelLifecycle);
    Ok(store
        .list_all(false)
        .await?
        .into_iter()
        .filter(|notification| {
            notification
                .metadata
                .get("action")
                == Some(&action)
        })
        .filter_map(|notification| {
            serde_json::from_value(notification.metadata)
                .ok()
                .map(|notice| (notice, notification.user_id))
        })
        .collect())
}

/// What a model catalog installed notice reported: the `surface_models` it
/// named, as (Surface id, model value) pairs, and the `uninformed` users it
/// could not name them to because their role may not view Surfaces. Keyed by
/// Surface, so another Surface using a same-named model of another provider
/// still gets its own notice. Empty for a run no install notice preceded.
#[derive(Default, Debug, PartialEq)]
pub(crate) struct Announced {
    pub surface_models: BTreeSet<(String, String)>,
    pub uninformed: BTreeSet<String>,
}

impl Announced {
    /// `(pipe_id, model)` pairs named to every user.
    #[cfg(test)]
    pub(crate) fn surface_models(pairs: &[(&str, &str)]) -> Self {
        Self {
            surface_models: pairs
                .iter()
                .map(|(pipe_id, model)| (pipe_id.to_string(), model.to_string()))
                .collect(),
            uninformed: BTreeSet::new(),
        }
    }
}

/// Send every notice in `usage` not yet recorded in `record`: a notification to
/// the owner of its Surface (looked up in `surfaces`) and every administrator
/// who does not already have it, and the lifecycle event through `events` once
/// the notice is recorded. A deprecated-stage notice for a model in
/// `announced`, which the model catalog installed notice already reported,
/// sends a notification only to its `uninformed` users but still fires the
/// event and is recorded. Returns how many notifications were created.
pub(crate) async fn send_lifecycle_notices(
    store: &FileSystemNotificationStore,
    events: &impl LifecycleEvents,
    users: &PasskeyStorage,
    record: &Path,
    usage: &ModelLifecycleUsage,
    surfaces: &BTreeMap<String, SurfaceContacts>,
    announced: &Announced,
    now: DateTime<Utc>,
) -> Result<usize> {
    let pending: Vec<Notice<'_>> = {
        let sent = read_sent(record)?;
        notices(usage, now)
            .into_iter()
            .filter(|notice| {
                !sent
                    .sent
                    .contains(&notice.key())
            })
            .collect()
    };
    if pending.is_empty() {
        return Ok(0);
    }
    let recipients = Recipients::load(users).await?;
    let notified = already_notified(store).await?;
    let mut created = 0;
    let none = SurfaceContacts::default();
    for notice in pending {
        let contacts = surfaces
            .get(&notice.pipe.pipe_id)
            .unwrap_or(&none);
        let announced_by_install = notice.announced_by_install(announced);
        let given = notice.notified_as();
        for user_id in recipients.for_pipe(contacts.owner.as_deref()) {
            if announced_by_install
                && !announced
                    .uninformed
                    .contains(user_id)
            {
                continue;
            }
            if notified.contains(&(given.clone(), user_id.to_string())) {
                continue;
            }
            store
                .create(&notice.notification(user_id))
                .await?;
            created += 1;
        }
        let mut sent = read_sent(record)?;
        sent.sent.insert(notice.key());
        write_sent(record, &sent)?;
        events
            .fire(&contacts.integrations, notice.stage.event_type(), &notice.event(EventStamp::now()))
            .await;
    }
    Ok(created)
}

impl Notice<'_> {
    /// Whether the model catalog installed notice already reported this
    /// deprecation for this Surface: later stages always send their own
    /// notification.
    fn announced_by_install(
        &self,
        announced: &Announced,
    ) -> bool {
        self.stage == NoticeStage::Deprecated
            && announced
                .surface_models
                .contains(&(self.pipe.pipe_id.clone(), self.model.to_string()))
    }

    fn key(&self) -> SentNotice {
        SentNotice {
            pipe_id: self.pipe.pipe_id.clone(),
            model: self.model.to_string(),
            stage: self.stage,
        }
    }

    /// The notice as its notification's metadata names it.
    fn notified_as(&self) -> SentNotice {
        SentNotice {
            model: display_text(self.model),
            ..self.key()
        }
    }

    /// The `new_state` of the integration event for this notice, fired as the
    /// event `stamp` names.
    fn event(
        &self,
        stamp: EventStamp,
    ) -> ModelLifecycleEvent {
        ModelLifecycleEvent {
            stamp,
            surface_id: self.pipe.pipe_id.clone(),
            surface_name: self.pipe.pipe_name.clone(),
            model: self.model.to_string(),
            stage: self
                .stage
                .as_str()
                .to_string(),
            retires_at: self
                .lifecycle
                .retires_at
                .map(|at| at.to_rfc3339()),
            replacement: self
                .lifecycle
                .replacement
                .clone(),
            config_url: self.config_url.to_string(),
            tenant_id: self.pipe.tenant_id.clone(),
        }
    }
}

/// Take the lock that serialises lifecycle runs. A catalog install holds it
/// from its installed notice through [`run_lifecycle_notices_locked`], so no
/// other run sends a deprecated-stage notice for a model that notice names.
pub(crate) async fn lock_runs() -> tokio::sync::MutexGuard<'static, ()> {
    RUN_LOCK.lock().await
}

/// Scan every stored Surface against the catalog and send the notices due now.
/// `announced` holds the models whose deprecation a model catalog installed
/// notice just reported ([`send_lifecycle_notices`]). A failure is logged.
/// Returns how many notifications were created.
pub(crate) async fn run_lifecycle_notices(
    catalog: &LlmProviderCatalog,
    pipe_store: &FileSystemPipeStore,
    store: &FileSystemNotificationStore,
    users: &PasskeyStorage,
    announced: &Announced,
) -> usize {
    let run = lock_runs().await;
    run_lifecycle_notices_locked(&run, catalog, pipe_store, store, users, announced).await
}

/// [`run_lifecycle_notices`] for a caller already holding `_run` from
/// [`lock_runs`].
pub(crate) async fn run_lifecycle_notices_locked(
    _run: &tokio::sync::MutexGuard<'static, ()>,
    catalog: &LlmProviderCatalog,
    pipe_store: &FileSystemPipeStore,
    store: &FileSystemNotificationStore,
    users: &PasskeyStorage,
    announced: &Announced,
) -> usize {
    let pipes = pipe_store.list().await;
    let usage = affected_pipes(&scan(&pipes), &catalog.cached_providers());
    let surfaces = surface_contacts(pipes, PipeConfig::with_global_surface_defaults);
    let record = catalog.lifecycle_notices_path();
    match send_lifecycle_notices(store, store, users, &record, &usage, &surfaces, announced, Utc::now()).await {
        Ok(created) => {
            if created > 0 {
                info!(created, "Model lifecycle notices given");
            }
            created
        }
        Err(e) => {
            warn!(error = %e, "Model lifecycle notices could not be given");
            0
        }
    }
}

/// Run the lifecycle notices a few minutes after startup, then every 24 hours,
/// on the Active instance only.
pub fn spawn_lifecycle_notices(
    catalog: Arc<LlmProviderCatalog>,
    pipe_store: Arc<FileSystemPipeStore>,
    store: Arc<FileSystemNotificationStore>,
    users: Arc<PasskeyStorage>,
) {
    tokio::spawn(async move {
        tokio::time::sleep(FIRST_RUN_DELAY).await;
        loop {
            if !crate::server::mode::is_ready_to_serve() {
                tokio::time::sleep(STANDBY_RECHECK).await;
                continue;
            }
            run_lifecycle_notices(&catalog, &pipe_store, &store, &users, &Announced::default()).await;
            tokio::time::sleep(RUN_INTERVAL).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::llm_catalog::notifications::tests::{add_user, fixture};
    use crate::pipes::config::PipeType;
    use crate::pipes::model_lifecycle::LifecycleReference;
    use crate::pipes::model_usage::{ModelReference, ModelReferenceKind};
    use crate::pipes::surface_defaults::SurfaceDefaultsConfig;

    fn at(text: &str) -> DateTime<Utc> {
        text.parse().unwrap()
    }

    #[tokio::test]
    async fn test_run_lifecycle_notices_waits_while_an_install_holds_the_run_lock() {
        let f = fixture().await;
        let pipe_store = FileSystemPipeStore::new(
            f._temp
                .path()
                .join("pipes")
                .to_string_lossy()
                .into_owned(),
        )
        .await
        .unwrap();
        let catalog_path = f
            ._temp
            .path()
            .join("llm.json");
        std::fs::write(&catalog_path, r#"{ "providers": [] }"#).unwrap();
        let catalog = LlmProviderCatalog::new(catalog_path, None).unwrap();
        let none = Announced::default();

        let run = lock_runs().await;
        let daily = tokio::time::timeout(
            Duration::from_millis(50),
            run_lifecycle_notices(&catalog, &pipe_store, &f.store, &f.users, &none),
        )
        .await;
        assert!(daily.is_err(), "the daily run must wait for the install's run");
        assert_eq!(run_lifecycle_notices_locked(&run, &catalog, &pipe_store, &f.store, &f.users, &none).await, 0);
        drop(run);

        assert_eq!(run_lifecycle_notices(&catalog, &pipe_store, &f.store, &f.users, &none).await, 0);
    }

    fn deprecated(retires_at: &str) -> ModelLifecycle {
        ModelLifecycle {
            status: ModelStatus::Deprecated,
            deprecated_at: Some(at("2026-10-01T00:00:00Z")),
            retires_at: Some(at(retires_at)),
            replacement: Some("gpt-new".to_string()),
        }
    }

    fn reference(
        model: &str,
        path: &str,
        lifecycle: ModelLifecycle,
    ) -> LifecycleReference {
        LifecycleReference {
            model: model.to_string(),
            reference: ModelReference {
                kind: ModelReferenceKind::Provider,
                path: path.to_string(),
                variant: None,
                provider_type: Some("openai".to_string()),
                member_model_id: None,
            },
            lifecycle,
            config_url: format!("/llm/p1?model_ref={path}"),
        }
    }

    fn usage(references: Vec<LifecycleReference>) -> ModelLifecycleUsage {
        ModelLifecycleUsage {
            pipes: vec![AffectedPipe {
                tenant_id: Some("tenant-a".to_string()),
                pipe_id: "p1".to_string(),
                pipe_name: "Support bot".to_string(),
                references,
            }],
        }
    }

    const RETIRES: &str = "2027-01-31T00:00:00Z";

    fn owned_by(owner: &str) -> BTreeMap<String, SurfaceContacts> {
        BTreeMap::from([(
            "p1".to_string(),
            SurfaceContacts {
                owner: Some(owner.to_string()),
                integrations: Vec::new(),
            },
        )])
    }

    #[test]
    fn each_stage_maps_to_its_integration_event() {
        assert_eq!(
            [NoticeStage::Deprecated, NoticeStage::Retiring30Days, NoticeStage::Retiring7Days, NoticeStage::Retired]
                .map(NoticeStage::event_type),
            ["model.deprecated", "model.retiring", "model.retiring", "model.retired"]
        );
        for stage in
            [NoticeStage::Deprecated, NoticeStage::Retiring30Days, NoticeStage::Retiring7Days, NoticeStage::Retired]
        {
            assert_eq!(serde_json::to_value(stage).unwrap(), json!(stage.as_str()));
        }
    }

    #[test]
    fn integration_event_carries_surface_model_date_replacement_and_link() {
        let usage = usage(vec![reference("gpt-old", "/pipe_type/provider/model", deprecated(RETIRES))]);

        let found = notices(&usage, at("2027-01-24T00:00:00Z"));

        assert_eq!(found.len(), 1);
        assert_eq!(found[0].stage.event_type(), "model.retiring");
        let stamp = EventStamp::at("2027-01-24T00:00:00+00:00".to_string());
        assert_eq!(
            found[0].event(stamp.clone()),
            ModelLifecycleEvent {
                stamp,
                surface_id: "p1".to_string(),
                surface_name: "Support bot".to_string(),
                model: "gpt-old".to_string(),
                stage: "retiring_7_days".to_string(),
                retires_at: Some("2027-01-31T00:00:00+00:00".to_string()),
                replacement: Some("gpt-new".to_string()),
                config_url: "/llm/p1?model_ref=/pipe_type/provider/model".to_string(),
                tenant_id: Some("tenant-a".to_string()),
            }
        );
    }

    #[test]
    fn stage_follows_the_time_left_before_retirement() {
        let lifecycle = deprecated(RETIRES);
        let cases = [
            ("2026-12-01T00:00:00Z", Some(NoticeStage::Deprecated)),
            ("2027-01-01T00:00:00Z", Some(NoticeStage::Retiring30Days)),
            ("2027-01-24T00:00:00Z", Some(NoticeStage::Retiring7Days)),
            ("2027-01-31T00:00:00Z", Some(NoticeStage::Retired)),
            ("2027-03-01T00:00:00Z", Some(NoticeStage::Retired)),
        ];
        for (now, stage) in cases {
            assert_eq!(notice_stage(&lifecycle, at(now)), stage, "{now}");
        }
    }

    #[test]
    fn active_has_no_stage_and_retired_is_retired_before_its_date() {
        assert_eq!(notice_stage(&ModelLifecycle::default(), at(RETIRES)), None);
        let retired = ModelLifecycle {
            status: ModelStatus::Retired,
            ..deprecated(RETIRES)
        };
        assert_eq!(notice_stage(&retired, at("2026-12-01T00:00:00Z")), Some(NoticeStage::Retired));
    }

    async fn sent_to(
        store: &FileSystemNotificationStore,
        user_id: &str,
    ) -> Vec<Notification> {
        store
            .list_for_user(user_id, false)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn each_stage_is_sent_once_to_owner_and_administrators() {
        let f = fixture().await;
        add_user(&f.users, "admin", UserRole::Administrator, UserStatus::Approved).await;
        add_user(&f.users, "owner", UserRole::User, UserStatus::Approved).await;
        add_user(&f.users, "other", UserRole::User, UserStatus::Approved).await;
        add_user(&f.users, "pending-admin", UserRole::Administrator, UserStatus::New).await;
        let record = f
            ._temp
            .path()
            .join("model_lifecycle_notices.json");
        let owners = owned_by("owner");
        let usage = usage(vec![
            reference("gpt-old", "/judge/llm/model", deprecated(RETIRES)),
            reference("gpt-old", "/pipe_type/provider/model", deprecated(RETIRES)),
        ]);

        let mut created = Vec::new();
        for now in [
            "2026-12-01T00:00:00Z",
            "2026-12-02T00:00:00Z",
            "2027-01-01T00:00:00Z",
            "2027-01-24T00:00:00Z",
            "2027-01-25T00:00:00Z",
            "2027-01-31T00:00:00Z",
            "2027-02-01T00:00:00Z",
        ] {
            created.push(
                send_lifecycle_notices(
                    &f.store,
                    &f.store,
                    &f.users,
                    &record,
                    &usage,
                    &owners,
                    &Announced::default(),
                    at(now),
                )
                .await
                .unwrap(),
            );
        }

        assert_eq!(created, vec![2, 0, 2, 2, 0, 2, 0]);
        for user_id in ["admin", "owner"] {
            let mut stages: Vec<String> = sent_to(&f.store, user_id)
                .await
                .iter()
                .map(|n| {
                    n.metadata["stage"]
                        .as_str()
                        .unwrap()
                        .to_string()
                })
                .collect();
            stages.sort();
            assert_eq!(
                stages,
                vec!["deprecated", "retired", "retiring_30_days", "retiring_7_days"],
                "the owner and each administrator get every stage once"
            );
        }
        for user_id in ["other", "pending-admin"] {
            assert!(
                sent_to(&f.store, user_id)
                    .await
                    .is_empty(),
                "a user who neither owns the Surface nor is an approved administrator gets no notice"
            );
        }
    }

    #[tokio::test]
    async fn notice_names_surface_model_date_replacement_and_link() {
        let f = fixture().await;
        add_user(&f.users, "admin", UserRole::Administrator, UserStatus::Approved).await;
        let record = f
            ._temp
            .path()
            .join("record.json");

        send_lifecycle_notices(
            &f.store,
            &f.store,
            &f.users,
            &record,
            &usage(vec![reference("gpt-old", "/pipe_type/provider/model", deprecated(RETIRES))]),
            &BTreeMap::new(),
            &Announced::default(),
            at("2027-01-31T00:00:00Z"),
        )
        .await
        .unwrap();

        let notification = sent_to(&f.store, "admin")
            .await
            .remove(0);
        assert_eq!(notification.title, "Model gpt-old is retired");
        assert_eq!(
            notification.message,
            "Model gpt-old was retired on 2027-01-31. Requests to Surface \"Support bot\" fail until you choose another model."
        );
        assert_eq!(
            notification.metadata,
            json!({
                "action": "model_lifecycle",
                "pipe_id": "p1",
                "model": "gpt-old",
                "stage": "retired",
                "retires_at": RETIRES,
                "replacement": "gpt-new",
                "config_url": "/llm/p1?model_ref=/pipe_type/provider/model",
            })
        );
    }

    #[tokio::test]
    async fn a_deprecation_notice_asks_for_another_model_without_naming_the_replacement() {
        let f = fixture().await;
        add_user(&f.users, "admin", UserRole::Administrator, UserStatus::Approved).await;
        let record = f
            ._temp
            .path()
            .join("record.json");

        send_lifecycle_notices(
            &f.store,
            &f.store,
            &f.users,
            &record,
            &usage(vec![reference("gpt-old", "/pipe_type/provider/model", deprecated(RETIRES))]),
            &BTreeMap::new(),
            &Announced::default(),
            at("2026-11-01T00:00:00Z"),
        )
        .await
        .unwrap();

        let notification = sent_to(&f.store, "admin")
            .await
            .remove(0);
        assert_eq!(notification.title, "Model gpt-old is deprecated");
        assert_eq!(
            notification.message,
            "Surface \"Support bot\" still works. Its model gpt-old retires on 2027-01-31. Choose another model for it before then to avoid interruption."
        );
        assert!(
            !notification
                .message
                .contains("gpt-new")
        );
        assert_eq!(notification.metadata["replacement"], "gpt-new");
    }

    #[tokio::test]
    async fn a_seven_day_notice_says_when_the_surface_stops_working() {
        let f = fixture().await;
        add_user(&f.users, "admin", UserRole::Administrator, UserStatus::Approved).await;
        let record = f
            ._temp
            .path()
            .join("record.json");

        send_lifecycle_notices(
            &f.store,
            &f.store,
            &f.users,
            &record,
            &usage(vec![reference("gpt-old", "/pipe_type/provider/model", deprecated(RETIRES))]),
            &BTreeMap::new(),
            &Announced::default(),
            at("2027-01-26T00:00:00Z"),
        )
        .await
        .unwrap();

        let notification = sent_to(&f.store, "admin")
            .await
            .remove(0);
        assert_eq!(notification.title, "Model gpt-old retires in 7 days");
        assert_eq!(
            notification.message,
            "Surface \"Support bot\" stops working on 2027-01-31 unless you choose another model. Its model gpt-old retires on that date."
        );
        assert!(
            !notification
                .message
                .contains("gpt-new")
        );
    }

    #[tokio::test]
    async fn nothing_is_sent_without_affected_surfaces_or_with_an_unreadable_record() {
        let f = fixture().await;
        add_user(&f.users, "admin", UserRole::Administrator, UserStatus::Approved).await;
        let record = f
            ._temp
            .path()
            .join("record.json");
        let now = at("2026-12-01T00:00:00Z");

        let nobody = Announced::default();
        let none = send_lifecycle_notices(
            &f.store,
            &f.store,
            &f.users,
            &record,
            &ModelLifecycleUsage::default(),
            &BTreeMap::new(),
            &nobody,
            now,
        )
        .await
        .unwrap();
        assert_eq!(none, 0);

        std::fs::write(&record, "not json").unwrap();
        let usage = usage(vec![reference("gpt-old", "/pipe_type/provider/model", deprecated(RETIRES))]);
        assert!(
            send_lifecycle_notices(&f.store, &f.store, &f.users, &record, &usage, &BTreeMap::new(), &nobody, now)
                .await
                .is_err()
        );
        assert!(
            sent_to(&f.store, "admin")
                .await
                .is_empty()
        );
    }

    #[tokio::test]
    async fn an_owner_who_is_not_approved_gets_nothing() {
        let f = fixture().await;
        add_user(&f.users, "owner", UserRole::User, UserStatus::New).await;
        let record = f
            ._temp
            .path()
            .join("record.json");
        let owners = owned_by("owner");
        let usage = usage(vec![reference("gpt-old", "/pipe_type/provider/model", deprecated(RETIRES))]);

        let created = send_lifecycle_notices(
            &f.store,
            &f.store,
            &f.users,
            &record,
            &usage,
            &owners,
            &Announced::default(),
            at("2026-12-01T00:00:00Z"),
        )
        .await
        .unwrap();

        assert_eq!(created, 0);
        assert!(
            sent_to(&f.store, "owner")
                .await
                .is_empty()
        );
    }

    #[tokio::test]
    async fn a_deprecation_the_install_announced_is_recorded_without_its_own_notification() {
        let f = fixture().await;
        add_user(&f.users, "admin", UserRole::Administrator, UserStatus::Approved).await;
        let record = f
            ._temp
            .path()
            .join("record.json");
        let usage = usage(vec![reference("gpt-old", "/pipe_type/provider/model", deprecated(RETIRES))]);
        let announced = Announced::surface_models(&[("p1", "gpt-old")]);
        let installed_at = at("2026-12-01T00:00:00Z");

        let created = send_lifecycle_notices(
            &f.store,
            &f.store,
            &f.users,
            &record,
            &usage,
            &BTreeMap::new(),
            &announced,
            installed_at,
        )
        .await
        .unwrap();
        assert_eq!(created, 0);
        assert!(
            sent_to(&f.store, "admin")
                .await
                .is_empty()
        );
        let recorded = read_sent(&record).unwrap();
        assert!(
            recorded
                .sent
                .contains(&SentNotice {
                    pipe_id: "p1".to_string(),
                    model: "gpt-old".to_string(),
                    stage: NoticeStage::Deprecated,
                })
        );

        let nobody = Announced::default();
        let daily = send_lifecycle_notices(
            &f.store,
            &f.store,
            &f.users,
            &record,
            &usage,
            &BTreeMap::new(),
            &nobody,
            installed_at,
        )
        .await
        .unwrap();
        assert_eq!(daily, 0, "the daily run does not send the deprecated stage later");

        let later = send_lifecycle_notices(
            &f.store,
            &f.store,
            &f.users,
            &record,
            &usage,
            &BTreeMap::new(),
            &announced,
            at("2027-01-01T00:00:00Z"),
        )
        .await
        .unwrap();
        assert_eq!(later, 1, "later stages send their own notification");
    }

    #[tokio::test]
    async fn an_announced_deprecation_still_notifies_users_the_install_could_not_tell() {
        let f = fixture().await;
        add_user(&f.users, "admin", UserRole::Administrator, UserStatus::Approved).await;
        add_user(&f.users, "owner", UserRole::User, UserStatus::Approved).await;
        let record = f
            ._temp
            .path()
            .join("record.json");
        let usage = usage(vec![reference("gpt-old", "/pipe_type/provider/model", deprecated(RETIRES))]);
        let surfaces = BTreeMap::from([(
            "p1".to_string(),
            SurfaceContacts {
                owner: Some("owner".to_string()),
                integrations: Vec::new(),
            },
        )]);
        let announced = Announced {
            uninformed: BTreeSet::from(["owner".to_string()]),
            ..Announced::surface_models(&[("p1", "gpt-old")])
        };

        let created = send_lifecycle_notices(
            &f.store,
            &f.store,
            &f.users,
            &record,
            &usage,
            &surfaces,
            &announced,
            at("2026-12-01T00:00:00Z"),
        )
        .await
        .unwrap();

        assert_eq!(created, 1);
        assert_eq!(
            sent_to(&f.store, "owner")
                .await
                .len(),
            1
        );
        assert!(
            sent_to(&f.store, "admin")
                .await
                .is_empty()
        );
    }

    #[test]
    fn only_the_deprecated_stage_of_an_announced_model_is_silent() {
        let usage = usage(vec![reference("gpt-old", "/pipe_type/provider/model", deprecated(RETIRES))]);
        let announced = Announced::surface_models(&[("p1", "gpt-old")]);
        let deprecated_now = notices(&usage, at("2026-12-01T00:00:00Z"));
        assert!(deprecated_now[0].announced_by_install(&announced));
        assert!(!deprecated_now[0].announced_by_install(&Announced::default()));
        let retiring = notices(&usage, at("2027-01-01T00:00:00Z"));
        assert!(!retiring[0].announced_by_install(&announced));
    }

    #[test]
    fn a_model_announced_for_another_surface_is_not_silent() {
        let usage = usage(vec![reference("gpt-old", "/pipe_type/provider/model", deprecated(RETIRES))]);
        let deprecated_now = notices(&usage, at("2026-12-01T00:00:00Z"));
        let elsewhere = Announced::surface_models(&[("p2", "gpt-old")]);
        assert!(!deprecated_now[0].announced_by_install(&elsewhere));
    }

    #[derive(Clone, Debug, PartialEq)]
    struct Fired {
        integrations: Vec<String>,
        event_type: String,
        recorded: bool,
    }

    struct Recorder {
        record: std::path::PathBuf,
        fired: std::sync::Mutex<Vec<Fired>>,
    }

    impl Recorder {
        fn new(record: &Path) -> Self {
            Self {
                record: record.to_path_buf(),
                fired: std::sync::Mutex::new(Vec::new()),
            }
        }

        fn fired(&self) -> Vec<Fired> {
            self.fired
                .lock()
                .unwrap()
                .clone()
        }
    }

    impl LifecycleEvents for Recorder {
        async fn fire(
            &self,
            integrations: &[PipeIntegrationMapping],
            event_type: &str,
            event: &ModelLifecycleEvent,
        ) {
            let recorded = read_sent(&self.record)
                .unwrap()
                .sent
                .iter()
                .any(|sent| sent.pipe_id == event.surface_id && sent.model == event.model);
            self.fired
                .lock()
                .unwrap()
                .push(Fired {
                    integrations: integrations
                        .iter()
                        .map(|m| m.integration_id.clone())
                        .collect(),
                    event_type: event_type.to_string(),
                    recorded,
                });
        }
    }

    fn mapping(
        id: &str,
        events: &[&str],
    ) -> PipeIntegrationMapping {
        PipeIntegrationMapping {
            integration_id: id.into(),
            event_types: events
                .iter()
                .map(|e| e.to_string())
                .collect(),
            variables: serde_json::Value::Null,
        }
    }

    fn llm_surface(integrations: Vec<PipeIntegrationMapping>) -> PipeConfig {
        let mut pipe = PipeConfig::new(
            "p1".into(),
            "Support bot".into(),
            PipeType::LLM {
                provider: Box::new(
                    serde_json::from_value(json!({
                        "type": "openai", "provider_type": "openai", "model": "gpt-old"
                    }))
                    .unwrap(),
                ),
                endpoint_path: None,
            },
        );
        pipe.integrations = integrations;
        pipe
    }

    async fn stages(
        store: &FileSystemNotificationStore,
        user_id: &str,
    ) -> Vec<String> {
        let mut stages: Vec<String> = sent_to(store, user_id)
            .await
            .iter()
            .map(|n| {
                n.metadata["stage"]
                    .as_str()
                    .unwrap()
                    .to_string()
            })
            .collect();
        stages.sort();
        stages
    }

    #[tokio::test]
    async fn appliance_wide_integrations_receive_the_lifecycle_event() {
        let f = fixture().await;
        let record = f
            ._temp
            .path()
            .join("record.json");
        let defaults = SurfaceDefaultsConfig {
            pipe_integrations: vec![mapping("watch", &["model.deprecated"])],
            ..Default::default()
        };
        let surfaces = surface_contacts(vec![llm_surface(Vec::new())], |pipe| pipe.with_surface_defaults(&defaults));
        let events = Recorder::new(&record);

        send_lifecycle_notices(
            &f.store,
            &events,
            &f.users,
            &record,
            &usage(vec![reference("gpt-old", "/pipe_type/provider/model", deprecated(RETIRES))]),
            &surfaces,
            &Announced::default(),
            at("2026-12-01T00:00:00Z"),
        )
        .await
        .unwrap();

        assert_eq!(surfaces["p1"].integrations[0].event_types, vec!["model.deprecated".to_string()]);
        assert_eq!(
            events.fired(),
            vec![Fired {
                integrations: vec!["watch".to_string()],
                event_type: "model.deprecated".to_string(),
                recorded: true,
            }]
        );
    }

    #[test]
    fn without_appliance_defaults_a_surface_keeps_only_its_own_integrations() {
        let surfaces = surface_contacts(vec![llm_surface(vec![mapping("own", &[])])], |pipe| pipe);

        let ids: Vec<&str> = surfaces["p1"]
            .integrations
            .iter()
            .map(|m| m.integration_id.as_str())
            .collect();
        assert_eq!(ids, vec!["own"]);
    }

    #[tokio::test]
    async fn a_rerun_after_a_partial_failure_skips_who_already_has_the_notice() {
        let f = fixture().await;
        add_user(&f.users, "admin", UserRole::Administrator, UserStatus::Approved).await;
        add_user(&f.users, "owner", UserRole::User, UserStatus::Approved).await;
        let record = f
            ._temp
            .path()
            .join("record.json");
        let usage = usage(vec![reference("gpt-old", "/pipe_type/provider/model", deprecated(RETIRES))]);
        let now = at("2026-12-01T00:00:00Z");
        f.store
            .create(&notices(&usage, now)[0].notification("admin"))
            .await
            .unwrap();
        f.store
            .create(&notices(&usage, at("2027-01-01T00:00:00Z"))[0].notification("owner"))
            .await
            .unwrap();

        let created = send_lifecycle_notices(
            &f.store,
            &f.store,
            &f.users,
            &record,
            &usage,
            &owned_by("owner"),
            &Announced::default(),
            now,
        )
        .await
        .unwrap();

        assert_eq!(created, 1, "only the owner lacked this stage");
        assert_eq!(stages(&f.store, "admin").await, vec!["deprecated"]);
        assert_eq!(
            stages(&f.store, "owner").await,
            vec!["deprecated", "retiring_30_days"],
            "a notice for another stage does not count"
        );
    }

    #[tokio::test]
    async fn the_stage_is_recorded_before_its_event_fires() {
        let f = fixture().await;
        add_user(&f.users, "admin", UserRole::Administrator, UserStatus::Approved).await;
        let record = f
            ._temp
            .path()
            .join("record.json");
        let events = Recorder::new(&record);

        send_lifecycle_notices(
            &f.store,
            &events,
            &f.users,
            &record,
            &usage(vec![reference("gpt-old", "/pipe_type/provider/model", deprecated(RETIRES))]),
            &BTreeMap::new(),
            &Announced::default(),
            at("2026-12-01T00:00:00Z"),
        )
        .await
        .unwrap();

        assert_eq!(
            events.fired(),
            vec![Fired {
                integrations: Vec::new(),
                event_type: "model.deprecated".to_string(),
                recorded: true,
            }]
        );
    }

    #[tokio::test]
    async fn a_stage_that_cannot_be_recorded_fires_no_event() {
        let f = fixture().await;
        add_user(&f.users, "admin", UserRole::Administrator, UserStatus::Approved).await;
        let record = f
            ._temp
            .path()
            .join("missing")
            .join("record.json");
        let events = Recorder::new(&record);

        let sent = send_lifecycle_notices(
            &f.store,
            &events,
            &f.users,
            &record,
            &usage(vec![reference("gpt-old", "/pipe_type/provider/model", deprecated(RETIRES))]),
            &BTreeMap::new(),
            &Announced::default(),
            at("2026-12-01T00:00:00Z"),
        )
        .await;

        assert!(sent.is_err());
        assert!(events.fired().is_empty());
    }
}
