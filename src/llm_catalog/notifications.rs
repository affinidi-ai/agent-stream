//! Notifications about a built-in model catalog publication the appliance
//! installed, held back, could not install, or holds for a catalog editor to
//! install.
//!
//! An installed list notifies every approved, not deleted dashboard user. When
//! it newly deprecates or retires a model a Surface uses, recipients whose
//! role holds `pipes.view` are told so and linked to the LLM Surfaces list;
//! that replaces the separate deprecated-stage lifecycle notice. An available,
//! held-back or failed list notifies only those whose role holds
//! `llm_catalog.edit`, since only they can act on it. Surface names in a held-back notice appear
//! only for recipients whose role holds `pipes.view`, and the local edits an
//! install replaced only for catalog editors. The manifest and catalog are
//! unsigned, so every value taken from them is trimmed, stripped of control
//! characters and capped.

use std::collections::HashSet;

use anyhow::Result;
use chrono::{DateTime, Utc};
use serde_json::{Value, json};

use super::guards::{GuardRefusal, HoldReason, retirement_lead_text};
use super::refresh::{CatalogManifest, RefreshFailureKind};
use super::review::OverwrittenEdit;
use crate::auth::storage::PasskeyStorage;
use crate::auth::types::UserStatus;
use crate::integrations::NotificationStore;
use crate::integrations::types::{Notification, NotificationAction, NotificationStatus, NotificationType};
use crate::rbac::{Feature, RbacConfig};

const MAX_TEXT_CHARS: usize = 64;
/// The most models, Surfaces or edits a notice names.
const MAX_LISTED: usize = 20;
/// Above this many affected Surfaces, an installed notice counts Surfaces per
/// model instead of naming them.
const MAX_NAMED_SURFACES: usize = 5;
/// The most retiring models an installed notice counts Surfaces for.
const MAX_COUNTED_MODELS: usize = 3;
/// Dashboard path of the LLM Surfaces list, which flags Surfaces using a
/// deprecated or retired model.
const SURFACES_LINK: &str = "/llm";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UpdateOutcome {
    /// Manual update mode: the publication waits for a catalog editor.
    Available,
    Installed,
    HeldBack,
    Failed,
}

impl UpdateOutcome {
    fn as_str(self) -> &'static str {
        match self {
            Self::Available => "available",
            Self::Installed => "installed",
            Self::HeldBack => "held_back",
            Self::Failed => "failed",
        }
    }
}

/// A model an install newly deprecates, retires or removes, with the Surfaces
/// using it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RetiringModel {
    pub model: String,
    pub retires_at: Option<DateTime<Utc>>,
    pub surfaces: Vec<String>,
    /// The list omits the model, so the install removed it from the catalog.
    pub removed: bool,
}

/// What a model list notice reports.
#[derive(Clone, Debug)]
pub(crate) struct UpdateNotice {
    pub manifest: CatalogManifest,
    pub outcome: UpdateOutcome,
    /// Installed: whether the daily check, not an operator, installed it.
    pub automatic: bool,
    /// Installed: models newly deprecated or retired, and those the list
    /// omits that the install removed. Held back: the models
    /// that tripped the guard.
    pub models: Vec<String>,
    /// Names of the Surfaces using those models, one per Surface.
    pub surfaces: Vec<String>,
    /// Installed: the models those Surfaces use, earliest retirement first.
    pub retiring: Vec<RetiringModel>,
    pub reason: Option<HoldReason>,
    /// Installed only: local edits to built-in models the install replaced.
    pub overwritten: Vec<OverwrittenEdit>,
    /// Failed only: what stopped the install.
    pub failure: Option<RefreshFailureKind>,
}

impl UpdateNotice {
    fn new(
        manifest: CatalogManifest,
        outcome: UpdateOutcome,
    ) -> Self {
        Self {
            manifest,
            outcome,
            automatic: true,
            models: Vec::new(),
            surfaces: Vec::new(),
            retiring: Vec::new(),
            reason: None,
            overwritten: Vec::new(),
            failure: None,
        }
    }

    pub(crate) fn installed(
        manifest: CatalogManifest,
        automatic: bool,
        models: Vec<String>,
        surfaces: Vec<String>,
        overwritten: Vec<OverwrittenEdit>,
    ) -> Self {
        Self {
            automatic,
            models,
            surfaces,
            overwritten,
            ..Self::new(manifest, UpdateOutcome::Installed)
        }
    }

    /// The Surfaces of an installed notice use the `retiring` models. They are
    /// kept earliest retirement first, models without a date last.
    pub(crate) fn with_retiring(
        self,
        mut retiring: Vec<RetiringModel>,
    ) -> Self {
        retiring.sort_by(|a, b| {
            (a.retires_at.is_none(), a.retires_at, &a.model).cmp(&(b.retires_at.is_none(), b.retires_at, &b.model))
        });
        Self { retiring, ..self }
    }

    pub(crate) fn held_back(
        manifest: CatalogManifest,
        refusal: &GuardRefusal,
    ) -> Self {
        Self {
            models: refusal.models.clone(),
            surfaces: refusal.surfaces.clone(),
            reason: Some(refusal.reason),
            ..Self::new(manifest, UpdateOutcome::HeldBack)
        }
    }

    pub(crate) fn available(manifest: CatalogManifest) -> Self {
        Self::new(manifest, UpdateOutcome::Available)
    }

    pub(crate) fn failed(
        manifest: CatalogManifest,
        failure: RefreshFailureKind,
    ) -> Self {
        Self {
            failure: Some(failure),
            ..Self::new(manifest, UpdateOutcome::Failed)
        }
    }
}

fn date_text(at: DateTime<Utc>) -> String {
    at.format("%Y-%m-%d")
        .to_string()
}

/// "was removed from the model list" for a removed model, else "retires on
/// {date}", or "is deprecated" for a model without a date.
fn retirement_text(model: &RetiringModel) -> String {
    if model.removed {
        return "was removed from the model list".to_string();
    }
    model
        .retires_at
        .map_or_else(|| "is deprecated".to_string(), |at| format!("retires on {}", date_text(at)))
}

fn surface_count_text(count: usize) -> String {
    if count == 1 {
        "1 Surface".to_string()
    } else {
        format!("{count} Surfaces")
    }
}

/// Quoted Surface names joined as `"a", "b" and "c"`.
fn surface_names_text(names: &[String]) -> String {
    let quoted: Vec<String> = names
        .iter()
        .map(|name| format!("\"{}\"", display_text(name)))
        .collect();
    match quoted.split_last() {
        Some((last, rest)) if !rest.is_empty() => format!("{} and {last}", rest.join(", ")),
        Some((last, _)) => last.clone(),
        None => String::new(),
    }
}

/// The `retiring` models an installed notice's message names: all of them
/// up to `MAX_NAMED_SURFACES` Surfaces, else the first `MAX_COUNTED_MODELS`
/// in the notice's earliest-retirement-first order.
pub(crate) fn named_models(notice: &UpdateNotice) -> &[RetiringModel] {
    let retiring = notice.retiring.as_slice();
    if notice.surfaces.len() <= MAX_NAMED_SURFACES {
        return retiring;
    }
    &retiring[..retiring
        .len()
        .min(MAX_COUNTED_MODELS)]
}

/// The text telling a recipient that the install left its Surfaces working
/// and which of them use a model the install newly deprecates or retires.
/// Up to `MAX_NAMED_SURFACES` Surfaces are named per model; above that, the
/// first `MAX_COUNTED_MODELS` models get a Surface count each.
fn affected_surfaces_text(notice: &UpdateNotice) -> String {
    let surfaces = notice.surfaces.len();
    let mut text = String::from(" Surfaces on this appliance are unchanged and still working.");
    if let ([model], [surface]) = (notice.retiring.as_slice(), notice.surfaces.as_slice()) {
        let name = display_text(surface);
        let model_name = display_text(&model.model);
        text.push_str(&match model.retires_at.map(date_text) {
            Some(date) => format!(
                " Action needed by {date}: \"{name}\" uses {model_name}, which retires on that date. Choose another model for it before then. After {date}, requests to the old model fail."
            ),
            None => format!(
                " Action needed: \"{name}\" uses {model_name}, which {}. Choose another model for it.",
                retirement_text(model)
            ),
        });
        return text;
    }
    let models = notice.retiring.len();
    let uses = if surfaces == 1 {
        "uses"
    } else {
        "use"
    };
    let used = if models == 1 {
        "a model that is retiring".to_string()
    } else {
        format!("{models} models that are retiring")
    };
    text.push_str(&format!(" Action needed: {} on this appliance {uses} {used}.", surface_count_text(surfaces)));
    if surfaces <= MAX_NAMED_SURFACES {
        for model in &notice.retiring {
            let verb = if model.surfaces.len() == 1 {
                "uses"
            } else {
                "use"
            };
            text.push_str(&format!(
                " {} {verb} {}, which {}.",
                surface_names_text(&model.surfaces),
                display_text(&model.model),
                retirement_text(model)
            ));
        }
    } else {
        for model in named_models(notice) {
            text.push_str(&format!(
                " {}: {}, {}.",
                display_text(&model.model),
                surface_count_text(model.surfaces.len()),
                retirement_text(model)
            ));
        }
        match models.saturating_sub(MAX_COUNTED_MODELS) {
            0 => {}
            1 => text.push_str(" 1 more model is also retiring."),
            more => text.push_str(&format!(" {more} more models are also retiring.")),
        }
    }
    match notice.retiring.as_slice() {
        [RetiringModel { retires_at: Some(at), .. }] => {
            let date = date_text(*at);
            text.push_str(&format!(
                " Choose another model for each before {date}. After {date}, requests to the old model fail."
            ));
        }
        _ => text.push_str(
            " Choose another model for each before its retirement date. After a model retires, requests to it fail.",
        ),
    }
    text
}

fn notification_action(notification: &Notification) -> Option<NotificationAction> {
    notification
        .metadata
        .get("action")
        .cloned()
        .and_then(|action| serde_json::from_value::<NotificationAction>(action).ok())
}

/// The publication sequence of a model list notification, or `None` for any
/// other notification.
fn update_sequence(notification: &Notification) -> Option<u64> {
    if notification_action(notification) != Some(NotificationAction::LlmCatalogUpdate) {
        return None;
    }
    notification
        .metadata
        .get("publication_sequence")
        .and_then(Value::as_u64)
}

fn update_outcome(notification: &Notification) -> Option<&str> {
    notification
        .metadata
        .get("outcome")
        .and_then(Value::as_str)
}

fn display_text(text: &str) -> String {
    text.trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_TEXT_CHARS)
        .collect()
}

fn display_list(items: &[String]) -> Vec<String> {
    items
        .iter()
        .take(MAX_LISTED)
        .map(|item| display_text(item))
        .collect()
}

fn edit_text(edit: &OverwrittenEdit) -> String {
    format!("{} {} {}", display_text(&edit.provider), display_text(&edit.model), display_text(&edit.field))
}

fn failure_text(kind: RefreshFailureKind) -> &'static str {
    match kind {
        RefreshFailureKind::Transport => "Affinidi Well could not be reached",
        RefreshFailureKind::Validation => "the list or its manifest is not valid",
        RefreshFailureKind::Rollback => "it is older than, or reuses, a list already installed",
        RefreshFailureKind::HashMismatch => "the downloaded list does not match its manifest",
        RefreshFailureKind::Storage => "the appliance could not read or write its model list",
        RefreshFailureKind::Conflict => "the stored model list stops the install",
        RefreshFailureKind::RetirementGuard => "a guard held it back",
        RefreshFailureKind::ManualMode => "the update mode was switched to manual",
        RefreshFailureKind::Superseded => "a newer list replaced it",
    }
}

/// A recipient and what its role lets it see.
struct Recipient {
    user_id: String,
    sees_surfaces: bool,
    edits_catalog: bool,
}

/// Approved, not deleted users, limited to holders of `llm_catalog.edit`
/// unless `everyone`.
async fn recipients(
    users: &PasskeyStorage,
    rbac: &RbacConfig,
    everyone: bool,
) -> Result<Vec<Recipient>> {
    let mut recipients = Vec::new();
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
        let edits_catalog = rbac.has_permission(&user.role, &Feature::LlmCatalogEdit);
        if everyone || edits_catalog {
            recipients.push(Recipient {
                user_id: user.user_id,
                sees_surfaces: rbac.has_permission(&user.role, &Feature::PipesView),
                edits_catalog,
            });
        }
    }
    Ok(recipients)
}

/// Whether an installed notice tells `recipient` that Surfaces use a model the
/// install newly deprecates or retires.
fn affects_surfaces(
    notice: &UpdateNotice,
    recipient: &Recipient,
) -> bool {
    notice.outcome == UpdateOutcome::Installed
        && recipient.sees_surfaces
        && !notice.surfaces.is_empty()
        && !notice.retiring.is_empty()
}

fn message(
    notice: &UpdateNotice,
    recipient: &Recipient,
    version: &str,
) -> (String, String) {
    let published = notice
        .manifest
        .published_at
        .format("%Y-%m-%d");
    let models = display_list(&notice.models).join(", ");
    let surfaces = display_list(&notice.surfaces).join(", ");
    let named_surfaces = recipient.sees_surfaces && !surfaces.is_empty();
    match notice.outcome {
        UpdateOutcome::Available => (
            format!("New model list {version} available"),
            format!(
                "Model list {version}, published {published}, is available. It is not installed until you install it with POST /api/v1/llm-providers/refresh. Installing it may deprecate, retire or change models your Surfaces use; Surfaces keep their configured models."
            ),
        ),
        UpdateOutcome::Installed => {
            let how = if notice.automatic {
                " automatically"
            } else {
                ""
            };
            let mut text = format!("Model catalog v{version}, published {published}, was installed{how}.");
            if affects_surfaces(notice, recipient) {
                text.push_str(&affected_surfaces_text(notice));
            } else if recipient.sees_surfaces {
                text.push_str(" No Surface on this appliance is affected. No action needed.");
            }
            if recipient.edits_catalog && !notice.overwritten.is_empty() {
                let edits: Vec<String> = notice
                    .overwritten
                    .iter()
                    .take(MAX_LISTED)
                    .map(edit_text)
                    .collect();
                text.push_str(&format!(
                    " It replaced local edits to built-in models: {}. Keep local prices in a Surface's declared price or cost_tracking override, and local providers in custom_llm.json.",
                    edits.join(", ")
                ));
            }
            (format!("Model catalog updated to v{version}"), text)
        }
        UpdateOutcome::HeldBack => {
            let lead = retirement_lead_text();
            let used_by = if named_surfaces {
                surfaces.as_str()
            } else {
                "a Surface"
            };
            let why = format!("it retires {models}, used by {used_by}, within {lead}");
            (
                format!("Model list {version} held back"),
                format!("Model list {version}, published {published}, was not installed because {why}."),
            )
        }
        UpdateOutcome::Failed => {
            let why = notice
                .failure
                .map_or("the install failed", failure_text);
            (
                format!("Model list {version} could not be installed"),
                format!(
                    "Model list {version}, published {published}, could not be installed: {why}. The next daily check tries again."
                ),
            )
        }
    }
}

fn update_notification(
    notice: &UpdateNotice,
    recipient: &Recipient,
) -> Notification {
    let version = display_text(&notice.manifest.version);
    let (title, text) = message(notice, recipient, &version);
    let mut metadata = json!({
        "action": NotificationAction::LlmCatalogUpdate,
        "outcome": notice.outcome.as_str(),
        "version": version,
        "version_id": display_text(&notice.manifest.version_id),
        "publication_sequence": notice.manifest.publication_sequence,
        "published_at": notice.manifest.published_at,
        "models": display_list(&notice.models),
    });
    if recipient.sees_surfaces && notice.outcome == UpdateOutcome::HeldBack {
        metadata["surfaces"] = json!(display_list(&notice.surfaces));
    }
    if affects_surfaces(notice, recipient) {
        metadata["link"] = json!(SURFACES_LINK);
    }
    if let Some(reason) = notice.reason {
        metadata["reason"] = json!(reason.as_str());
    }
    if recipient.edits_catalog && notice.outcome == UpdateOutcome::Installed {
        metadata["overwritten"] = json!(
            notice
                .overwritten
                .iter()
                .take(MAX_LISTED)
                .map(|edit| json!({
                    "provider": display_text(&edit.provider),
                    "model": display_text(&edit.model),
                    "field": display_text(&edit.field),
                }))
                .collect::<Vec<_>>()
        );
    }
    let mut notification = Notification::new(NotificationType::System, title, text, metadata);
    notification.user_id = recipient.user_id.clone();
    notification
}

/// The users who already have a notice for the same publication (sequence and
/// `version_id`) and outcome as `notice`, read or unread. A deleted one counts
/// as none.
pub(crate) async fn update_notified(
    store: &dyn NotificationStore,
    notice: &UpdateNotice,
) -> Result<HashSet<String>> {
    let outcome = notice.outcome.as_str();
    let version_id = display_text(&notice.manifest.version_id);
    Ok(store
        .list_all(false)
        .await?
        .into_iter()
        .filter(|notification| {
            update_sequence(notification)
                == Some(
                    notice
                        .manifest
                        .publication_sequence,
                )
                && update_outcome(notification) == Some(outcome)
                && notification
                    .metadata
                    .get("version_id")
                    .and_then(Value::as_str)
                    == Some(version_id.as_str())
        })
        .map(|notification| notification.user_id)
        .collect())
}

/// Give `notice` to each of its recipients not in [`update_notified`], so a
/// deleted notice is created again. Returns how many were created.
pub(crate) async fn notify_update(
    store: &dyn NotificationStore,
    users: &PasskeyStorage,
    rbac: &RbacConfig,
    notice: &UpdateNotice,
) -> Result<usize> {
    let notified = update_notified(store, notice).await?;
    let everyone = notice.outcome == UpdateOutcome::Installed;
    let mut created = 0;
    for recipient in recipients(users, rbac, everyone).await? {
        if !notified.contains(&recipient.user_id) {
            store
                .create(&update_notification(notice, &recipient))
                .await?;
            created += 1;
        }
    }
    Ok(created)
}

/// Mark read every unread model list notification below `accepted_sequence`,
/// and every one at it except its installed notice, for every user. Returns
/// how many were marked.
pub(crate) async fn mark_update_notifications_read(
    store: &dyn NotificationStore,
    accepted_sequence: u64,
) -> Result<usize> {
    let mut marked = 0;
    for mut notification in store.list_all(false).await? {
        let stale = notification.status == NotificationStatus::New
            && update_sequence(&notification).is_some_and(|sequence| {
                sequence < accepted_sequence
                    || (sequence == accepted_sequence
                        && update_outcome(&notification) != Some(UpdateOutcome::Installed.as_str()))
            });
        if stale {
            notification.status = NotificationStatus::Read;
            notification.updated_at = chrono::Utc::now();
            store
                .update(&notification)
                .await?;
            marked += 1;
        }
    }
    Ok(marked)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use crate::auth::storage::UserData;
    use crate::auth::types::UserRole;
    use crate::integrations::FileSystemNotificationStore;

    pub(crate) struct Fixture {
        pub users: PasskeyStorage,
        pub store: FileSystemNotificationStore,
        pub _temp: tempfile::TempDir,
    }

    pub(crate) async fn fixture() -> Fixture {
        let temp = tempfile::tempdir().unwrap();
        let path = |name: &str| {
            temp.path()
                .join(name)
                .to_string_lossy()
                .into_owned()
        };
        let users = PasskeyStorage::new(path("users"), path("avatars"))
            .await
            .unwrap();
        let store = FileSystemNotificationStore::new(path("notifications").into(), path("templates").into(), None)
            .await
            .unwrap();
        Fixture { users, store, _temp: temp }
    }

    pub(crate) async fn add_user(
        users: &PasskeyStorage,
        user_id: &str,
        role: UserRole,
        status: UserStatus,
    ) {
        let now = chrono::Utc::now();
        users
            .save_user(&UserData {
                user_id: user_id.into(),
                username: user_id.into(),
                passkeys: Vec::new(),
                role,
                status,
                is_primary: false,
                first_name: None,
                last_name: None,
                email: None,
                department: None,
                job_title: None,
                avatar_path: None,
                created_at: now,
                updated_at: now,
                last_logged_in: None,
                saml_id: None,
                oidc: None,
                deleted_at: None,
            })
            .await
            .unwrap();
    }

    pub(crate) async fn delete_user(
        users: &PasskeyStorage,
        user_id: &str,
    ) {
        let mut user = users
            .load_user_by_id(user_id)
            .await
            .unwrap()
            .unwrap();
        user.deleted_at = Some(chrono::Utc::now());
        users
            .save_user(&user)
            .await
            .unwrap();
    }

    /// Approved administrator, poweruser and user, plus a pending
    /// administrator and a deleted administrator.
    pub(crate) async fn every_kind_of_user(users: &PasskeyStorage) {
        add_user(users, "admin", UserRole::Administrator, UserStatus::Approved).await;
        add_user(users, "power", UserRole::PowerUser, UserStatus::Approved).await;
        add_user(users, "user", UserRole::User, UserStatus::Approved).await;
        add_user(users, "pending-admin", UserRole::Administrator, UserStatus::New).await;
        add_user(users, "deleted-admin", UserRole::Administrator, UserStatus::Approved).await;
        delete_user(users, "deleted-admin").await;
    }

    pub(crate) fn manifest(sequence: u64) -> CatalogManifest {
        CatalogManifest {
            schema_version: 1,
            publication_sequence: sequence,
            version_id: format!("agent-stream:{sequence}"),
            version: format!("1.0.{sequence}"),
            catalogue_url: "https://well.example/agent-stream/llm/v1/catalogues/c.json".to_string(),
            sha256: "a".repeat(64),
            size_bytes: 1024,
            published_at: "2026-11-19T00:00:00Z"
                .parse()
                .unwrap(),
        }
    }

    pub(crate) async fn notices(
        store: &FileSystemNotificationStore,
        user_id: &str,
    ) -> Vec<Notification> {
        store
            .list_for_user(user_id, false)
            .await
            .unwrap()
            .into_iter()
            .filter(|n| update_sequence(n).is_some())
            .collect()
    }

    fn installed(sequence: u64) -> UpdateNotice {
        UpdateNotice::installed(
            manifest(sequence),
            true,
            vec!["gpt-4o".into()],
            vec!["Surface alpha".into()],
            vec![OverwrittenEdit {
                provider: "openai".into(),
                model: "gpt-4o".into(),
                field: "cost_per_1k_input".into(),
            }],
        )
        .with_retiring(vec![retiring("gpt-4o", Some("2027-01-15T00:00:00Z"), &["Surface alpha"])])
    }

    pub(crate) fn retiring(
        model: &str,
        retires_at: Option<&str>,
        surfaces: &[&str],
    ) -> RetiringModel {
        RetiringModel {
            model: model.into(),
            retires_at: retires_at.map(|at| at.parse().unwrap()),
            surfaces: surfaces
                .iter()
                .map(|surface| surface.to_string())
                .collect(),
            removed: false,
        }
    }

    fn removed(
        model: &str,
        surfaces: &[&str],
    ) -> RetiringModel {
        RetiringModel {
            removed: true,
            ..retiring(model, None, surfaces)
        }
    }

    #[test]
    fn test_named_models_are_every_model_up_to_named_surfaces_else_the_earliest_counted_ones() {
        let models = |count: usize| -> Vec<RetiringModel> {
            [
                ("a", "2027-03-01T00:00:00Z"),
                ("b", "2027-03-01T00:00:00Z"),
                ("c", "2027-03-01T00:00:00Z"),
                ("d", "2027-02-01T00:00:00Z"),
            ]
            .iter()
            .take(count)
            .map(|(model, retires_at)| retiring(model, Some(retires_at), &["Surface alpha"]))
            .collect()
        };
        let names = |models: Vec<RetiringModel>, surfaces: usize| -> Vec<String> {
            let surfaces = (0..surfaces)
                .map(|index| format!("s{index}"))
                .collect();
            let notice =
                UpdateNotice::installed(manifest(4), true, Vec::new(), surfaces, Vec::new()).with_retiring(models);
            named_models(&notice)
                .iter()
                .map(|model| model.model.clone())
                .collect()
        };

        assert_eq!(names(models(4), MAX_NAMED_SURFACES), vec!["d", "a", "b", "c"]);
        assert_eq!(names(models(4), MAX_NAMED_SURFACES + 1), vec!["d", "a", "b"]);
        assert_eq!(names(models(2), MAX_NAMED_SURFACES + 1), vec!["a", "b"]);
    }

    fn held_back(sequence: u64) -> UpdateNotice {
        UpdateNotice::held_back(
            manifest(sequence),
            &GuardRefusal {
                reason: HoldReason::Retirement,
                models: vec!["gpt-4o".into()],
                surfaces: vec!["Surface alpha".into()],
            },
        )
    }

    async fn recipients_of(
        notice: &UpdateNotice,
        rbac: &RbacConfig,
    ) -> Vec<&'static str> {
        let f = fixture().await;
        every_kind_of_user(&f.users).await;
        notify_update(&f.store, &f.users, rbac, notice)
            .await
            .unwrap();
        let mut notified = Vec::new();
        for user_id in ["admin", "power", "user", "pending-admin", "deleted-admin"] {
            if !notices(&f.store, user_id)
                .await
                .is_empty()
            {
                notified.push(user_id);
            }
        }
        notified
    }

    #[tokio::test]
    async fn an_installed_list_notifies_every_approved_user() {
        assert_eq!(recipients_of(&installed(4), &RbacConfig::default()).await, vec!["admin", "power", "user"]);
    }

    #[tokio::test]
    async fn held_back_and_failed_lists_notify_only_catalog_editors() {
        let rbac = RbacConfig::default();
        assert_eq!(recipients_of(&held_back(5), &rbac).await, vec!["admin"]);
        let failed = UpdateNotice::failed(manifest(5), RefreshFailureKind::HashMismatch);
        assert_eq!(recipients_of(&failed, &rbac).await, vec!["admin"]);

        let editors: RbacConfig =
            serde_json::from_str(r#"{"permissions": {"llm_catalog.edit": "poweruser"}}"#).unwrap();
        assert_eq!(recipients_of(&held_back(5), &editors).await, vec!["admin", "power"]);
    }

    #[tokio::test]
    async fn test_an_available_list_notifies_only_catalog_editors() {
        let available = UpdateNotice::available(manifest(6));
        assert_eq!(recipients_of(&available, &RbacConfig::default()).await, vec!["admin"]);

        let editors: RbacConfig =
            serde_json::from_str(r#"{"permissions": {"llm_catalog.edit": "poweruser"}}"#).unwrap();
        assert_eq!(recipients_of(&available, &editors).await, vec!["admin", "power"]);
    }

    #[tokio::test]
    async fn test_the_available_notice_asks_an_editor_to_install_it() {
        let f = fixture().await;
        every_kind_of_user(&f.users).await;
        notify_update(&f.store, &f.users, &RbacConfig::default(), &UpdateNotice::available(manifest(6)))
            .await
            .unwrap();

        let notices = notices(&f.store, "admin").await;
        assert_eq!(notices.len(), 1);
        assert_eq!(notices[0].title, "New model list 1.0.6 available");
        assert_eq!(
            notices[0].message,
            "Model list 1.0.6, published 2026-11-19, is available. It is not installed until you install it with POST /api/v1/llm-providers/refresh. Installing it may deprecate, retire or change models your Surfaces use; Surfaces keep their configured models."
        );
        assert_eq!(notices[0].metadata["outcome"], "available");
        assert_eq!(notices[0].metadata["version_id"], "agent-stream:6");
        assert_eq!(notices[0].metadata["publication_sequence"], 6);
        assert!(
            notices[0]
                .metadata
                .get("link")
                .is_none()
        );
        assert!(
            notices[0]
                .metadata
                .get("overwritten")
                .is_none()
        );
    }

    #[tokio::test]
    async fn test_installing_a_publication_marks_its_available_notice_read() {
        let f = fixture().await;
        every_kind_of_user(&f.users).await;
        notify_update(&f.store, &f.users, &RbacConfig::default(), &UpdateNotice::available(manifest(6)))
            .await
            .unwrap();

        assert_eq!(
            mark_update_notifications_read(&f.store, 6)
                .await
                .unwrap(),
            1
        );
        assert_eq!(notices(&f.store, "admin").await[0].status, NotificationStatus::Read);
    }

    #[tokio::test]
    async fn the_installed_notice_links_surface_viewers_and_lists_edits_for_editors() {
        let f = fixture().await;
        every_kind_of_user(&f.users).await;
        let rbac: RbacConfig = serde_json::from_str(r#"{"permissions": {"pipes.view": "poweruser"}}"#).unwrap();
        notify_update(&f.store, &f.users, &rbac, &installed(4))
            .await
            .unwrap();

        let admin = notices(&f.store, "admin")
            .await
            .remove(0);
        assert_eq!(admin.title, "Model catalog updated to v1.0.4");
        assert_eq!(
            admin.message,
            "Model catalog v1.0.4, published 2026-11-19, was installed automatically. Surfaces on this appliance are unchanged and still working. Action needed by 2027-01-15: \"Surface alpha\" uses gpt-4o, which retires on that date. Choose another model for it before then. After 2027-01-15, requests to the old model fail. It replaced local edits to built-in models: openai gpt-4o cost_per_1k_input. Keep local prices in a Surface's declared price or cost_tracking override, and local providers in custom_llm.json."
        );
        assert_eq!(
            admin.metadata,
            json!({
                "action": "llm_catalog_update",
                "outcome": "installed",
                "version": "1.0.4",
                "version_id": "agent-stream:4",
                "publication_sequence": 4,
                "published_at": "2026-11-19T00:00:00Z",
                "models": ["gpt-4o"],
                "link": "/llm",
                "overwritten": [{ "provider": "openai", "model": "gpt-4o", "field": "cost_per_1k_input" }],
            })
        );

        let power = notices(&f.store, "power")
            .await
            .remove(0);
        assert_eq!(
            power.message,
            "Model catalog v1.0.4, published 2026-11-19, was installed automatically. Surfaces on this appliance are unchanged and still working. Action needed by 2027-01-15: \"Surface alpha\" uses gpt-4o, which retires on that date. Choose another model for it before then. After 2027-01-15, requests to the old model fail."
        );
        assert_eq!(power.metadata["link"], "/llm");
        assert_eq!(
            power
                .metadata
                .get("overwritten"),
            None
        );

        let user = notices(&f.store, "user")
            .await
            .remove(0);
        assert_eq!(user.message, "Model catalog v1.0.4, published 2026-11-19, was installed automatically.");
        assert_eq!(user.metadata.get("link"), None, "a role without pipes.view gets no link");
        assert_eq!(user.metadata.get("surfaces"), None);
    }

    #[tokio::test]
    async fn an_operator_install_without_affected_surfaces_has_no_link() {
        let f = fixture().await;
        add_user(&f.users, "admin", UserRole::Administrator, UserStatus::Approved).await;
        let notice = UpdateNotice::installed(manifest(4), false, vec!["gpt-4o".into()], Vec::new(), Vec::new());
        notify_update(&f.store, &f.users, &RbacConfig::default(), &notice)
            .await
            .unwrap();

        let admin = notices(&f.store, "admin")
            .await
            .remove(0);
        assert_eq!(
            admin.message,
            "Model catalog v1.0.4, published 2026-11-19, was installed. No Surface on this appliance is affected. No action needed."
        );
        assert_eq!(admin.metadata.get("link"), None);
        assert_eq!(admin.metadata["overwritten"], json!([]));
    }

    fn affected(models: Vec<RetiringModel>) -> String {
        let surfaces: BTreeSet<String> = models
            .iter()
            .flat_map(|model| model.surfaces.clone())
            .collect();
        let notice = UpdateNotice::installed(manifest(4), true, Vec::new(), surfaces.into_iter().collect(), Vec::new())
            .with_retiring(models);
        affected_surfaces_text(&notice)
    }

    const STILL_WORKING: &str = " Surfaces on this appliance are unchanged and still working.";
    const ANY_DATE: &str =
        " Choose another model for each before its retirement date. After a model retires, requests to it fail.";

    #[test]
    fn one_surface_without_a_date_is_asked_to_choose_another_model() {
        assert_eq!(
            affected(vec![retiring("gpt-4o", None, &["alpha"])]),
            format!(
                "{STILL_WORKING} Action needed: \"alpha\" uses gpt-4o, which is deprecated. Choose another model for it."
            )
        );
    }

    #[test]
    fn surfaces_using_a_removed_model_are_told_it_was_removed() {
        assert_eq!(
            affected(vec![removed("gpt-gone", &["alpha"])]),
            format!(
                "{STILL_WORKING} Action needed: \"alpha\" uses gpt-gone, which was removed from the model list. Choose another model for it."
            )
        );
        assert_eq!(
            affected(vec![
                removed("gpt-gone", &["alpha"]),
                retiring("claude", Some("2027-03-01T00:00:00Z"), &["beta"]),
            ]),
            format!(
                "{STILL_WORKING} Action needed: 2 Surfaces on this appliance use 2 models that are retiring. \"beta\" uses claude, which retires on 2027-03-01. \"alpha\" uses gpt-gone, which was removed from the model list.{ANY_DATE}"
            )
        );
    }

    #[test]
    fn surfaces_of_one_model_share_its_retirement_date() {
        assert_eq!(
            affected(vec![retiring("gpt-4o", Some("2027-01-15T00:00:00Z"), &["alpha", "beta"])]),
            format!(
                "{STILL_WORKING} Action needed: 2 Surfaces on this appliance use a model that is retiring. \"alpha\" and \"beta\" use gpt-4o, which retires on 2027-01-15. Choose another model for each before 2027-01-15. After 2027-01-15, requests to the old model fail."
            )
        );
    }

    #[test]
    fn up_to_five_surfaces_are_named_per_model_earliest_retirement_first() {
        assert_eq!(
            affected(vec![
                retiring("claude", Some("2027-03-01T00:00:00Z"), &["gamma", "delta"]),
                retiring("gpt-4o", Some("2027-01-15T00:00:00Z"), &["alpha", "beta"]),
            ]),
            format!(
                "{STILL_WORKING} Action needed: 4 Surfaces on this appliance use 2 models that are retiring. \"alpha\" and \"beta\" use gpt-4o, which retires on 2027-01-15. \"gamma\" and \"delta\" use claude, which retires on 2027-03-01.{ANY_DATE}"
            )
        );
        assert_eq!(
            affected(vec![
                retiring("gpt-4o", None, &["alpha"]),
                retiring("claude", Some("2027-03-01T00:00:00Z"), &["alpha"]),
            ]),
            format!(
                "{STILL_WORKING} Action needed: 1 Surface on this appliance uses 2 models that are retiring. \"alpha\" uses claude, which retires on 2027-03-01. \"alpha\" uses gpt-4o, which is deprecated.{ANY_DATE}"
            )
        );
    }

    #[test]
    fn above_five_surfaces_the_first_three_models_get_a_count() {
        assert_eq!(
            affected(vec![
                retiring("m3", None, &["s7"]),
                retiring("m1", Some("2027-01-15T00:00:00Z"), &["s1", "s2", "s3"]),
                retiring("m4", Some("2027-04-10T00:00:00Z"), &["s6"]),
                retiring("m2", Some("2027-03-01T00:00:00Z"), &["s4", "s5"]),
            ]),
            format!(
                "{STILL_WORKING} Action needed: 7 Surfaces on this appliance use 4 models that are retiring. m1: 3 Surfaces, retires on 2027-01-15. m2: 2 Surfaces, retires on 2027-03-01. m4: 1 Surface, retires on 2027-04-10. 1 more model is also retiring.{ANY_DATE}"
            )
        );
    }

    #[test]
    fn surface_names_are_quoted_and_joined() {
        let names = |names: &[&str]| {
            surface_names_text(
                &names
                    .iter()
                    .map(|name| name.to_string())
                    .collect::<Vec<_>>(),
            )
        };
        assert_eq!(names(&["a"]), "\"a\"");
        assert_eq!(names(&["a", "b", "c"]), "\"a\", \"b\" and \"c\"");
        assert_eq!(names(&[]), "");
    }

    #[tokio::test]
    async fn a_held_back_notice_names_the_reason_only() {
        let f = fixture().await;
        add_user(&f.users, "admin", UserRole::Administrator, UserStatus::Approved).await;
        notify_update(&f.store, &f.users, &RbacConfig::default(), &held_back(5))
            .await
            .unwrap();

        let notice = notices(&f.store, "admin")
            .await
            .remove(0);
        assert_eq!(notice.metadata["outcome"], "held_back");
        assert_eq!(notice.metadata["reason"], "retirement");
        assert_eq!(notice.metadata["models"], json!(["gpt-4o"]));
        assert_eq!(notice.metadata["surfaces"], json!(["Surface alpha"]));
        assert_eq!(
            notice.message,
            "Model list 1.0.5, published 2026-11-19, was not installed because it retires gpt-4o, used by Surface alpha, within 14 days."
        );
    }

    #[tokio::test]
    async fn each_user_gets_one_notice_per_publication_and_outcome() {
        let f = fixture().await;
        add_user(&f.users, "admin", UserRole::Administrator, UserStatus::Approved).await;
        let rbac = RbacConfig::default();
        assert_eq!(
            notify_update(&f.store, &f.users, &rbac, &held_back(5))
                .await
                .unwrap(),
            1
        );
        assert_eq!(
            notify_update(&f.store, &f.users, &rbac, &held_back(5))
                .await
                .unwrap(),
            0
        );
        assert_eq!(
            notify_update(&f.store, &f.users, &rbac, &installed(5))
                .await
                .unwrap(),
            1
        );

        let deleted = notices(&f.store, "admin")
            .await
            .into_iter()
            .find(|n| n.metadata["outcome"] == "held_back")
            .unwrap();
        f.store
            .delete("admin", &deleted.id)
            .await
            .unwrap();
        assert_eq!(
            notify_update(&f.store, &f.users, &rbac, &held_back(5))
                .await
                .unwrap(),
            1
        );
        assert_eq!(
            notices(&f.store, "admin")
                .await
                .len(),
            2
        );
    }

    #[tokio::test]
    async fn a_new_publication_reusing_a_sequence_gets_its_own_notice() {
        let f = fixture().await;
        add_user(&f.users, "admin", UserRole::Administrator, UserStatus::Approved).await;
        let rbac = RbacConfig::default();
        notify_update(&f.store, &f.users, &rbac, &installed(5))
            .await
            .unwrap();
        let mut republished = installed(5);
        republished
            .manifest
            .version_id = "agent-stream:reset-5".to_string();
        assert_eq!(
            notify_update(&f.store, &f.users, &rbac, &republished)
                .await
                .unwrap(),
            1
        );
        assert_eq!(
            notify_update(&f.store, &f.users, &rbac, &republished)
                .await
                .unwrap(),
            0
        );
    }

    #[tokio::test]
    async fn update_notified_lists_the_users_holding_a_notice_for_the_publication() {
        let f = fixture().await;
        add_user(&f.users, "admin", UserRole::Administrator, UserStatus::Approved).await;
        let rbac = RbacConfig::default();
        assert!(
            update_notified(&f.store, &installed(5))
                .await
                .unwrap()
                .is_empty()
        );
        notify_update(&f.store, &f.users, &rbac, &installed(5))
            .await
            .unwrap();
        assert_eq!(
            update_notified(&f.store, &installed(5))
                .await
                .unwrap(),
            HashSet::from(["admin".to_string()])
        );
        assert!(
            update_notified(&f.store, &installed(6))
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            update_notified(&f.store, &held_back(5))
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn values_from_the_publication_are_cleaned_and_capped() {
        let f = fixture().await;
        add_user(&f.users, "admin", UserRole::Administrator, UserStatus::Approved).await;
        let mut notice = installed(4);
        notice.manifest.version = format!("  1.0.4\u{1b}[31m{}  ", "x".repeat(100));
        notice.models = (0..30)
            .map(|i| format!("m{i}"))
            .collect();
        notify_update(&f.store, &f.users, &RbacConfig::default(), &notice)
            .await
            .unwrap();

        let notification = notices(&f.store, "admin")
            .await
            .remove(0);
        assert_eq!(notification.metadata["version"], format!("1.0.4[31m{}", "x".repeat(MAX_TEXT_CHARS - 9)));
        assert_eq!(
            notification.metadata["models"]
                .as_array()
                .unwrap()
                .len(),
            MAX_LISTED
        );
        assert!(
            !notification
                .message
                .contains("well.example")
        );
    }

    #[tokio::test]
    async fn accepting_a_publication_marks_older_unread_notices_read_for_every_user() {
        let f = fixture().await;
        add_user(&f.users, "admin", UserRole::Administrator, UserStatus::Approved).await;
        let rbac = RbacConfig::default();
        notify_update(&f.store, &f.users, &rbac, &held_back(2))
            .await
            .unwrap();
        notify_update(&f.store, &f.users, &rbac, &held_back(3))
            .await
            .unwrap();
        let mut other = Notification::new(
            NotificationType::System,
            "Other".to_string(),
            "Other".to_string(),
            json!({ "action": NotificationAction::UserApproval, "publication_sequence": 1 }),
        );
        other.user_id = "admin".to_string();
        f.store
            .create(&other)
            .await
            .unwrap();

        assert_eq!(
            mark_update_notifications_read(&f.store, 2)
                .await
                .unwrap(),
            1
        );
        let mut statuses: Vec<(u64, NotificationStatus)> = notices(&f.store, "admin")
            .await
            .iter()
            .filter_map(|n| update_sequence(n).map(|sequence| (sequence, n.status.clone())))
            .collect();
        statuses.sort_by_key(|(sequence, _)| *sequence);
        assert_eq!(statuses, vec![(2, NotificationStatus::Read), (3, NotificationStatus::New)]);

        notify_update(&f.store, &f.users, &rbac, &installed(3))
            .await
            .unwrap();
        assert_eq!(
            mark_update_notifications_read(&f.store, 3)
                .await
                .unwrap(),
            1,
            "the held-back notice at the accepted sequence is marked read"
        );
        let installed_notice = notices(&f.store, "admin")
            .await
            .into_iter()
            .find(|n| n.metadata["outcome"] == "installed")
            .unwrap();
        assert_eq!(installed_notice.status, NotificationStatus::New, "the installed notice stays unread");
        assert_eq!(
            f.store
                .get("admin", &other.id)
                .await
                .unwrap()
                .map(|n| n.status),
            Some(NotificationStatus::New)
        );
    }

    #[test]
    fn only_model_list_notifications_have_an_update_sequence() {
        let recipient = Recipient {
            user_id: "admin".into(),
            sees_surfaces: true,
            edits_catalog: true,
        };
        assert_eq!(update_sequence(&update_notification(&installed(7), &recipient)), Some(7));
        let approval = Notification::new(
            NotificationType::System,
            "t".to_string(),
            "m".to_string(),
            json!({ "action": "user_approval", "publication_sequence": 7 }),
        );
        assert_eq!(update_sequence(&approval), None);
    }
}
