//! Notifications that a newer built-in model catalog publication is waiting.
//!
//! Recipients are the approved users whose role holds `llm_catalog.edit` under
//! the RBAC configuration, the permission the refresh route checks, so every
//! recipient can install the update. The manifest is unsigned, so a
//! notification carries only its version (trimmed, without control characters
//! and capped), publication sequence and publication time.

use anyhow::Result;
use serde_json::json;

use super::refresh::CatalogManifest;
use crate::auth::storage::PasskeyStorage;
use crate::auth::types::UserStatus;
use crate::integrations::NotificationStore;
use crate::integrations::types::{Notification, NotificationAction, NotificationStatus, NotificationType};
use crate::rbac::{Feature, RbacConfig};

const MAX_VERSION_CHARS: usize = 64;

/// The publication sequence of an update notification, or `None` for any
/// other notification.
fn update_sequence(notification: &Notification) -> Option<u64> {
    let action = notification
        .metadata
        .get("action")
        .cloned()
        .and_then(|action| serde_json::from_value::<NotificationAction>(action).ok());
    if action != Some(NotificationAction::LlmCatalogUpdate) {
        return None;
    }
    notification
        .metadata
        .get("publication_sequence")
        .and_then(serde_json::Value::as_u64)
}

fn display_version(version: &str) -> String {
    version
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_VERSION_CHARS)
        .collect()
}

fn update_notification(
    user_id: &str,
    manifest: &CatalogManifest,
) -> Notification {
    let version = display_version(&manifest.version);
    let mut notification = Notification::new(
        NotificationType::System,
        "New model list available".to_string(),
        format!(
            "Model list {version}, published {}, is available. It may deprecate, remove or change models your existing flows use. Install it from the Models page.",
            manifest
                .published_at
                .format("%Y-%m-%d")
        ),
        json!({
            "action": NotificationAction::LlmCatalogUpdate,
            "version": version,
            "publication_sequence": manifest.publication_sequence,
            "published_at": manifest.published_at,
        }),
    );
    notification.user_id = user_id.to_string();
    notification
}

/// Approved, not deleted users whose role holds `llm_catalog.edit`.
async fn catalog_editors(
    users: &PasskeyStorage,
    rbac: &RbacConfig,
) -> Result<Vec<String>> {
    let mut editors = Vec::new();
    for user_id in users.list_users().await? {
        if let Some(user) = users
            .load_user_by_id(&user_id)
            .await?
            && user.status == UserStatus::Approved
            && user.deleted_at.is_none()
            && rbac.has_permission(&user.role, &Feature::LlmCatalogEdit)
        {
            editors.push(user.user_id);
        }
    }
    Ok(editors)
}

/// Give a notification for `pending` to every holder of `llm_catalog.edit`
/// who has none for its sequence, read or unread. A deleted one counts as
/// none, so it is created again. Returns how many were created.
pub(crate) async fn ensure_update_notifications(
    store: &dyn NotificationStore,
    users: &PasskeyStorage,
    rbac: &RbacConfig,
    pending: &CatalogManifest,
) -> Result<usize> {
    let mut created = 0;
    for user_id in catalog_editors(users, rbac).await? {
        let notified = store
            .list_for_user(&user_id, false)
            .await?
            .iter()
            .any(|notification| update_sequence(notification) == Some(pending.publication_sequence));
        if !notified {
            store
                .create(&update_notification(&user_id, pending))
                .await?;
            created += 1;
        }
    }
    Ok(created)
}

/// Mark read every unread update notification at or below
/// `accepted_sequence`, for every user. Returns how many were marked.
pub(crate) async fn mark_update_notifications_read(
    store: &dyn NotificationStore,
    users: &PasskeyStorage,
    accepted_sequence: u64,
) -> Result<usize> {
    let mut marked = 0;
    for user_id in users.list_users().await? {
        for mut notification in store
            .list_for_user(&user_id, false)
            .await?
        {
            let stale = notification.status == NotificationStatus::New
                && update_sequence(&notification).is_some_and(|sequence| sequence <= accepted_sequence);
            if stale {
                notification.status = NotificationStatus::Read;
                notification.updated_at = chrono::Utc::now();
                store
                    .update(&notification)
                    .await?;
                marked += 1;
            }
        }
    }
    Ok(marked)
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::auth::storage::UserData;
    use crate::auth::types::UserRole;
    use crate::integrations::FileSystemNotificationStore;

    pub(in crate::llm_catalog) struct Fixture {
        pub users: PasskeyStorage,
        pub store: FileSystemNotificationStore,
        pub _temp: tempfile::TempDir,
    }

    pub(in crate::llm_catalog) async fn fixture() -> Fixture {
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

    pub(in crate::llm_catalog) async fn add_user(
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

    fn manifest(sequence: u64) -> CatalogManifest {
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

    async fn update_sequences(
        store: &FileSystemNotificationStore,
        user_id: &str,
    ) -> Vec<(u64, NotificationStatus)> {
        store
            .list_for_user(user_id, false)
            .await
            .unwrap()
            .iter()
            .filter_map(|n| update_sequence(n).map(|sequence| (sequence, n.status.clone())))
            .collect()
    }

    #[tokio::test]
    async fn only_approved_holders_of_llm_catalog_edit_are_notified_once() {
        let f = fixture().await;
        add_user(&f.users, "admin", UserRole::Administrator, UserStatus::Approved).await;
        add_user(&f.users, "power", UserRole::PowerUser, UserStatus::Approved).await;
        add_user(&f.users, "user", UserRole::User, UserStatus::Approved).await;
        add_user(&f.users, "pending-admin", UserRole::Administrator, UserStatus::New).await;
        let rbac = RbacConfig::default();

        let created = ensure_update_notifications(&f.store, &f.users, &rbac, &manifest(2))
            .await
            .unwrap();
        assert_eq!(created, 1);
        assert_eq!(update_sequences(&f.store, "admin").await, vec![(2, NotificationStatus::New)]);
        for user_id in ["power", "user", "pending-admin"] {
            assert!(
                update_sequences(&f.store, user_id)
                    .await
                    .is_empty(),
                "{user_id}"
            );
        }

        let again = ensure_update_notifications(&f.store, &f.users, &rbac, &manifest(2))
            .await
            .unwrap();
        assert_eq!(again, 0);
        assert_eq!(
            update_sequences(&f.store, "admin")
                .await
                .len(),
            1
        );
    }

    #[tokio::test]
    async fn recipients_follow_the_rbac_configuration() {
        let f = fixture().await;
        add_user(&f.users, "admin", UserRole::Administrator, UserStatus::Approved).await;
        add_user(&f.users, "power", UserRole::PowerUser, UserStatus::Approved).await;
        add_user(&f.users, "user", UserRole::User, UserStatus::Approved).await;
        let rbac: RbacConfig = serde_json::from_str(r#"{"permissions": {"llm_catalog.edit": "poweruser"}}"#).unwrap();

        let created = ensure_update_notifications(&f.store, &f.users, &rbac, &manifest(2))
            .await
            .unwrap();
        assert_eq!(created, 2);
        assert_eq!(
            update_sequences(&f.store, "admin")
                .await
                .len(),
            1
        );
        assert_eq!(
            update_sequences(&f.store, "power")
                .await
                .len(),
            1
        );
        assert!(
            update_sequences(&f.store, "user")
                .await
                .is_empty()
        );
    }

    #[tokio::test]
    async fn a_read_notification_counts_and_a_deleted_one_is_created_again() {
        let f = fixture().await;
        add_user(&f.users, "reader", UserRole::Administrator, UserStatus::Approved).await;
        add_user(&f.users, "deleter", UserRole::Administrator, UserStatus::Approved).await;
        let rbac = RbacConfig::default();
        ensure_update_notifications(&f.store, &f.users, &rbac, &manifest(2))
            .await
            .unwrap();

        let mut read = f
            .store
            .list_for_user("reader", false)
            .await
            .unwrap()
            .remove(0);
        read.status = NotificationStatus::Read;
        f.store
            .update(&read)
            .await
            .unwrap();
        let deleted = f
            .store
            .list_for_user("deleter", false)
            .await
            .unwrap()
            .remove(0);
        f.store
            .delete("deleter", &deleted.id)
            .await
            .unwrap();

        let created = ensure_update_notifications(&f.store, &f.users, &rbac, &manifest(2))
            .await
            .unwrap();
        assert_eq!(created, 1);
        assert_eq!(update_sequences(&f.store, "reader").await, vec![(2, NotificationStatus::Read)]);
        assert_eq!(update_sequences(&f.store, "deleter").await, vec![(2, NotificationStatus::New)]);
    }

    #[tokio::test]
    async fn a_holder_added_later_is_notified_on_the_next_run() {
        let f = fixture().await;
        add_user(&f.users, "first", UserRole::Administrator, UserStatus::Approved).await;
        let rbac = RbacConfig::default();
        ensure_update_notifications(&f.store, &f.users, &rbac, &manifest(2))
            .await
            .unwrap();

        add_user(&f.users, "second", UserRole::Administrator, UserStatus::Approved).await;
        let created = ensure_update_notifications(&f.store, &f.users, &rbac, &manifest(2))
            .await
            .unwrap();
        assert_eq!(created, 1);
        assert_eq!(update_sequences(&f.store, "second").await, vec![(2, NotificationStatus::New)]);
        assert_eq!(
            update_sequences(&f.store, "first")
                .await
                .len(),
            1
        );
    }

    #[tokio::test]
    async fn the_notification_carries_only_the_version_sequence_and_time() {
        let f = fixture().await;
        add_user(&f.users, "admin", UserRole::Administrator, UserStatus::Approved).await;
        let pending = CatalogManifest {
            version: format!("  1.0.4\u{1b}[31m{}  ", "x".repeat(100)),
            ..manifest(4)
        };
        ensure_update_notifications(&f.store, &f.users, &RbacConfig::default(), &pending)
            .await
            .unwrap();

        let notification = f
            .store
            .list_for_user("admin", false)
            .await
            .unwrap()
            .remove(0);
        let version = format!("1.0.4[31m{}", "x".repeat(MAX_VERSION_CHARS - 9));
        assert_eq!(notification.notification_type, NotificationType::System);
        assert_eq!(
            notification.metadata,
            json!({
                "action": "llm_catalog_update",
                "version": version,
                "publication_sequence": 4,
                "published_at": "2026-11-19T00:00:00Z",
            })
        );
        assert!(
            !notification
                .message
                .contains("well.example")
        );
        assert!(
            notification
                .message
                .contains("2026-11-19")
        );
    }

    #[tokio::test]
    async fn accepting_a_publication_marks_older_unread_updates_read_for_every_user() {
        let f = fixture().await;
        add_user(&f.users, "admin", UserRole::Administrator, UserStatus::Approved).await;
        add_user(&f.users, "former", UserRole::User, UserStatus::Approved).await;
        let rbac = RbacConfig::default();
        ensure_update_notifications(&f.store, &f.users, &rbac, &manifest(2))
            .await
            .unwrap();
        ensure_update_notifications(&f.store, &f.users, &rbac, &manifest(3))
            .await
            .unwrap();
        f.store
            .create(&update_notification("former", &manifest(2)))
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

        let marked = mark_update_notifications_read(&f.store, &f.users, 2)
            .await
            .unwrap();
        assert_eq!(marked, 2);
        let mut admin = update_sequences(&f.store, "admin").await;
        admin.sort_by_key(|(sequence, _)| *sequence);
        assert_eq!(admin, vec![(2, NotificationStatus::Read), (3, NotificationStatus::New)]);
        assert_eq!(update_sequences(&f.store, "former").await, vec![(2, NotificationStatus::Read)]);
        assert_eq!(
            f.store
                .get("admin", &other.id)
                .await
                .unwrap()
                .map(|n| n.status),
            Some(NotificationStatus::New)
        );

        assert_eq!(
            mark_update_notifications_read(&f.store, &f.users, 3)
                .await
                .unwrap(),
            1
        );
    }

    #[test]
    fn only_update_notifications_have_an_update_sequence() {
        let update = update_notification("admin", &manifest(7));
        assert_eq!(update_sequence(&update), Some(7));
        let approval = Notification::new(
            NotificationType::System,
            "t".to_string(),
            "m".to_string(),
            json!({ "action": "user_approval", "publication_sequence": 7 }),
        );
        assert_eq!(update_sequence(&approval), None);
        let unknown = Notification::new(
            NotificationType::System,
            "t".to_string(),
            "m".to_string(),
            json!({ "action": "something_else" }),
        );
        assert_eq!(update_sequence(&unknown), None);
    }
}
