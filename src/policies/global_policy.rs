//! Appliance-wide (global) policy assignments: reusable policies enforced on
//! **every** surface of a given type (e.g. every LLM Surface), independent of
//! each surface's own OPA configuration. Evaluated deny-overrides alongside the
//! per-surface policies at the enforcement point.

use crate::storage::filesystem::{StorableEntity, StorageBackend, get_encrypted_path, get_raw_path, rwlock_storage};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

/// The fixed document id — there is exactly one global-assignments document.
const GLOBAL_DOC_ID: &str = "global";

/// Entity label of the assignments document in the store's logs and in
/// `agent_stream_storage_load_errors_total`.
pub(crate) const STORAGE_ENTITY: &str = "global_policy";

/// One globally-enforced policy assignment.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct GlobalAssignment {
    /// Stored policy-definition id enforced globally for the type.
    pub policy_id: String,
    /// When true the policy is evaluated and recorded but **not** enforced (a
    /// would-be deny is logged and the request proceeds) — for safe rollout.
    #[serde(default)]
    pub monitor_only: bool,
}

/// Appliance-wide policy assignments, keyed by policy type (`llm`, `ide`, and
/// any future surface type). Persisted as a single document.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct GlobalPolicyAssignments {
    /// Ordered assignments per type. A missing/empty key means no global policy
    /// is enforced for that type.
    #[serde(default)]
    pub assignments: HashMap<String, Vec<GlobalAssignment>>,
}

impl GlobalPolicyAssignments {
    /// The assignments for a policy type (`llm` / `ide`), or an empty slice.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn for_type(
        &self,
        policy_type: &str,
    ) -> &[GlobalAssignment] {
        self.assignments
            .get(policy_type)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    /// Whether any assignment (across all types) references `policy_id` — used
    /// to recompile the global set when a referenced policy definition changes.
    pub fn references_policy(
        &self,
        policy_id: &str,
    ) -> bool {
        self.assignments
            .values()
            .flatten()
            .any(|a| a.policy_id == policy_id)
    }

    /// The policy types (`llm` / `ide`) that enforce `policy_id` appliance-wide —
    /// used to report a policy's blast radius.
    pub fn types_enforcing(
        &self,
        policy_id: &str,
    ) -> Vec<String> {
        self.assignments
            .iter()
            .filter(|(_, list)| {
                list.iter()
                    .any(|a| a.policy_id == policy_id)
            })
            .map(|(policy_type, _)| policy_type.clone())
            .collect()
    }
}

/// Row wrapper so the single global-assignments document can be stored via the
/// id-keyed [`StorableEntity`] filesystem backend.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct GlobalPolicyDocument {
    #[serde(default = "global_doc_id")]
    id: String,
    #[serde(flatten)]
    assignments: GlobalPolicyAssignments,
}

fn global_doc_id() -> String {
    GLOBAL_DOC_ID.to_string()
}

impl StorableEntity for GlobalPolicyDocument {
    fn id(&self) -> &str {
        &self.id
    }
}

/// The assignments document is stored but did not load, so what it enforces is
/// unknown. Never the same as "nothing assigned".
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the stored appliance-wide policy assignments could not be read")]
pub struct GlobalPolicyUnreadable;

/// File-based store for the single global policy-assignments document.
pub struct FileSystemGlobalPolicyStore {
    storage: Box<dyn StorageBackend<GlobalPolicyDocument>>,
    storage_dir: PathBuf,
    /// True when the last load from disk skipped the document: its file is
    /// there, but could not be read, decrypted or parsed.
    unreadable: AtomicBool,
}

impl FileSystemGlobalPolicyStore {
    pub async fn new(storage_dir: String) -> Result<Self> {
        let storage_dir = PathBuf::from(storage_dir);
        let storage = rwlock_storage(storage_dir.clone(), STORAGE_ENTITY).await?;
        let store = Self {
            storage,
            storage_dir,
            unreadable: AtomicBool::new(false),
        };
        store
            .note_skipped_document()
            .await;
        Ok(store)
    }

    /// Whether an assignments document is stored under `storage_dir`, loaded or
    /// not. A check that fails counts as stored, since the folder may hold one.
    pub async fn document_on_disk(storage_dir: &Path) -> bool {
        for file in [get_raw_path(storage_dir, GLOBAL_DOC_ID), get_encrypted_path(storage_dir, GLOBAL_DOC_ID)] {
            if tokio::fs::try_exists(file)
                .await
                .unwrap_or(true)
            {
                return true;
            }
        }
        false
    }

    /// Record whether the load that just ran left the document's file on disk
    /// out of the cache.
    async fn note_skipped_document(&self) {
        let loaded = matches!(
            self.storage
                .get(GLOBAL_DOC_ID)
                .await,
            Ok(Some(_))
        );
        let unreadable = !loaded && Self::document_on_disk(&self.storage_dir).await;
        self.unreadable
            .store(unreadable, Ordering::Release);
    }

    /// Re-read the assignments from disk.
    pub async fn refresh_from_disk(&self) -> Result<()> {
        self.storage
            .refresh_from_disk()
            .await?;
        self.note_skipped_document()
            .await;
        Ok(())
    }

    /// Load the current assignments: empty when none have been saved yet, an
    /// error when a document is stored but did not load.
    pub async fn get(&self) -> Result<GlobalPolicyAssignments, GlobalPolicyUnreadable> {
        match self
            .storage
            .get(GLOBAL_DOC_ID)
            .await
        {
            Ok(Some(document)) => Ok(document.assignments),
            Ok(None)
                if !self
                    .unreadable
                    .load(Ordering::Acquire) =>
            {
                Ok(GlobalPolicyAssignments::default())
            }
            Ok(None) | Err(_) => Err(GlobalPolicyUnreadable),
        }
    }

    /// Replace the assignments document, including one that could not be read.
    pub async fn save(
        &self,
        assignments: GlobalPolicyAssignments,
    ) -> Result<()> {
        self.storage
            .save(&GlobalPolicyDocument {
                id: GLOBAL_DOC_ID.to_string(),
                assignments,
            })
            .await?;
        self.unreadable
            .store(false, Ordering::Release);
        Ok(())
    }
}

/// Leave a stored document that cannot be loaded in `storage_dir`, whether or
/// not the process-wide storage config encrypts.
#[cfg(test)]
pub(crate) fn store_unreadable_document(storage_dir: &Path) {
    std::fs::create_dir_all(storage_dir).expect("storage dir");
    for file in [get_raw_path(storage_dir, GLOBAL_DOC_ID), get_encrypted_path(storage_dir, GLOBAL_DOC_ID)] {
        std::fs::write(file, "not a stored document").expect("write document");
    }
}

/// Assignments enforcing `policy_id` on the `llm` surface type.
#[cfg(test)]
pub(crate) fn llm_assignment(policy_id: &str) -> GlobalPolicyAssignments {
    let mut assignments = GlobalPolicyAssignments::default();
    assignments
        .assignments
        .insert(
            "llm".to_string(),
            vec![GlobalAssignment {
                policy_id: policy_id.to_string(),
                monitor_only: false,
            }],
        );
    assignments
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn open(dir: &Path) -> FileSystemGlobalPolicyStore {
        FileSystemGlobalPolicyStore::new(
            dir.to_string_lossy()
                .to_string(),
        )
        .await
        .expect("store")
    }

    #[test]
    fn for_type_and_references() {
        let mut a = GlobalPolicyAssignments::default();
        a.assignments.insert(
            "llm".to_string(),
            vec![
                GlobalAssignment {
                    policy_id: "p1".to_string(),
                    monitor_only: false,
                },
                GlobalAssignment {
                    policy_id: "p2".to_string(),
                    monitor_only: true,
                },
            ],
        );
        assert_eq!(a.for_type("llm").len(), 2);
        assert!(a.for_type("ide").is_empty());
        assert!(a.references_policy("p2"));
        assert!(!a.references_policy("nope"));
        assert_eq!(a.types_enforcing("p1"), vec!["llm".to_string()]);
        assert!(
            a.types_enforcing("nope")
                .is_empty()
        );
    }

    #[tokio::test]
    async fn store_round_trips() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = FileSystemGlobalPolicyStore::new(
            dir.path()
                .to_string_lossy()
                .to_string(),
        )
        .await
        .expect("store");
        // Empty by default.
        assert_eq!(store.get().await, Ok(GlobalPolicyAssignments::default()));
        let mut a = GlobalPolicyAssignments::default();
        a.assignments.insert(
            "llm".to_string(),
            vec![GlobalAssignment {
                policy_id: "p1".to_string(),
                monitor_only: false,
            }],
        );
        store
            .save(a.clone())
            .await
            .expect("save");
        assert_eq!(store.get().await, Ok(a));
    }

    #[tokio::test]
    async fn a_stored_document_that_does_not_load_is_an_error_not_an_empty_list() {
        let dir = tempfile::tempdir().expect("tempdir");
        store_unreadable_document(dir.path());

        let store = open(dir.path()).await;

        assert_eq!(store.get().await, Err(GlobalPolicyUnreadable));
    }

    #[tokio::test]
    async fn a_document_stored_under_either_file_name_counts_as_stored() {
        for file in ["global.json", "global.json.enc"] {
            let dir = tempfile::tempdir().expect("tempdir");
            std::fs::write(dir.path().join(file), "not a stored document").expect("write document");

            assert!(FileSystemGlobalPolicyStore::document_on_disk(dir.path()).await, "{file}");
            assert_eq!(
                open(dir.path())
                    .await
                    .get()
                    .await,
                Err(GlobalPolicyUnreadable),
                "{file}"
            );
        }
    }

    #[tokio::test]
    async fn no_document_is_stored_in_an_empty_or_missing_folder() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("other.json"), "{}").expect("write other file");

        assert!(!FileSystemGlobalPolicyStore::document_on_disk(dir.path()).await);
        assert!(!FileSystemGlobalPolicyStore::document_on_disk(&dir.path().join("missing")).await);
    }

    #[tokio::test]
    async fn a_folder_that_cannot_be_checked_counts_as_holding_a_document() {
        let dir = tempfile::tempdir().expect("tempdir");
        let not_a_folder = dir.path().join("file");
        std::fs::write(&not_a_folder, "x").expect("write file");

        assert!(FileSystemGlobalPolicyStore::document_on_disk(&not_a_folder).await);
    }

    #[tokio::test]
    async fn saving_replaces_a_document_that_could_not_be_read() {
        let dir = tempfile::tempdir().expect("tempdir");
        store_unreadable_document(dir.path());
        let store = open(dir.path()).await;
        assert_eq!(store.get().await, Err(GlobalPolicyUnreadable));

        store
            .save(llm_assignment("p1"))
            .await
            .expect("save");

        assert_eq!(store.get().await, Ok(llm_assignment("p1")));
        assert_eq!(
            open(dir.path())
                .await
                .get()
                .await,
            Ok(llm_assignment("p1")),
            "a restart reads the saved document"
        );
    }

    #[tokio::test]
    async fn a_refresh_that_skips_the_document_is_an_error_until_it_loads_again() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = open(dir.path()).await;
        store
            .save(llm_assignment("p1"))
            .await
            .expect("save");

        store_unreadable_document(dir.path());
        store
            .refresh_from_disk()
            .await
            .expect("refresh");
        assert_eq!(store.get().await, Err(GlobalPolicyUnreadable), "the cached copy is gone and the file did not load");

        // Another instance saves the document, and this one reads it again.
        open(dir.path())
            .await
            .save(llm_assignment("p2"))
            .await
            .expect("save from another instance");
        store
            .refresh_from_disk()
            .await
            .expect("refresh");
        assert_eq!(store.get().await, Ok(llm_assignment("p2")));
    }
}
