//! When the usage telemetry stops possibly counting an IDE-dispatched call twice.
//!
//! Agent Stream 1.0.2 and earlier recorded a call an IDE Surface dispatched
//! under both Surfaces in the shared usage series, so the usage they recorded
//! may count such a call twice. Those samples cannot be told apart from the
//! rest, so the first start of a later version on existing telemetry records
//! the instant, and the dashboard and the spend report mark windows that start
//! before it.

use std::path::Path;
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};
use tracing::warn;

const HISTORY_FILE: &str = "usage-history.json";

static DOUBLE_COUNTED_BEFORE: OnceLock<Option<i64>> = OnceLock::new();

#[derive(Debug, Serialize, Deserialize)]
struct UsageHistory {
    double_counted_before: Option<i64>,
}

/// Read the telemetry directory's history marker or, when there is none,
/// record it: `now` when the directory already holds telemetry, nothing on a
/// fresh install. A marker that cannot be read or written is recorded again at
/// the next start, which only moves it later. Runs before the
/// telemetry store opens the directory.
pub async fn init_usage_history(
    storage_dir: impl AsRef<Path>,
    now: i64,
) {
    let _ = DOUBLE_COUNTED_BEFORE.set(load_or_record(storage_dir.as_ref(), now).await);
}

/// The instant (unix seconds) before which the usage telemetry may count a call
/// an IDE Surface dispatched twice; `None` when none of it can.
pub fn double_counted_before() -> Option<i64> {
    DOUBLE_COUNTED_BEFORE
        .get()
        .copied()
        .flatten()
}

async fn load_or_record(
    storage_dir: &Path,
    now: i64,
) -> Option<i64> {
    let path = storage_dir.join(HISTORY_FILE);
    match tokio::fs::read(&path).await {
        Ok(bytes) => match serde_json::from_slice::<UsageHistory>(&bytes) {
            Ok(history) => return history.double_counted_before,
            Err(e) => warn!("Replacing unparseable {}: {e}", path.display()),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => warn!("Cannot read {}: {e}", path.display()),
    }
    let history = UsageHistory {
        double_counted_before: holds_earlier_telemetry(storage_dir)
            .await
            .then_some(now),
    };
    if let Err(e) = write(storage_dir, &path, &history).await {
        warn!("Cannot record {}: {e}", path.display());
    }
    history.double_counted_before
}

async fn holds_earlier_telemetry(storage_dir: &Path) -> bool {
    let Ok(mut entries) = tokio::fs::read_dir(storage_dir).await else {
        return false;
    };
    while let Ok(Some(entry)) = entries.next_entry().await {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.ends_with(".json") && name != HISTORY_FILE {
            return true;
        }
    }
    false
}

async fn write(
    storage_dir: &Path,
    path: &Path,
    history: &UsageHistory,
) -> std::io::Result<()> {
    tokio::fs::create_dir_all(storage_dir).await?;
    let tmp = path.with_extension("json.tmp");
    tokio::fs::write(&tmp, serde_json::to_vec(history)?).await?;
    tokio::fs::rename(&tmp, path).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_fresh_install_has_no_double_counted_history() {
        let dir = tempfile::tempdir().unwrap();
        let storage = dir.path().join("telemetry");
        assert_eq!(load_or_record(&storage, 100).await, None);
        assert_eq!(load_or_record(&storage, 200).await, None, "recorded once, not re-evaluated");
    }

    #[tokio::test]
    async fn an_upgrade_marks_the_earlier_telemetry_once() {
        let dir = tempfile::tempdir().unwrap();
        tokio::fs::write(dir.path().join("1m.json"), "{}")
            .await
            .unwrap();
        assert_eq!(load_or_record(dir.path(), 100).await, Some(100));
        assert_eq!(load_or_record(dir.path(), 200).await, Some(100), "a later start keeps the first instant");
    }

    #[tokio::test]
    async fn telemetry_written_after_the_marker_does_not_move_it() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(load_or_record(dir.path(), 100).await, None);
        tokio::fs::write(dir.path().join("1m.json"), "{}")
            .await
            .unwrap();
        assert_eq!(load_or_record(dir.path(), 200).await, None);
    }

    #[tokio::test]
    async fn an_unparseable_marker_is_recorded_again() {
        let dir = tempfile::tempdir().unwrap();
        tokio::fs::write(dir.path().join("1m.json"), "{}")
            .await
            .unwrap();
        tokio::fs::write(dir.path().join(HISTORY_FILE), "not json")
            .await
            .unwrap();
        assert_eq!(load_or_record(dir.path(), 300).await, Some(300));
        assert_eq!(load_or_record(dir.path(), 400).await, Some(300));
    }
}
