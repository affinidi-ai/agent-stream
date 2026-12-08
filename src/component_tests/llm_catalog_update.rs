//! Component tests for automatic model list installs: with the update mode
//! switched to automatic through the catalog API, the daily check against
//! a local Affinidi Well installs a newer publication, holds back one that
//! retires a model a Surface uses, keeps a rollback until the next
//! publication, and shares the post-install steps with an operator install
//! through the catalog API.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use axum::response::IntoResponse;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tower::ServiceExt;

use crate::auth::storage::{PasskeyStorage, UserData};
use crate::auth::types::{UserRole, UserStatus};
use crate::auth_manager::middleware::{AuthGuardOk, RbacGuard};
use crate::integrations::types::NotificationStatus;
use crate::integrations::{FileSystemNotificationStore, NotificationStore};
use crate::llm_catalog::router::create_llm_providers_router;
use crate::llm_catalog::{AutoInstall, HoldReason, LlmProviderCatalog, UpdateCheckTask};
use crate::pipes::{FileSystemPipeStore, PipeConfig};
use crate::rbac::RbacConfig;

/// A local Affinidi Well serving model list publications.
struct Well {
    base: String,
    files: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for Well {
    fn drop(&mut self) {
        self.server.abort();
    }
}

impl Well {
    async fn start() -> Self {
        let files: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::default();
        let served = files.clone();
        let app = Router::new().route(
            "/agent-stream/llm/v1/{*path}",
            axum::routing::get(move |axum::extract::Path(path): axum::extract::Path<String>| {
                let body = served
                    .lock()
                    .unwrap()
                    .get(&path)
                    .cloned();
                async move { body.map_or_else(|| StatusCode::NOT_FOUND.into_response(), IntoResponse::into_response) }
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
            base: format!("http://{address}/agent-stream/llm/v1"),
            files,
            server,
        }
    }

    fn manifest_url(&self) -> String {
        format!("{}/current.json", self.base)
    }

    fn catalog_url(
        &self,
        version: &str,
    ) -> String {
        format!("{}/catalogues/{version}.json", self.base)
    }

    fn allow(&self) -> crate::url_validation::test_service_endpoints::Allowed {
        let mut urls = vec![self.manifest_url()];
        urls.extend(
            ["1.0.4", "1.0.5", "1.0.6"]
                .iter()
                .map(|version| self.catalog_url(version)),
        );
        crate::url_validation::test_service_endpoints::allow(&urls)
    }

    fn publish(
        &self,
        sequence: u64,
        version: &str,
        models: Value,
    ) {
        let catalog = json!({ "providers": [{
            "enum_value": "openai",
            "name": "OpenAI",
            "default_base_url": "https://api.openai.com/v1",
            "models": models,
        }] });
        let bytes = serde_json::to_vec(&catalog).unwrap();
        let manifest = json!({
            "schema_version": 1,
            "publication_sequence": sequence,
            "version_id": format!("agent-stream:{version}"),
            "version": version,
            "catalogue_url": self.catalog_url(version),
            "sha256": hex::encode(Sha256::digest(&bytes)),
            "size_bytes": bytes.len(),
            "published_at": "2026-11-19T00:00:00Z",
        });
        let mut files = self.files.lock().unwrap();
        files.insert(format!("catalogues/{version}.json"), bytes);
        files.insert("current.json".to_string(), serde_json::to_vec(&manifest).unwrap());
    }
}

fn gpt_4o() -> Value {
    json!({ "name": "gpt-4o", "value": "gpt-4o" })
}

fn gpt_4o_retiring_in(days: i64) -> Value {
    json!({
        "name": "gpt-4o",
        "value": "gpt-4o",
        "status": "deprecated",
        "retires_at": chrono::Utc::now() + chrono::Duration::days(days),
        "replacement": "gpt-5",
    })
}

fn gpt_5() -> Value {
    json!({ "name": "gpt-5", "value": "gpt-5" })
}

async fn add_user(
    users: &PasskeyStorage,
    user_id: &str,
    role: UserRole,
    status: UserStatus,
    deleted: bool,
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
            deleted_at: deleted.then_some(now),
        })
        .await
        .unwrap();
}

struct Appliance {
    catalog: Arc<LlmProviderCatalog>,
    store: Arc<FileSystemNotificationStore>,
    gate: RbacGuard,
    pipe_store: Arc<FileSystemPipeStore>,
    check: UpdateCheckTask,
    _temp: tempfile::TempDir,
}

impl Appliance {
    /// An appliance in automatic update mode with an approved administrator,
    /// poweruser and user, an unapproved and a deleted administrator, and LLM
    /// Surface "alpha" using gpt-4o, under `rbac`.
    async fn start(
        well: &Well,
        rbac: RbacConfig,
    ) -> Self {
        let temp = tempfile::tempdir().unwrap();
        let path = |name: &str| {
            temp.path()
                .join(name)
                .to_string_lossy()
                .into_owned()
        };
        let catalog_path = temp.path().join("llm.json");
        std::fs::write(
            &catalog_path,
            json!({ "providers": [{
                "enum_value": "openai",
                "name": "OpenAI",
                "default_base_url": "https://api.openai.com/v1",
                "models": [gpt_4o()],
            }] })
            .to_string(),
        )
        .unwrap();
        let catalog = Arc::new(LlmProviderCatalog::new(catalog_path, None).unwrap());
        let users = PasskeyStorage::new(path("users"), path("avatars"))
            .await
            .unwrap();
        add_user(&users, "admin", UserRole::Administrator, UserStatus::Approved, false).await;
        add_user(&users, "power", UserRole::PowerUser, UserStatus::Approved, false).await;
        add_user(&users, "user", UserRole::User, UserStatus::Approved, false).await;
        add_user(&users, "pending", UserRole::Administrator, UserStatus::New, false).await;
        add_user(&users, "deleted", UserRole::Administrator, UserStatus::Approved, true).await;
        let gate = RbacGuard::new(Arc::new(users), Arc::new(rbac));
        let store = Arc::new(
            FileSystemNotificationStore::new(path("notifications").into(), path("templates").into(), None)
                .await
                .unwrap(),
        );
        let pipe_store = Arc::new(
            FileSystemPipeStore::new(path("pipes"))
                .await
                .unwrap(),
        );
        let alpha: PipeConfig = serde_json::from_value(json!({
            "id": "alpha",
            "name": "alpha",
            "pipe_type": { "type": "llm", "provider": { "provider_type": "openai", "model": "gpt-4o" } },
            "created_at": "2026-01-01T00:00:00Z",
        }))
        .unwrap();
        pipe_store
            .save(alpha)
            .await
            .unwrap();
        let check = UpdateCheckTask::new(
            catalog.clone(),
            well.manifest_url(),
            true,
            store.clone(),
            Some(pipe_store.clone()),
            &gate,
        );
        let appliance = Self {
            catalog,
            store,
            gate,
            pipe_store,
            check,
            _temp: temp,
        };
        let (status, body) = appliance
            .send(well, Method::PUT, "/api/v1/llm-providers/refresh/mode", Some(json!({ "update_mode": "automatic" })))
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        appliance
    }

    /// The catalog API, called by the administrator.
    fn api(
        &self,
        well: &Well,
    ) -> Router {
        create_llm_providers_router(
            self.catalog.clone(),
            Some(well.manifest_url()),
            true,
            self.gate.clone(),
            Some(self.store.clone()),
            Some(self.pipe_store.clone()),
        )
        .layer(axum::middleware::from_fn(
            |mut request: axum::extract::Request, next: axum::middleware::Next| async move {
                request
                    .extensions_mut()
                    .insert(AuthGuardOk("admin".into()));
                next.run(request).await
            },
        ))
    }

    async fn post(
        &self,
        well: &Well,
        path: &str,
    ) -> (StatusCode, Value) {
        self.send(well, Method::POST, path, None)
            .await
    }

    async fn send(
        &self,
        well: &Well,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let response = self
            .api(well)
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .header("content-type", "application/json")
                    .body(body.map_or_else(Body::empty, |body| Body::from(body.to_string())))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }

    /// Each model list notice of `user_id`.
    async fn notices(
        &self,
        user_id: &str,
    ) -> Vec<crate::integrations::types::Notification> {
        self.store
            .list_for_user(user_id, false)
            .await
            .unwrap()
            .into_iter()
            .filter(|n| n.metadata["action"] == "llm_catalog_update")
            .collect()
    }

    /// (version, outcome, status) of each model list notice of `user_id`.
    async fn outcomes(
        &self,
        user_id: &str,
    ) -> Vec<(String, String, NotificationStatus)> {
        let mut outcomes: Vec<_> = self
            .notices(user_id)
            .await
            .into_iter()
            .map(|n| {
                (
                    n.metadata["version"]
                        .as_str()
                        .unwrap_or_default()
                        .to_string(),
                    n.metadata["outcome"]
                        .as_str()
                        .unwrap_or_default()
                        .to_string(),
                    n.status,
                )
            })
            .collect();
        outcomes.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));
        outcomes
    }

    fn models(&self) -> Vec<String> {
        self.catalog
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

    fn gpt_4o_status(&self) -> Value {
        self.catalog
            .list_providers()
            .unwrap()[0]["models"][0]
            .get("status")
            .cloned()
            .unwrap_or(Value::Null)
    }
}

fn new(
    version: &str,
    outcome: &str,
) -> (String, String, NotificationStatus) {
    (version.to_string(), outcome.to_string(), NotificationStatus::New)
}

#[tokio::test]
async fn an_installed_list_notifies_every_approved_user_and_runs_the_post_install_steps() {
    let well = Well::start().await;
    let _allowed = well.allow();
    let rbac: RbacConfig = serde_json::from_str(r#"{"permissions": {"pipes.view": "poweruser"}}"#).unwrap();
    let appliance = Appliance::start(&well, rbac).await;

    well.publish(4, "1.0.4", json!([gpt_4o_retiring_in(60), gpt_5()]));
    assert_eq!(
        appliance
            .check
            .check_once()
            .await,
        AutoInstall::Installed { publication_sequence: 4 }
    );

    assert!(
        appliance
            .models()
            .contains(&"gpt-5".to_string())
    );
    for fixture in ["admin", "power", "user"] {
        assert_eq!(
            appliance
                .outcomes(fixture)
                .await,
            vec![new("1.0.4", "installed")],
            "fixture {fixture}"
        );
    }
    for fixture in ["pending", "deleted"] {
        assert!(
            appliance
                .notices(fixture)
                .await
                .is_empty(),
            "fixture {fixture}"
        );
    }
    let admin = appliance
        .notices("admin")
        .await
        .remove(0);
    assert_eq!(admin.title, "Model catalog updated to v1.0.4");
    assert_eq!(admin.metadata["models"], json!(["gpt-4o"]));
    assert_eq!(admin.metadata["link"], "/llm");
    assert!(
        admin
            .message
            .contains("Surfaces on this appliance are unchanged and still working.")
            && admin
                .message
                .contains("alpha"),
        "{}",
        admin.message
    );
    let user = appliance
        .notices("user")
        .await
        .remove(0);
    assert_eq!(user.metadata.get("link"), None, "a role without pipes.view gets no link");

    let lifecycle = appliance
        .store
        .list_for_user("admin", false)
        .await
        .unwrap()
        .into_iter()
        .filter(|n| n.metadata["action"] == "model_lifecycle")
        .count();
    assert_eq!(lifecycle, 0, "the installed notice replaces the deprecated-stage notice");
    let recorded = std::fs::read_to_string(
        appliance
            .catalog
            .lifecycle_notices_path(),
    )
    .expect("the post-install scan records the deprecated stage as given");
    assert!(recorded.contains("\"alpha\"") && recorded.contains("\"deprecated\""), "{recorded}");
}

#[tokio::test]
async fn a_list_retiring_a_used_model_is_held_back_until_an_operator_installs_it() {
    let well = Well::start().await;
    let _allowed = well.allow();
    let appliance = Appliance::start(&well, RbacConfig::default()).await;
    well.publish(4, "1.0.4", json!([gpt_4o(), gpt_5()]));
    appliance
        .check
        .check_once()
        .await;

    well.publish(5, "1.0.5", json!([gpt_4o_retiring_in(7), gpt_5()]));
    assert_eq!(
        appliance
            .check
            .check_once()
            .await,
        AutoInstall::HeldBack(HoldReason::Retirement)
    );
    assert_eq!(appliance.gpt_4o_status(), Value::Null, "llm.json is unchanged");
    assert_eq!(
        appliance
            .outcomes("admin")
            .await,
        vec![new("1.0.4", "installed"), new("1.0.5", "held_back")]
    );
    assert_eq!(
        appliance
            .outcomes("power")
            .await,
        vec![new("1.0.4", "installed")]
    );
    let held = appliance
        .notices("admin")
        .await
        .into_iter()
        .find(|n| n.metadata["outcome"] == "held_back")
        .unwrap();
    assert_eq!(held.metadata["reason"], "retirement");
    assert_eq!(held.metadata["models"], json!(["gpt-4o"]));
    assert_eq!(held.metadata["surfaces"], json!(["alpha"]));

    let (status, body) = appliance
        .post(&well, "/api/v1/llm-providers/refresh")
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["outcome"], "updated");
    assert_eq!(body["version"], "1.0.5");
    assert_eq!(appliance.gpt_4o_status(), json!("deprecated"));
    let settled = vec![
        ("1.0.4".to_string(), "installed".to_string(), NotificationStatus::Read),
        ("1.0.5".to_string(), "held_back".to_string(), NotificationStatus::Read),
        new("1.0.5", "installed"),
    ];
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let admin = appliance
            .outcomes("admin")
            .await;
        if admin == settled {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the operator install's post-install steps did not settle: {admin:?}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(
        appliance
            .check
            .check_once()
            .await,
        AutoInstall::Nothing
    );
}

#[tokio::test]
async fn a_rollback_holds_until_the_next_list() {
    let well = Well::start().await;
    let _allowed = well.allow();
    let appliance = Appliance::start(&well, RbacConfig::default()).await;
    well.publish(4, "1.0.4", json!([gpt_4o()]));
    appliance
        .check
        .check_once()
        .await;
    well.publish(5, "1.0.5", json!([gpt_4o(), gpt_5()]));
    assert_eq!(
        appliance
            .check
            .check_once()
            .await,
        AutoInstall::Installed { publication_sequence: 5 }
    );

    let (status, body) = appliance
        .post(&well, "/api/v1/llm-providers/refresh/rollback")
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        !appliance
            .models()
            .contains(&"gpt-5".to_string())
    );

    assert_eq!(
        appliance
            .check
            .check_once()
            .await,
        AutoInstall::Nothing
    );
    assert!(
        !appliance
            .models()
            .contains(&"gpt-5".to_string()),
        "the rollback holds"
    );

    well.publish(6, "1.0.6", json!([gpt_4o(), gpt_5()]));
    assert_eq!(
        appliance
            .check
            .check_once()
            .await,
        AutoInstall::Installed { publication_sequence: 6 }
    );
    assert!(
        appliance
            .models()
            .contains(&"gpt-5".to_string())
    );
}
