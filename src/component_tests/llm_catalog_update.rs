//! Component test for model list update notifications: a check against a
//! local Affinidi Well notifies exactly the users whose role holds
//! `llm_catalog.edit`, and installing the publication through the catalog API
//! marks those notifications read.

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
use crate::llm_catalog::{LlmProviderCatalog, UpdateCheckTask};
use crate::rbac::RbacConfig;

/// A local Affinidi Well serving one model list publication.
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

    fn publish(
        &self,
        sequence: u64,
        version: &str,
        catalog: &Value,
    ) {
        let bytes = serde_json::to_vec(catalog).unwrap();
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

fn openai(models: &[&str]) -> Value {
    json!({
        "enum_value": "openai",
        "name": "OpenAI",
        "default_base_url": "https://api.openai.com/v1",
        "models": models
            .iter()
            .map(|model| json!({ "name": model, "value": model }))
            .collect::<Vec<_>>(),
    })
}

async fn add_user(
    users: &PasskeyStorage,
    user_id: &str,
    role: UserRole,
) {
    let now = chrono::Utc::now();
    users
        .save_user(&UserData {
            user_id: user_id.into(),
            username: user_id.into(),
            passkeys: Vec::new(),
            role,
            status: UserStatus::Approved,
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

/// Each update notification of `user_id` as (publication sequence, status).
async fn updates(
    store: &FileSystemNotificationStore,
    user_id: &str,
) -> Vec<(u64, NotificationStatus)> {
    store
        .list_for_user(user_id, false)
        .await
        .unwrap()
        .into_iter()
        .filter(|n| n.metadata["action"] == "llm_catalog_update")
        .map(|n| {
            (
                n.metadata["publication_sequence"]
                    .as_u64()
                    .unwrap(),
                n.status,
            )
        })
        .collect()
}

fn model_values(catalog: &LlmProviderCatalog) -> Vec<String> {
    catalog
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

#[tokio::test]
async fn a_published_model_list_notifies_catalog_editors_and_installing_it_marks_them_read() {
    let well = Well::start().await;
    let _allowed =
        crate::url_validation::test_service_endpoints::allow(&[well.manifest_url(), well.catalog_url("1.0.4")]);
    let temp = tempfile::tempdir().unwrap();
    let path = |name: &str| {
        temp.path()
            .join(name)
            .to_string_lossy()
            .into_owned()
    };

    let catalog_path = temp.path().join("llm.json");
    std::fs::write(&catalog_path, json!({ "providers": [openai(&["gpt-4o"])] }).to_string()).unwrap();
    let catalog = Arc::new(LlmProviderCatalog::new(catalog_path, None).unwrap());
    let users = PasskeyStorage::new(path("users"), path("avatars"))
        .await
        .unwrap();
    add_user(&users, "admin", UserRole::Administrator).await;
    add_user(&users, "power", UserRole::PowerUser).await;
    add_user(&users, "user", UserRole::User).await;
    let rbac: RbacConfig = serde_json::from_str(r#"{"permissions": {"llm_catalog.edit": "poweruser"}}"#).unwrap();
    let gate = RbacGuard::new(Arc::new(users), Arc::new(rbac));
    let store = Arc::new(
        FileSystemNotificationStore::new(path("notifications").into(), path("templates").into(), None)
            .await
            .unwrap(),
    );

    well.publish(2, "1.0.4", &json!({ "providers": [openai(&["gpt-4o", "gpt-5-mini"])] }));
    let check = UpdateCheckTask::new(catalog.clone(), well.manifest_url(), true, store.clone(), &gate);

    assert_eq!(check.check_once().await, 2);
    assert_eq!(updates(&store, "admin").await, vec![(2, NotificationStatus::New)]);
    assert_eq!(updates(&store, "power").await, vec![(2, NotificationStatus::New)]);
    assert!(
        updates(&store, "user")
            .await
            .is_empty()
    );
    assert!(!model_values(&catalog).contains(&"gpt-5-mini".to_string()), "a check never installs");

    let app =
        create_llm_providers_router(catalog.clone(), Some(well.manifest_url()), true, gate, Some(store.clone()), None)
            .layer(axum::middleware::from_fn(
                |mut request: axum::extract::Request, next: axum::middleware::Next| async move {
                    request
                        .extensions_mut()
                        .insert(AuthGuardOk("power".into()));
                    next.run(request).await
                },
            ));
    let response = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/llm-providers/refresh")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body: Value = serde_json::from_slice(
        &axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(body["outcome"], "updated");
    assert_eq!(body["publication_sequence"], 2);

    assert!(model_values(&catalog).contains(&"gpt-5-mini".to_string()));
    assert_eq!(updates(&store, "admin").await, vec![(2, NotificationStatus::Read)]);
    assert_eq!(updates(&store, "power").await, vec![(2, NotificationStatus::Read)]);

    assert_eq!(check.check_once().await, 0, "an accepted publication is not offered again");
    assert_eq!(
        updates(&store, "admin")
            .await
            .len(),
        1
    );
}
