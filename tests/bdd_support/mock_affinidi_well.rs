use std::collections::HashMap;
use std::sync::Arc;

use axum::{Json, Router, extract::Path, http::StatusCode, response::IntoResponse, routing::get};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex, oneshot};

const MODEL_LIST_PATH: &str = "/agent-stream/llm/v1";

#[derive(Debug)]
struct State {
    metadata: Mutex<Value>,
    available: Mutex<bool>,
    request_count: Mutex<usize>,
    /// Model list files by path below [`MODEL_LIST_PATH`].
    model_list_files: Mutex<HashMap<String, Vec<u8>>>,
    /// Sequence of the last model list published.
    model_list_sequence: Mutex<u64>,
}

#[derive(Debug)]
pub struct MockAffinidiWell {
    base_url: String,
    state: Arc<State>,
    shutdown: Option<oneshot::Sender<()>>,
}

impl MockAffinidiWell {
    pub async fn start(
        metadata: Value,
        available: bool,
    ) -> Self {
        let state = Arc::new(State {
            metadata: Mutex::new(metadata),
            available: Mutex::new(available),
            request_count: Mutex::new(0),
            model_list_files: Mutex::new(HashMap::new()),
            model_list_sequence: Mutex::new(0),
        });
        let app = Router::new()
            .route("/terms/v1/current.json", get(current_metadata))
            .route(&format!("{MODEL_LIST_PATH}/{{*path}}"), get(model_list_file))
            .with_state(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("mock Affinidi Well should bind");
        let address = listener
            .local_addr()
            .expect("mock Affinidi Well address should be readable");
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    let _ = shutdown_rx.await;
                })
                .await;
        });
        Self {
            base_url: format!("http://{address}"),
            state,
            shutdown: Some(shutdown_tx),
        }
    }

    pub fn metadata_url(&self) -> String {
        format!("{}/terms/v1/current.json", self.base_url)
    }

    pub async fn set_available(
        &self,
        available: bool,
    ) {
        *self
            .state
            .available
            .lock()
            .await = available;
    }

    pub async fn set_metadata(
        &self,
        metadata: Value,
    ) {
        *self
            .state
            .metadata
            .lock()
            .await = metadata;
    }

    pub async fn request_count(&self) -> usize {
        *self
            .state
            .request_count
            .lock()
            .await
    }

    /// The model list manifest (`llm_catalog.refresh_url`).
    pub fn model_list_url(&self) -> String {
        format!("{}{MODEL_LIST_PATH}/current.json", self.base_url)
    }

    /// Where every published model list catalogue is served.
    pub fn model_list_catalogue_url(&self) -> String {
        format!("{}{MODEL_LIST_PATH}/catalogue.json", self.base_url)
    }

    /// A one-provider catalogue listing `gpt-4o` and each of `models`.
    pub fn model_list_catalogue(models: &[&str]) -> Value {
        let mut entries = vec![json!({ "name": "gpt-4o", "value": "gpt-4o" })];
        entries.extend(
            models
                .iter()
                .map(|model| json!({ "name": model, "value": model })),
        );
        json!({ "providers": [{
            "enum_value": "openai",
            "name": "OpenAI",
            "default_base_url": "https://api.openai.com/v1",
            "models": entries,
        }] })
    }

    /// Publish `catalogue` as model list `version`, with a manifest describing
    /// it and a publication sequence one above the last.
    pub async fn publish_model_list(
        &self,
        version: &str,
        catalogue: &Value,
    ) {
        let sequence = {
            let mut sequence = self
                .state
                .model_list_sequence
                .lock()
                .await;
            *sequence += 1;
            *sequence
        };
        let bytes = serde_json::to_vec(catalogue).expect("model list catalogue should serialize");
        let manifest = json!({
            "schema_version": 1,
            "publication_sequence": sequence,
            "version_id": format!("agent-stream:{version}"),
            "version": version,
            "catalogue_url": self.model_list_catalogue_url(),
            "sha256": hex::encode(Sha256::digest(&bytes)),
            "size_bytes": bytes.len(),
            "published_at": "2026-11-19T00:00:00Z",
        });
        let mut files = self
            .state
            .model_list_files
            .lock()
            .await;
        files.insert("catalogue.json".to_string(), bytes);
        files.insert(
            "current.json".to_string(),
            serde_json::to_vec(&manifest).expect("model list manifest should serialize"),
        );
    }
}

impl Drop for MockAffinidiWell {
    fn drop(&mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
    }
}

async fn current_metadata(axum::extract::State(state): axum::extract::State<Arc<State>>) -> impl IntoResponse {
    *state
        .request_count
        .lock()
        .await += 1;
    if !*state.available.lock().await {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    Json(
        state
            .metadata
            .lock()
            .await
            .clone(),
    )
    .into_response()
}

async fn model_list_file(
    axum::extract::State(state): axum::extract::State<Arc<State>>,
    Path(path): Path<String>,
) -> impl IntoResponse {
    state
        .model_list_files
        .lock()
        .await
        .get(&path)
        .cloned()
        .map_or_else(|| StatusCode::NOT_FOUND.into_response(), IntoResponse::into_response)
}
