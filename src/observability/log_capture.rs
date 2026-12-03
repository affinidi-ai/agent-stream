//! Test helpers that capture the log lines and the exported spans code emits,
//! so tests can assert a secret or personal value never reaches the logs, and
//! which spans an OpenTelemetry collector would receive.

use std::sync::{Arc, Mutex};

use opentelemetry_sdk::trace::SpanData;

/// Everything `future` logs, at every level and target, with its output.
pub(crate) async fn capture_logs<T>(future: impl std::future::Future<Output = T>) -> (String, T) {
    let _capture = exclusive_capture().await;
    let buffer = Arc::new(Mutex::new(Vec::new()));
    let writer = buffer.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(move || LogWriter(writer.clone()))
        .finish();
    let output = {
        let _default = tracing::subscriber::set_default(subscriber);
        future.await
    };
    let logs = String::from_utf8(buffer.lock().unwrap().clone()).unwrap();
    (logs, output)
}

/// Every span `future` exports through the appliance's export filters under
/// the default `traces.target_crates`, with its output.
pub(crate) async fn capture_exported_spans<T>(future: impl std::future::Future<Output = T>) -> (Vec<SpanData>, T) {
    capture_exported_spans_of(crate::config::metrics_config::TracesConfig::default().effective_target_crates(), future)
        .await
}

/// Every span `future` exports through the appliance's export filters when
/// `traces.target_crates` is `target_crates`, with its output.
pub(crate) async fn capture_exported_spans_of<T>(
    target_crates: Vec<String>,
    future: impl std::future::Future<Output = T>,
) -> (Vec<SpanData>, T) {
    use tracing_subscriber::layer::SubscriberExt;
    let _capture = exclusive_capture().await;
    let exporter = CollectingSpanExporter::default();
    let provider = opentelemetry_sdk::trace::SdkTracerProvider::builder()
        .with_simple_exporter(exporter.clone())
        .with_id_generator(super::opentelemetry::RequestTraceIdGenerator::default())
        .build();
    let layer = super::opentelemetry::with_export_filters(
        super::build_trace_layer_boxed(&provider, "agent-stream"),
        target_crates,
    );
    let output = {
        let _default = tracing::subscriber::set_default(tracing_subscriber::registry().with(layer));
        future.await
    };
    let spans = exporter
        .0
        .lock()
        .unwrap()
        .clone();
    (spans, output)
}

/// `call`'s output, the `LLM Provider Request` spans exported by the time it
/// returned under the default export filters, and the id of the
/// `http.request` span it ran under.
pub(crate) async fn provider_calls_in<T>(
    call: impl std::future::Future<Output = T>
) -> (T, Vec<SpanData>, opentelemetry::trace::SpanId) {
    use opentelemetry::trace::TraceContextExt;
    use tracing::Instrument;
    use tracing_opentelemetry::OpenTelemetrySpanExt;
    let (spans, (output, request_span_id)) = capture_exported_spans(async {
        let request_span = tracing::info_span!(target: "agent-stream", "http.request");
        let request_span_id = request_span
            .context()
            .span()
            .span_context()
            .span_id();
        (
            Box::pin(call)
                .instrument(request_span)
                .await,
            request_span_id,
        )
    })
    .await;
    let provider_calls = spans
        .into_iter()
        .filter(|span| span.name == "LLM Provider Request")
        .collect();
    (output, provider_calls, request_span_id)
}

/// The value of `span`'s attribute `key`, as text.
pub(crate) fn attribute(
    span: &SpanData,
    key: &str,
) -> Option<String> {
    span.attributes
        .iter()
        .find(|kv| kv.key.as_str() == key)
        .map(|kv| kv.value.as_str().to_string())
}

/// Holds captures to one at a time, so two cannot race on the process-wide
/// callsite cache and drop events.
async fn exclusive_capture() -> tokio::sync::MutexGuard<'static, ()> {
    static CAPTURE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let capture = CAPTURE_LOCK.lock().await;
    // A process-wide TRACE subscriber keeps a test running under no
    // subscriber from caching these callsites as disabled.
    static GLOBAL: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    GLOBAL.get_or_init(|| {
        use tracing_subscriber::layer::SubscriberExt;
        let _ = tracing::subscriber::set_global_default(
            tracing_subscriber::registry().with(tracing_subscriber::filter::LevelFilter::TRACE),
        );
    });
    capture
}

struct LogWriter(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for LogWriter {
    fn write(
        &mut self,
        bytes: &[u8],
    ) -> std::io::Result<usize> {
        self.0
            .lock()
            .unwrap()
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn only_spans_of_the_default_targets_are_exported() {
        let (spans, ()) = super::capture_exported_spans(async {
            tracing::info_span!(target: "agent-stream", "kept").in_scope(|| {});
            tracing::info_span!(target: "agent_stream::pipes", "dropped").in_scope(|| {});
        })
        .await;
        let names: Vec<_> = spans
            .iter()
            .map(|span| span.name.as_ref())
            .collect();
        assert_eq!(names, ["kept"]);
    }
}

#[derive(Debug, Clone, Default)]
struct CollectingSpanExporter(Arc<Mutex<Vec<SpanData>>>);

impl opentelemetry_sdk::trace::SpanExporter for CollectingSpanExporter {
    async fn export(
        &self,
        batch: Vec<SpanData>,
    ) -> opentelemetry_sdk::error::OTelSdkResult {
        self.0
            .lock()
            .unwrap()
            .extend(batch);
        Ok(())
    }
}
