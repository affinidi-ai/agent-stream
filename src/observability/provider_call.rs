//! The span around one call Agent Stream makes to a model or AI service while
//! serving a pipe request. It has the crate's own target, so the default
//! `traces.target_crates` exports it, as a child of the request's span. The
//! provider is a third-party target: no trace header is sent to it.

/// Which AI service call a span covers, written as its `llm.call` attribute.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderCall {
    /// The Surface's model call, answered in one response.
    Chat,
}

impl ProviderCall {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Chat => "chat",
        }
    }
}

/// The span for one `call` to `provider`'s `model` at `endpoint`, in the
/// request's trace `trace_id`.
pub fn provider_call_span(
    call: ProviderCall,
    provider: &str,
    model: &str,
    endpoint: &str,
    trace_id: &str,
) -> tracing::Span {
    tracing::info_span!(
        target: "agent-stream",
        "llm.provider.request",
        otel.name = "LLM Provider Request",
        otel.kind = "client",
        llm.call = call.as_str(),
        llm.provider = %provider,
        llm.model = %model,
        llm.endpoint = %endpoint,
        trace_id = %trace_id,
        jury.attempt = tracing::field::Empty,
    )
}
