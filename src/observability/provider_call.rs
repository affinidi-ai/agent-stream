//! The span around one call Agent Stream makes to a model or AI service while
//! serving a pipe request. It has the crate's own target, so the default
//! `traces.target_crates` exports it, as a child of the request's span. The
//! provider is a third-party target: no trace header is sent to it.

/// Which AI service call a span covers, written as its `llm.call` attribute.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderCall {
    /// The Surface's model call, answered in one response.
    Chat,
    /// The Surface's model call, answered as a stream; the span ends when the
    /// stream starts.
    ChatStream,
    /// A Judge, Juror or Decider model call.
    JudgeJury,
    /// A Judge's moderation API call.
    Moderation,
    /// A Mirror Decider candidate's model call.
    Candidate,
    /// A binary passthrough call, such as text to speech.
    Binary,
    /// A file upload passthrough call, such as speech to text.
    Upload,
    /// A GET passthrough call, such as listing the provider's files.
    Get,
    /// A Prompt Guard model PII detection call.
    PiiDetection,
    /// An external guardrail (Expert Witness) call.
    Guardrail,
    /// A semantic response cache embedding call.
    Embedding,
    /// The Microsoft 365 Copilot call that opens a conversation before a chat
    /// turn.
    CopilotConversation,
    /// A realtime voice session's upstream dial; the span ends when the
    /// session opens.
    Realtime,
}

impl ProviderCall {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Chat => "chat",
            Self::ChatStream => "chat_stream",
            Self::JudgeJury => "judge_jury",
            Self::Moderation => "moderation",
            Self::Candidate => "candidate",
            Self::Binary => "binary",
            Self::Upload => "upload",
            Self::Get => "get",
            Self::PiiDetection => "pii_detection",
            Self::Guardrail => "guardrail",
            Self::Embedding => "embedding",
            Self::CopilotConversation => "copilot_conversation",
            Self::Realtime => "realtime",
        }
    }
}

/// The span for one `call` to `provider`'s `model` at `endpoint`, in the
/// trace `trace_id`, else the current request's. The endpoint is recorded
/// without credentials, query or fragment, where a provider key can travel.
pub fn provider_call_span(
    call: ProviderCall,
    provider: &str,
    model: &str,
    endpoint: &str,
    trace_id: Option<&str>,
) -> tracing::Span {
    let span = tracing::info_span!(
        target: "agent-stream",
        "llm.provider.request",
        otel.name = "LLM Provider Request",
        otel.kind = "client",
        llm.call = call.as_str(),
        llm.provider = %provider,
        llm.model = %model,
        llm.endpoint = %crate::url_validation::redact_url_for_logging(endpoint),
        trace_id = tracing::field::Empty,
        jury.attempt = tracing::field::Empty,
    );
    if let Some(trace_id) = trace_id
        .map(str::to_string)
        .or_else(super::request_context::trace_id)
    {
        span.record("trace_id", trace_id);
    }
    span
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_exported_endpoint_carries_no_credential_query_or_fragment() {
        let (spans, ()) = crate::observability::log_capture::capture_exported_spans(async {
            provider_call_span(
                ProviderCall::Chat,
                "gemini",
                "gemini-2.5-pro",
                "https://user:pass@generativelanguage.example/v1/models:generate?key=secret-key#frag",
                Some("4bf92f3577b34da6a3ce929d0e0e4736"),
            )
            .in_scope(|| {});
        })
        .await;
        let endpoint = spans
            .iter()
            .flat_map(|span| span.attributes.iter())
            .find(|kv| kv.key.as_str() == "llm.endpoint")
            .map(|kv| kv.value.as_str().to_string());
        assert_eq!(
            endpoint.as_deref(),
            Some("https://generativelanguage.example/v1/models:generate"),
            "{spans:#?}"
        );
    }
}
