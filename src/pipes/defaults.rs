//! Default constants for LLM providers
//!
//! Centralizes all default URLs, API versions, and configuration values
//! to avoid hardcoding throughout the codebase.

/// Default base URL for OpenAI API
pub const DEFAULT_OPENAI_BASE_URL: &str = "https://api.openai.com";

/// Default endpoint for Anthropic Messages API
pub const DEFAULT_ANTHROPIC_ENDPOINT: &str = "https://api.anthropic.com/v1/messages";

/// Default base URL for Google Gemini API
pub const DEFAULT_GEMINI_BASE_URL: &str = "https://generativelanguage.googleapis.com";

/// Default AWS region for Bedrock Gateway
pub const DEFAULT_BEDROCK_REGION: &str = "us-east-1";

/// Build the Bedrock Gateway base URL for a given AWS region.
///
/// The Bedrock Gateway (`bedrock-mantle.{region}.api.aws`) is an OpenAI-compatible
/// proxy that uses Bearer API key auth rather than SigV4/IAM.
///
/// # Examples
///
/// ```
/// use crate::pipes::defaults::bedrock_gateway_url;
/// assert_eq!(bedrock_gateway_url("us-east-1"), "https://bedrock-mantle.us-east-1.api.aws");
/// assert_eq!(bedrock_gateway_url("eu-west-1"), "https://bedrock-mantle.eu-west-1.api.aws");
/// ```
pub fn bedrock_gateway_url(region: &str) -> String {
    format!("https://bedrock-mantle.{}.api.aws", region)
}

/// Build the native AWS Bedrock runtime InvokeModel URL for a region + model id.
///
/// Anthropic (Claude) models on Bedrock require the Anthropic Messages schema against
/// `bedrock-runtime.{region}.amazonaws.com/model/{model}/invoke` — NOT the OpenAI
/// chat-completions schema the `bedrock-mantle` gateway serves. The model id is
/// URL-encoded because inference-profile ids contain `:` (e.g. `...-v1:0`).
///
/// # Examples
///
/// ```
/// use crate::pipes::defaults::bedrock_runtime_invoke_url;
/// assert_eq!(
///     bedrock_runtime_invoke_url("us-east-1", "us.anthropic.claude-sonnet-4-5-20250929-v1:0"),
///     "https://bedrock-runtime.us-east-1.amazonaws.com/model/us.anthropic.claude-sonnet-4-5-20250929-v1%3A0/invoke"
/// );
/// ```
pub fn bedrock_runtime_invoke_url(
    region: &str,
    model_id: &str,
) -> String {
    format!("https://bedrock-runtime.{}.amazonaws.com/model/{}/invoke", region, urlencoding::encode(model_id))
}

/// `anthropic_version` value Bedrock's InvokeModel expects in the request BODY.
/// (The native Anthropic API takes this as the `anthropic-version` header instead.)
pub const BEDROCK_ANTHROPIC_VERSION: &str = "bedrock-2023-05-31";

/// Default base URL for Cohere API
pub const DEFAULT_COHERE_BASE_URL: &str = "https://api.cohere.ai";

/// Default base URL for Mistral API
pub const DEFAULT_MISTRAL_BASE_URL: &str = "https://api.mistral.ai";

/// Default base URL for Together AI API
pub const DEFAULT_TOGETHERAI_BASE_URL: &str = "https://api.together.xyz";

// OpenAI-compatible provider presets. Each is a base URL **without** the
// `/v1` prefix; the client's `/v1/chat/completions` (etc.) path suffix is
// appended by the executor, exactly like the OpenAI provider.
/// Default base URL for Groq (OpenAI-compatible).
pub const DEFAULT_GROQ_BASE_URL: &str = "https://api.groq.com/openai";
/// Default base URL for xAI (Grok, OpenAI-compatible).
pub const DEFAULT_XAI_BASE_URL: &str = "https://api.x.ai";
/// Default base URL for OpenRouter (OpenAI-compatible).
pub const DEFAULT_OPENROUTER_BASE_URL: &str = "https://openrouter.ai/api";
/// Default base URL for Fireworks AI (OpenAI-compatible).
pub const DEFAULT_FIREWORKS_BASE_URL: &str = "https://api.fireworks.ai/inference";
/// Default base URL for Cerebras (OpenAI-compatible).
pub const DEFAULT_CEREBRAS_BASE_URL: &str = "https://api.cerebras.ai";
/// Default base URL for DeepSeek (OpenAI-compatible).
pub const DEFAULT_DEEPSEEK_BASE_URL: &str = "https://api.deepseek.com";
/// Default base URL for Moonshot AI / Kimi (OpenAI-compatible).
pub const DEFAULT_MOONSHOT_BASE_URL: &str = "https://api.moonshot.ai";
/// Default base URL for SambaNova Cloud (OpenAI-compatible).
pub const DEFAULT_SAMBANOVA_BASE_URL: &str = "https://api.sambanova.ai";
/// Default base URL for Hyperbolic (OpenAI-compatible).
pub const DEFAULT_HYPERBOLIC_BASE_URL: &str = "https://api.hyperbolic.xyz";
/// Default base URL for NVIDIA NIM / build.nvidia.com (OpenAI-compatible).
pub const DEFAULT_NVIDIA_BASE_URL: &str = "https://integrate.api.nvidia.com";
/// Default base URL for Nebius AI Studio (OpenAI-compatible).
pub const DEFAULT_NEBIUS_BASE_URL: &str = "https://api.studio.nebius.com";

/// Default base URL for Replicate API
pub const DEFAULT_REPLICATE_BASE_URL: &str = "https://api.replicate.com";

/// Default base URL for HuggingFace Inference API
pub const DEFAULT_HUGGINGFACE_BASE_URL: &str = "https://api-inference.huggingface.co";

/// Default base URL for local Ollama instance
pub const DEFAULT_OLLAMA_BASE_URL: &str = "http://localhost:11434";

/// Default base URL (Microsoft Graph) for the Microsoft 365 Copilot Chat API.
/// The two-call conversation endpoints (`/beta/copilot/conversations` and
/// `.../{id}/chat`) are built from this base by the executor.
pub const DEFAULT_M365_COPILOT_BASE_URL: &str = "https://graph.microsoft.com";

/// Default Anthropic API version header value
pub const DEFAULT_ANTHROPIC_VERSION: &str = "2023-06-01";

/// Default Azure OpenAI API version
pub const DEFAULT_AZURE_API_VERSION: &str = "2024-02-15-preview";

/// Default timeout for health check / test connection HTTP requests (seconds)
pub const HEALTH_CHECK_TIMEOUT_SECS: u64 = 10;

/// Provider default configuration — base URL and API version prefix.
/// These MUST match the values in pipes.json `default_base_url` and `api_version_prefix`.
pub struct ProviderDefaults {
    pub base_url: &'static str,
    pub api_version_prefix: &'static str,
}

/// Look up the default base URL and API version prefix for a given provider type.
/// Returns `None` for unknown provider types.
pub fn provider_defaults(provider_type: &str) -> Option<ProviderDefaults> {
    match provider_type {
        "openai" => Some(ProviderDefaults {
            base_url: DEFAULT_OPENAI_BASE_URL,
            api_version_prefix: "/v1",
        }),
        "anthropic" => Some(ProviderDefaults {
            base_url: "https://api.anthropic.com",
            api_version_prefix: "/v1",
        }),
        "gemini" => Some(ProviderDefaults {
            base_url: DEFAULT_GEMINI_BASE_URL,
            api_version_prefix: "/v1beta",
        }),
        "bedrock" => Some(ProviderDefaults {
            base_url: "https://bedrock-mantle.us-east-1.api.aws",
            api_version_prefix: "/v1",
        }),
        "azure" => Some(ProviderDefaults {
            base_url: DEFAULT_OPENAI_BASE_URL, // Azure requires full URL; fallback only
            api_version_prefix: "",
        }),
        "cohere" => Some(ProviderDefaults {
            base_url: DEFAULT_COHERE_BASE_URL,
            api_version_prefix: "/v1",
        }),
        "mistral" => Some(ProviderDefaults {
            base_url: DEFAULT_MISTRAL_BASE_URL,
            api_version_prefix: "/v1",
        }),
        "together_ai" => Some(ProviderDefaults {
            base_url: DEFAULT_TOGETHERAI_BASE_URL,
            api_version_prefix: "/v1",
        }),
        "replicate" => Some(ProviderDefaults {
            base_url: DEFAULT_REPLICATE_BASE_URL,
            api_version_prefix: "/v1",
        }),
        "huggingface" => Some(ProviderDefaults {
            base_url: DEFAULT_HUGGINGFACE_BASE_URL,
            api_version_prefix: "",
        }),
        "ollama" => Some(ProviderDefaults {
            base_url: DEFAULT_OLLAMA_BASE_URL,
            api_version_prefix: "/v1",
        }),
        "m365_copilot" => Some(ProviderDefaults {
            base_url: DEFAULT_M365_COPILOT_BASE_URL,
            api_version_prefix: "/beta",
        }),
        _ => None,
    }
}

/// Resolve a potentially relative endpoint URL to a full URL.
///
/// If `endpoint_url` starts with '/', it's treated as a relative path and resolved
/// against the provider's `default_base_url` + `api_version_prefix` from the provider
/// defaults (which mirror the pipes.json configuration).
///
/// If `endpoint_url` is already an absolute URL (starts with http:// or https://),
/// it's returned as-is.
pub fn resolve_endpoint_url(
    provider_type: &str,
    endpoint_url: &str,
) -> String {
    if !endpoint_url.starts_with('/') {
        // Already a full URL
        return endpoint_url.to_string();
    }

    match provider_defaults(provider_type) {
        Some(defaults) => {
            let base = defaults
                .base_url
                .trim_end_matches('/');
            let prefix = defaults.api_version_prefix;
            // Avoid doubling the prefix: if the path already starts with the
            // api_version_prefix, don't add it again.
            if !prefix.is_empty() && endpoint_url.starts_with(prefix) {
                format!("{}{}", base, endpoint_url)
            } else {
                format!("{}{}{}", base, prefix, endpoint_url)
            }
        }
        None => {
            // Not a built-in provider — it may be a user-defined catalog
            // provider. Resolve the base URL from the catalog's
            // `default_base_url` so a relative endpoint still yields an absolute
            // URL (used by save-time SSRF validation). Path exactness is not
            // required here — the runtime builds the concrete provider variant.
            if let Some(base) = catalog_base_url(provider_type) {
                return format!("{}{}", base.trim_end_matches('/'), endpoint_url);
            }
            tracing::warn!(
                "Cannot resolve relative endpoint '{}' — unknown provider '{}'; using as-is",
                endpoint_url,
                provider_type
            );
            endpoint_url.to_string()
        }
    }
}

/// Look up a custom catalog provider's `default_base_url` by `provider_type`
/// (case-insensitive on `enum_value`). Returns `None` when no catalog is
/// registered or the provider is absent — callers then fall back to treating a
/// relative endpoint as unresolvable.
fn catalog_base_url(provider_type: &str) -> Option<String> {
    catalog_provider_text(&catalog_providers(), provider_type, "default_base_url")
}

/// The version segment an OpenAI-compatible client starts its path with.
const CLIENT_VERSION_PREFIX: &str = "/v1";

/// The path sent upstream for the path a caller chose, on a provider that
/// appends it to its base URL. An OpenAI-compatible client starts its path
/// with `/v1`. A catalog provider that is not a built-in type and whose API
/// sits under another `api_version_prefix` gets that prefix in its place, so
/// `/v1/chat/completions` reaches a provider with the prefix `/v3` as
/// `/v3/chat/completions`. Every other path, and every path to a built-in
/// provider type, is sent as the caller wrote it.
pub fn upstream_path(
    provider_type: &str,
    caller_path: &str,
) -> String {
    let prefix = catalog_version_prefix(&catalog_providers(), provider_type);
    path_under_prefix(prefix.as_deref(), caller_path)
}

/// `caller_path` with a leading `/`, and with `prefix` in place of its leading
/// [`CLIENT_VERSION_PREFIX`] segment when both are there.
fn path_under_prefix(
    prefix: Option<&str>,
    caller_path: &str,
) -> String {
    let path = if caller_path.starts_with('/') {
        caller_path.to_string()
    } else {
        format!("/{caller_path}")
    };
    match (prefix, path.strip_prefix(CLIENT_VERSION_PREFIX)) {
        (Some(prefix), Some(rest)) if rest.is_empty() || rest.starts_with('/') => format!("{prefix}{rest}"),
        _ => path,
    }
}

/// The merged catalog's providers, or none when no catalog is registered.
fn catalog_providers() -> std::sync::Arc<Vec<serde_json::Value>> {
    crate::llm_catalog::global_catalog()
        .map(|catalog| catalog.cached_providers())
        .unwrap_or_default()
}

/// A text field of the catalog provider whose `enum_value` is `provider_type`,
/// ignoring case. `None` when the provider is absent or the field is missing
/// or empty.
fn catalog_provider_text(
    providers: &[serde_json::Value],
    provider_type: &str,
    field: &str,
) -> Option<String> {
    providers
        .iter()
        .find(|p| {
            p.get("enum_value")
                .and_then(|v| v.as_str())
                .is_some_and(|e| e.eq_ignore_ascii_case(provider_type))
        })
        .and_then(|p| p.get(field))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// The `api_version_prefix` of a catalog provider that is not a built-in
/// type, with one leading `/` and no trailing one. `None` for a built-in type,
/// whose paths are fixed in code, for a provider that names no prefix, and for
/// a prefix [`valid_version_prefix`] refuses: the caller's path is then sent
/// as written.
fn catalog_version_prefix(
    providers: &[serde_json::Value],
    provider_type: &str,
) -> Option<String> {
    if crate::pipes::types::llm::BUILT_IN_PROVIDER_TYPES.contains(&provider_type) {
        return None;
    }
    let prefix = catalog_provider_text(providers, provider_type, "api_version_prefix")?;
    if !valid_version_prefix(&prefix) {
        return None;
    }
    let prefix = prefix.trim_matches('/');
    (!prefix.is_empty()).then(|| format!("/{prefix}"))
}

/// Whether `prefix` may be a catalog provider's `api_version_prefix`: empty,
/// or path segments of ASCII letters, digits, `.`, `-`, `_` and `~`, none of
/// them `.` or `..`. The prefix is joined into the path a provider key is sent
/// to, so a dot segment, a query, a fragment, an escape or a backslash in it
/// could move that request off the provider's base path.
pub(crate) fn valid_version_prefix(prefix: &str) -> bool {
    let segments = prefix.trim_matches('/');
    segments.is_empty()
        || segments
            .split('/')
            .all(|segment| {
                !matches!(segment, "" | "." | "..")
                    && segment
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b'~'))
            })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_endpoint_url_passes_absolute_urls_through_unchanged() {
        let url = "https://example.com/v1/messages";
        assert_eq!(resolve_endpoint_url("anthropic", url), url);
        assert_eq!(
            resolve_endpoint_url("openai", "http://localhost:11434/v1/chat/completions"),
            "http://localhost:11434/v1/chat/completions"
        );
    }

    #[test]
    fn resolve_endpoint_url_expands_relative_anthropic_messages_path() {
        // The decider fix relies on this: a candidate stored with the relative
        // path `/messages` must resolve to the absolute Anthropic endpoint so
        // the main executor can POST to it without a reqwest builder error.
        assert_eq!(resolve_endpoint_url("anthropic", "/messages"), "https://api.anthropic.com/v1/messages");
    }

    #[test]
    fn resolve_endpoint_url_expands_relative_openai_chat_completions_path() {
        assert_eq!(
            resolve_endpoint_url("openai", "/chat/completions"),
            format!("{}/v1/chat/completions", DEFAULT_OPENAI_BASE_URL)
        );
    }

    #[test]
    fn resolve_endpoint_url_does_not_double_the_version_prefix() {
        // A relative path that already carries the api_version_prefix must not
        // get it prepended twice.
        assert_eq!(resolve_endpoint_url("anthropic", "/v1/messages"), "https://api.anthropic.com/v1/messages");
        assert_eq!(
            resolve_endpoint_url("openai", "/v1/chat/completions"),
            format!("{}/v1/chat/completions", DEFAULT_OPENAI_BASE_URL)
        );
    }

    #[test]
    fn resolve_endpoint_url_returns_relative_path_unchanged_for_unknown_provider() {
        assert_eq!(resolve_endpoint_url("not-a-provider", "/messages"), "/messages");
    }

    fn catalog() -> Vec<serde_json::Value> {
        vec![
            serde_json::json!({ "enum_value": "ark", "default_base_url": "https://ark.example/api", "api_version_prefix": "/v3" }),
            serde_json::json!({ "enum_value": "paas", "api_version_prefix": "api/paas/v4/" }),
            serde_json::json!({ "enum_value": "plain", "api_version_prefix": "" }),
            serde_json::json!({ "enum_value": "slash", "api_version_prefix": "/" }),
            serde_json::json!({ "enum_value": "unset" }),
            serde_json::json!({ "enum_value": "openai", "api_version_prefix": "/v2" }),
        ]
    }

    #[test]
    fn a_catalog_providers_version_prefix_is_read_with_one_leading_slash() {
        let providers = catalog();
        assert_eq!(catalog_version_prefix(&providers, "ark").as_deref(), Some("/v3"));
        assert_eq!(catalog_version_prefix(&providers, "ARK").as_deref(), Some("/v3"));
        assert_eq!(catalog_version_prefix(&providers, "paas").as_deref(), Some("/api/paas/v4"));
    }

    #[test]
    fn a_version_prefix_is_plain_path_segments() {
        for prefix in ["", "/", "/v3", "v3", "/api/paas/v4", "api/paas/v4/", "/v1beta", "/2024-10-01", "/api_v2.1~x"] {
            assert!(valid_version_prefix(prefix), "{prefix:?} is a prefix");
        }
        for prefix in [
            "/..",
            "/../admin",
            "/v3/../admin",
            "/v3/./x",
            "/v3//x",
            "/v3?x=1",
            "/v3#x",
            "/v3%2f..",
            "/v3\\x",
            "/v3 x",
            " /v3",
            "/v3\n",
            "/v3;x",
            "/v3:x",
            "/v3@host",
            "/{version}",
            "/v\u{e9}",
        ] {
            assert!(!valid_version_prefix(prefix), "{prefix:?} is not a prefix");
        }
    }

    #[test]
    fn a_prefix_that_is_not_plain_path_segments_is_not_used() {
        let providers = vec![
            serde_json::json!({ "enum_value": "climbs", "api_version_prefix": "/../../other/v3" }),
            serde_json::json!({ "enum_value": "queries", "api_version_prefix": "/v3?x=" }),
            serde_json::json!({ "enum_value": "escapes", "api_version_prefix": "/v3/%2e%2e" }),
        ];
        for provider_type in ["climbs", "queries", "escapes"] {
            assert_eq!(catalog_version_prefix(&providers, provider_type), None, "{provider_type}");
            assert_eq!(
                path_under_prefix(catalog_version_prefix(&providers, provider_type).as_deref(), "/v1/chat/completions"),
                "/v1/chat/completions",
                "{provider_type}"
            );
        }
    }

    #[test]
    fn a_provider_without_a_version_prefix_has_none() {
        let providers = catalog();
        for provider_type in ["plain", "slash", "unset", "absent"] {
            assert_eq!(catalog_version_prefix(&providers, provider_type), None, "{provider_type}");
        }
        assert_eq!(catalog_version_prefix(&[], "ark"), None);
    }

    #[test]
    fn a_built_in_provider_type_never_takes_the_catalog_prefix() {
        let providers = catalog();
        assert_eq!(catalog_provider_text(&providers, "openai", "api_version_prefix").as_deref(), Some("/v2"));
        assert_eq!(catalog_version_prefix(&providers, "openai"), None);
    }

    #[test]
    fn the_callers_version_segment_is_replaced_by_the_providers_prefix() {
        assert_eq!(path_under_prefix(Some("/v3"), "/v1/chat/completions"), "/v3/chat/completions");
        assert_eq!(path_under_prefix(Some("/api/paas/v4"), "v1/embeddings"), "/api/paas/v4/embeddings");
        assert_eq!(path_under_prefix(Some("/v3"), "/v1"), "/v3");
        assert_eq!(path_under_prefix(Some("/v1"), "/v1/chat/completions"), "/v1/chat/completions");
    }

    #[test]
    fn a_path_without_the_client_version_segment_is_sent_as_written() {
        for path in ["/chat/completions", "/v1beta/models", "/v2/chat/completions", "/v3/chat/completions", "/v10/x"] {
            assert_eq!(path_under_prefix(Some("/v3"), path), path);
        }
    }

    #[test]
    fn a_path_is_sent_as_written_when_the_provider_has_no_prefix() {
        assert_eq!(path_under_prefix(None, "/v1/chat/completions"), "/v1/chat/completions");
        assert_eq!(path_under_prefix(None, "v1/chat/completions"), "/v1/chat/completions");
    }

    #[test]
    fn upstream_path_leaves_a_built_in_providers_path_alone() {
        assert_eq!(upstream_path("openai", "/v1/chat/completions"), "/v1/chat/completions");
        assert_eq!(upstream_path("groq", "v1/chat/completions"), "/v1/chat/completions");
    }

    #[test]
    fn a_catalog_providers_base_url_is_found_ignoring_case() {
        let providers = catalog();
        assert_eq!(
            catalog_provider_text(&providers, "Ark", "default_base_url").as_deref(),
            Some("https://ark.example/api")
        );
        assert_eq!(catalog_provider_text(&providers, "paas", "default_base_url"), None);
        assert_eq!(catalog_provider_text(&providers, "absent", "default_base_url"), None);
    }
}
