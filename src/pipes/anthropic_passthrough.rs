//! Anthropic Messages pass-through on an IDE Surface (see
//! `docs/IDE_SURFACES.md#anthropic-pass-through`).
//!
//! With an IDE Surface's `anthropic_passthrough` on, a request in the Anthropic
//! Messages dialect is dispatched to its member as the caller wrote it: the
//! body goes upstream unchanged apart from `model`, with the caller's
//! `anthropic-version` and `anthropic-beta`, and the upstream's answer comes
//! back unchanged. The dialect conversion every other request goes through
//! keeps only the fields it maps, so an Anthropic-native client would lose the
//! headers and body fields it depends on.

use axum::http::HeaderMap;
use serde_json::Value;

use crate::pipes::config::PipeConfig;
use crate::pipes::metering::Unmetered;
use crate::pipes::types::llm::{LLMProvider, OverridePolicy, ParameterOverrideConfig};
use crate::pipes::types::llm_provider_ext::LLMProviderExt;

/// The wire schema a pass-through stream is relayed in: unchanged, so neither
/// the Anthropic-to-OpenAI stream translation nor the egress re-encoding runs.
pub const PASSTHROUGH_SCHEMA: &str = "anthropic-passthrough";

/// The request headers sent upstream as the caller sent them, in place of the
/// provider's own.
pub const FORWARDED_HEADERS: [&str; 2] = ["anthropic-version", "anthropic-beta"];

/// The input size, in tokens, above which a request that opens Anthropic's
/// 1M-token context window with a `context-1m` beta is billed at the
/// long-context premium.
const LONG_CONTEXT_BETA_THRESHOLD: u64 = 200_000;

/// The Anthropic Messages endpoints a pass-through serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PassthroughEndpoint {
    /// `/v1/messages`: a model call, metered and recorded.
    Messages,
    /// `/v1/messages/count_tokens`: a free count, relayed and not recorded.
    CountTokens,
}

impl PassthroughEndpoint {
    /// The endpoint a request path ends in, or `None` for any other path. A
    /// query string (`?beta=true`) and a trailing slash are ignored.
    pub fn of_path(path: &str) -> Option<Self> {
        let path = path
            .split('?')
            .next()
            .unwrap_or_default()
            .trim_end_matches('/');
        if path.ends_with("/v1/messages/count_tokens") {
            Some(Self::CountTokens)
        } else if path.ends_with("/v1/messages") {
            Some(Self::Messages)
        } else {
            None
        }
    }

    fn path(self) -> &'static str {
        match self {
            Self::Messages => "/v1/messages",
            Self::CountTokens => "/v1/messages/count_tokens",
        }
    }
}

/// The endpoint a request to `surface` at `path` is passed through to: one
/// that [`PassthroughEndpoint::of_path`] names, on an IDE Surface with
/// pass-through on. `None` for every other request, which is converted.
pub fn endpoint_for(
    surface: &PipeConfig,
    path: &str,
) -> Option<PassthroughEndpoint> {
    match &surface.pipe_type {
        crate::pipes::PipeType::IDECatalog { config } if config.anthropic_passthrough_enabled() => {
            PassthroughEndpoint::of_path(path)
        }
        _ => None,
    }
}

/// What a pass-through request sends upstream besides its body: the endpoint
/// it names and the caller's [`FORWARDED_HEADERS`].
#[derive(Debug, Clone)]
pub struct PassthroughCall {
    pub endpoint: PassthroughEndpoint,
    pub client_headers: Vec<(String, String)>,
}

/// The [`FORWARDED_HEADERS`] the caller sent, every value of each, apart from
/// one the IDE Surface's `front_door` source auth reads its credential from:
/// that credential authenticates the caller only and never goes upstream.
pub fn client_headers(
    headers: &HeaderMap,
    front_door: Option<&crate::source_auth::SourceAuthConfig>,
) -> Vec<(String, String)> {
    FORWARDED_HEADERS
        .iter()
        .filter(|name| !front_door.is_some_and(|auth| auth.reads_header(name)))
        .flat_map(|name| {
            headers
                .get_all(*name)
                .iter()
                .filter_map(|value| value.to_str().ok())
                .map(move |value| (name.to_string(), value.to_string()))
        })
        .collect()
}

/// The caller's own Anthropic credential, for an IDE Surface that forwards it
/// (`forward_caller_credential`): the `x-api-key` header when the caller sent
/// one (an API key), else its `Authorization` header (a sign-in token), as
/// `(header name, value)`. An `x-api-key` is also copied into `Authorization`
/// before the front door runs, so the key's own header is the one forwarded.
/// An `Authorization` with no token after its scheme, as the copy of a blank
/// `x-api-key` is, is no credential.
pub fn caller_credential(headers: &HeaderMap) -> Option<(String, String)> {
    let header = |name: &str| {
        headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(str::trim)
    };
    let api_key = header("x-api-key")
        .filter(|value| !value.is_empty())
        .map(|value| ("x-api-key", value));
    let authorization = || {
        header("authorization")
            .filter(|value| {
                value
                    .split_once(' ')
                    .is_some_and(|(_, token)| !token.trim().is_empty())
            })
            .map(|value| ("authorization", value))
    };
    api_key
        .or_else(authorization)
        .map(|(name, value)| (name.to_string(), value.to_string()))
}

/// Why `config`, a member that takes pass-through, cannot be sent its
/// callers' own Anthropic credential, or `None` when it can. An upstream that
/// stores no key may not check the credential at all, so any value would make
/// its calls the caller's, billing nothing, whatever their price; only
/// Anthropic's own API, which an Anthropic provider always calls, is known to
/// check every credential.
pub fn forwarding_unsupported_reason(config: &PipeConfig) -> Option<&'static str> {
    let crate::pipes::PipeType::LLM { provider, .. } = &config.pipe_type else {
        return None;
    };
    let checks_the_credential = matches!(provider.as_ref(), LLMProvider::Anthropic { .. })
        || crate::pipes::handlers::llm_handler::LLMHandler::upstream_stores_a_key(config);
    (!checks_the_credential).then_some("its upstream stores no key and is not Anthropic's own API")
}

/// The host a member that takes pass-through sends its callers' own
/// credential to, when that is not Anthropic's own API: a compatible host the
/// operator chose, which receives every caller's credential. `None` for an
/// Anthropic provider, which always calls Anthropic's own API.
pub fn non_anthropic_credential_host(config: &PipeConfig) -> Option<String> {
    let crate::pipes::PipeType::LLM { provider, .. } = &config.pipe_type else {
        return None;
    };
    if matches!(provider.as_ref(), LLMProvider::Anthropic { .. }) {
        return None;
    }
    let url = upstream_url(provider, PassthroughEndpoint::Messages);
    Some(
        url::Url::parse(&url)
            .ok()
            .and_then(|parsed| {
                parsed
                    .host_str()
                    .map(str::to_string)
            })
            .unwrap_or_else(|| "an unreadable endpoint".to_string()),
    )
}

/// Why the IDE Surface `ide` cannot forward its callers' own Anthropic
/// credential, or `None` when it can. The credential travels in `x-api-key` or
/// `Authorization`, so the front door must authenticate the caller some other
/// way (mTLS, or an API key in another header), and must authenticate the
/// caller at all, or anyone could use the Surface with any credential. Nor may
/// it publish a sign-in bootstrap (`client_auth`): a client that follows it
/// sends its appliance sign-in token in `Authorization`, which would be
/// forwarded as the caller's own credential.
pub fn forwarding_front_door_reason(ide: &PipeConfig) -> Option<&'static str> {
    let Some(source_auth) = ide.source_auth.as_ref() else {
        return Some("it does not authenticate its callers");
    };
    if ["x-api-key", "authorization"]
        .into_iter()
        .any(|header| source_auth.reads_header(header))
    {
        return Some(
            "its caller authentication reads x-api-key or Authorization, which carry the caller's own credential",
        );
    }
    let publishes_sign_in = matches!(
        &ide.pipe_type,
        crate::pipes::PipeType::IDECatalog { config } if config.client_auth.is_some()
    );
    publishes_sign_in.then_some("it publishes a sign-in bootstrap, whose token clients send in Authorization")
}

/// Put the caller's `client` headers in place of the provider's own headers of
/// the same name. A header the caller did not send keeps the provider's value.
pub fn apply_client_headers(
    provider_headers: &mut Vec<(String, String)>,
    client: &[(String, String)],
) {
    for name in FORWARDED_HEADERS {
        if client
            .iter()
            .any(|(sent, _)| sent == name)
        {
            provider_headers.retain(|(header, _)| !header.eq_ignore_ascii_case(name));
        }
    }
    provider_headers.extend(client.iter().cloned());
}

/// Whether Agent Stream meters what a pass-through call spends beyond what
/// [`crate::pipes::metering::request_body`] checks of every model call (which
/// already refuses a server tool, an MCP toolset or code execution: any
/// `tools[]` entry with a `type` other than `custom`). A request that opens the
/// 1M-token context window with an `anthropic-beta` naming `context-1m` and is
/// estimated above 200,000 input tokens is billed at the long-context premium,
/// which the catalog price does not meter. An `inference_geo` other than
/// `global` is billed at a regional premium, and server-side `fallbacks` bill
/// a refused attempt beside the answer and the fallback model at its own
/// price, neither of which the catalog price meters. Asked only of a
/// platform-key call while a budget is in scope, as every metering check is.
pub fn metered(
    body: &Value,
    client_headers: &[(String, String)],
) -> Result<(), Unmetered> {
    let regional = body
        .get("inference_geo")
        .is_some_and(|geo| !geo.is_null() && geo.as_str() != Some("global"));
    let fallbacks = body
        .get("fallbacks")
        .is_some_and(|fallbacks| !fallbacks.is_null());
    if regional || fallbacks {
        return Err(Unmetered::PricedOption);
    }
    let long_context_beta = client_headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("anthropic-beta"))
        .flat_map(|(_, value)| value.split(','))
        .any(|beta| {
            beta.trim()
                .starts_with("context-1m")
        });
    if long_context_beta && crate::pipes::streaming::estimate_request_tokens(body) > LONG_CONTEXT_BETA_THRESHOLD {
        return Err(Unmetered::LongContext);
    }
    Ok(())
}

/// Whether `policy` would change a field of the request a pass-through sends:
/// a `temperature`, `max_tokens`, `top_p`, `frequency_penalty` or
/// `presence_penalty` the provider sets, or a reasoning effort, under
/// `gateway_wins` or `inject_if_missing`. A pass-through sends the caller's
/// body, so it could not apply them.
fn overrides_a_sent_field(
    provider: &LLMProvider,
    policy: &ParameterOverrideConfig,
) -> bool {
    let applies = |rule: &Option<OverridePolicy>| {
        matches!(rule, Some(OverridePolicy::GatewayWins | OverridePolicy::InjectIfMissing))
    };
    let parameters = [
        (&policy.temperature, "temperature"),
        (&policy.max_tokens, "max_tokens"),
        (&policy.top_p, "top_p"),
        (&policy.frequency_penalty, "frequency_penalty"),
        (&policy.presence_penalty, "presence_penalty"),
    ];
    parameters
        .into_iter()
        .any(|(rule, name)| {
            applies(rule)
                && provider
                    .get_parameter(name)
                    .is_some()
        })
        || applies(&policy.reasoning_effort)
}

/// The URL `endpoint` is served at on `provider`: the caller's path after an
/// upstream that takes one (an OpenAI-compatible base URL set to the Anthropic
/// schema), else the provider's fixed Messages endpoint, with `/count_tokens`
/// after it for a count.
pub fn upstream_url(
    provider: &LLMProvider,
    endpoint: PassthroughEndpoint,
) -> String {
    let base = provider.get_endpoint();
    let base = base.trim_end_matches('/');
    if provider.supports_path_suffix() {
        return format!("{base}{}", endpoint.path());
    }
    match endpoint {
        PassthroughEndpoint::Messages => base.to_string(),
        PassthroughEndpoint::CountTokens => format!("{base}/count_tokens"),
    }
}

/// Why `config` cannot serve a pass-through request, or `None` when it can. Its
/// upstream must take the Anthropic Messages format, and it must run no stage
/// that reads or rewrites the conversation or its answer, since the body and
/// the response are never converted to the form those stages read. It must not
/// override a request parameter the caller's body would carry (see
/// [`overrides_a_sent_field`]), nor forward the caller's front-door token: an
/// Anthropic upstream would receive a credential it does not take.
pub fn unsupported_reason(config: &PipeConfig) -> Option<&'static str> {
    let crate::pipes::PipeType::LLM { provider, .. } = &config.pipe_type else {
        return Some("it is not an LLM Surface");
    };
    if provider.api_schema() != "anthropic" {
        return Some("its upstream does not take the Anthropic Messages format");
    }
    let prompt_guard = config
        .prompt_guard
        .as_ref()
        .is_some_and(|guard| {
            guard.enabled
                && (!guard.request.is_empty()
                    || !guard.response.is_empty()
                    || !guard.llm_pii.is_empty()
                    || guard
                        .external
                        .as_ref()
                        .is_some_and(|external| external.enabled))
        });
    let stages = [
        (prompt_guard, "it runs Prompt Guard"),
        (
            config
                .judge
                .as_ref()
                .is_some_and(|judge| judge.enabled),
            "it runs a Judge",
        ),
        (
            config
                .jury
                .as_ref()
                .is_some_and(|jury| jury.enabled),
            "it runs a Jury",
        ),
        (
            config
                .decider
                .as_ref()
                .is_some_and(|decider| decider.enabled),
            "it runs a Decider",
        ),
        (
            config
                .expert_witnesses
                .iter()
                .any(|witness| witness.guardrail.enabled),
            "it runs an Expert Witness",
        ),
        (
            config
                .cache
                .as_ref()
                .is_some_and(|cache| cache.enabled),
            "it caches responses",
        ),
        (
            config
                .server_tools
                .as_ref()
                .is_some_and(|tools| tools.is_active()),
            "it runs server tools",
        ),
        (
            config
                .override_policy
                .as_ref()
                .is_some_and(|policy| overrides_a_sent_field(provider, policy)),
            "it overrides request parameters",
        ),
        (config.forward_caller_token, "it forwards the caller's sign-in token"),
    ];
    stages
        .into_iter()
        .find(|(runs, _)| *runs)
        .map(|(_, reason)| reason)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn anthropic_member() -> PipeConfig {
        let mut config = PipeConfig::new(
            "claude".to_string(),
            "Claude".to_string(),
            crate::pipes::PipeType::LLM {
                provider: Box::new(LLMProvider::Anthropic {
                    provider_type: "anthropic".to_string(),
                    model: "claude-opus-5-5".to_string(),
                    api_key_secret: Some("anthropic-key".to_string()),
                    version: None,
                    temperature: None,
                    max_tokens: None,
                    top_p: None,
                    frequency_penalty: None,
                    presence_penalty: None,
                }),
                endpoint_path: None,
            },
        );
        config.route = Some("llm/claude".to_string());
        config
    }

    #[test]
    fn endpoint_of_path_reads_the_messages_paths_only() {
        let cases = [
            ("/llm/ide/v1/messages", Some(PassthroughEndpoint::Messages)),
            ("/v1/messages?beta=true", Some(PassthroughEndpoint::Messages)),
            ("/v1/messages/", Some(PassthroughEndpoint::Messages)),
            ("/llm/ide/v1/messages/count_tokens", Some(PassthroughEndpoint::CountTokens)),
            ("/v1/messages/count_tokens?beta=true", Some(PassthroughEndpoint::CountTokens)),
            ("/v1/chat/completions", None),
            ("/v1/responses", None),
            ("/v1/messages/batches", None),
            ("", None),
        ];
        for (path, expected) in cases {
            assert_eq!(PassthroughEndpoint::of_path(path), expected, "{path}");
        }
    }

    fn ide_surface(passthrough: bool) -> PipeConfig {
        let config = serde_json::from_value(serde_json::json!({
            "members": [],
            "anthropic_passthrough": { "enabled": passthrough }
        }))
        .expect("an IDE Catalogue config");
        PipeConfig::new("ide".to_string(), "IDE".to_string(), crate::pipes::PipeType::IDECatalog { config })
    }

    #[test]
    fn only_an_ide_surface_with_pass_through_on_passes_a_messages_path_through() {
        let on = ide_surface(true);
        assert_eq!(endpoint_for(&on, "/v1/messages"), Some(PassthroughEndpoint::Messages));
        assert_eq!(
            endpoint_for(&on, "/v1/messages/count_tokens"),
            Some(PassthroughEndpoint::CountTokens),
            "a token count is passed through, and so admitted as Anthropic Messages"
        );
        assert_eq!(endpoint_for(&on, "/v1/chat/completions"), None);

        assert_eq!(endpoint_for(&ide_surface(false), "/v1/messages/count_tokens"), None);
        assert_eq!(endpoint_for(&anthropic_member(), "/v1/messages"), None, "an LLM Surface converts");
    }

    #[test]
    fn client_headers_takes_every_forwarded_value_and_nothing_else() {
        let mut headers = HeaderMap::new();
        headers.insert("anthropic-version", HeaderValue::from_static("2023-06-01"));
        headers.append("anthropic-beta", HeaderValue::from_static("a-2026-01-01"));
        headers.append("anthropic-beta", HeaderValue::from_static("b-2026-02-02"));
        headers.insert("x-api-key", HeaderValue::from_static("sk-caller"));
        headers.insert("authorization", HeaderValue::from_static("Bearer caller"));
        let sent = client_headers(&headers, None);
        assert_eq!(
            sent,
            vec![
                ("anthropic-version".to_string(), "2023-06-01".to_string()),
                ("anthropic-beta".to_string(), "a-2026-01-01".to_string()),
                ("anthropic-beta".to_string(), "b-2026-02-02".to_string()),
            ]
        );
    }

    #[test]
    fn client_headers_leave_out_the_header_the_front_door_reads() {
        let mut headers = HeaderMap::new();
        headers.insert("anthropic-version", HeaderValue::from_static("2023-06-01"));
        headers.insert("anthropic-beta", HeaderValue::from_static("ide-access-key"));
        let reads_beta = source_auth(serde_json::json!({
            "type": "api_key",
            "extraction": { "source": "http_header", "field": "Anthropic-Beta" },
            "secret_id": "caller-keys"
        }));
        let reads_its_own = source_auth(serde_json::json!({
            "type": "api_key",
            "extraction": { "source": "http_header", "field": "X-Agent-Stream-Key" },
            "secret_id": "caller-keys"
        }));

        assert_eq!(
            client_headers(&headers, Some(&reads_beta)),
            vec![("anthropic-version".to_string(), "2023-06-01".to_string())]
        );
        assert_eq!(client_headers(&headers, Some(&reads_its_own)).len(), 2);
    }

    #[test]
    fn the_callers_api_key_is_forwarded_before_its_authorization() {
        let mut headers = HeaderMap::new();
        headers.insert("authorization", HeaderValue::from_static("Bearer sk-ant-copied"));
        headers.insert("x-api-key", HeaderValue::from_static("sk-ant-own"));
        assert_eq!(caller_credential(&headers), Some(("x-api-key".to_string(), "sk-ant-own".to_string())));

        let mut headers = HeaderMap::new();
        headers.insert("authorization", HeaderValue::from_static("Bearer sign-in-token"));
        assert_eq!(
            caller_credential(&headers),
            Some(("authorization".to_string(), "Bearer sign-in-token".to_string()))
        );

        let mut headers = HeaderMap::new();
        headers.insert("x-api-key", HeaderValue::from_static("  "));
        assert_eq!(caller_credential(&headers), None, "a blank header is no credential");
        assert_eq!(caller_credential(&HeaderMap::new()), None);

        let mut headers = HeaderMap::new();
        headers.insert("x-api-key", HeaderValue::from_static(""));
        headers.insert("authorization", HeaderValue::from_static("Bearer "));
        assert_eq!(caller_credential(&headers), None, "the ingress copy of a blank key is no credential");
        let mut headers = HeaderMap::new();
        headers.insert("authorization", HeaderValue::from_static("sign-in-token"));
        assert_eq!(caller_credential(&headers), None, "an Authorization with no scheme is no credential");
    }

    #[test]
    fn forwarding_needs_an_upstream_that_checks_the_credential() {
        let without_stored_key = |mut member: PipeConfig| {
            if let crate::pipes::PipeType::LLM { provider, .. } = &mut member.pipe_type {
                match provider.as_mut() {
                    LLMProvider::Anthropic { api_key_secret, .. } | LLMProvider::Ollama { api_key_secret, .. } => {
                        *api_key_secret = None
                    }
                    _ => unreachable!("an Anthropic-format member"),
                }
            }
            member
        };
        let compatible_gateway = || {
            let mut member = anthropic_member();
            member.pipe_type = crate::pipes::PipeType::LLM {
                provider: Box::new(LLMProvider::Ollama {
                    provider_type: "ollama".to_string(),
                    model: "claude-opus-5-5".to_string(),
                    api_key_secret: Some("gateway-key".to_string()),
                    base_url: Some("https://gateway.example".to_string()),
                    api_schema: Some("anthropic".to_string()),
                    _marketplace_source: None,
                    temperature: None,
                    max_tokens: None,
                    top_p: None,
                    frequency_penalty: None,
                    presence_penalty: None,
                }),
                endpoint_path: None,
            };
            member
        };

        assert_eq!(forwarding_unsupported_reason(&anthropic_member()), None);
        assert_eq!(
            forwarding_unsupported_reason(&without_stored_key(anthropic_member())),
            None,
            "Anthropic's own API checks every credential"
        );
        assert_eq!(
            forwarding_unsupported_reason(&compatible_gateway()),
            None,
            "a gateway with a stored key checks keys"
        );
        assert_eq!(
            forwarding_unsupported_reason(&without_stored_key(compatible_gateway())),
            Some("its upstream stores no key and is not Anthropic's own API"),
            "a keyless gateway may serve any value, priced from the catalog or not"
        );
        assert_eq!(non_anthropic_credential_host(&anthropic_member()), None);
        assert_eq!(
            non_anthropic_credential_host(&compatible_gateway()).as_deref(),
            Some("gateway.example"),
            "a compatible host the operator chose is named"
        );
    }

    fn source_auth(value: serde_json::Value) -> crate::source_auth::SourceAuthConfig {
        serde_json::from_value(value).expect("a source auth config")
    }

    #[test]
    fn forwarding_needs_a_front_door_on_another_credential() {
        let api_key_in = |field: &str| {
            source_auth(serde_json::json!({
                "type": "api_key",
                "extraction": { "source": "http_header", "field": field },
                "secret_id": "caller-keys"
            }))
        };
        let jwt = source_auth(serde_json::json!({
            "type": "jwt_bearer",
            "jwt_verification_strategy_id": "entra",
            "audiences": ["api://agent-stream"]
        }));
        let mtls = source_auth(serde_json::json!({
            "type": "mtls",
            "trust": { "type": "pinned", "certificate_ids": ["laptop"] },
            "identity_binding": { "type": "fingerprint" }
        }));

        let front_door = |auth: Option<crate::source_auth::SourceAuthConfig>| {
            let mut ide = ide_surface(true);
            ide.source_auth = auth;
            ide
        };

        assert_eq!(forwarding_front_door_reason(&front_door(None)), Some("it does not authenticate its callers"));
        for (label, refused) in
            [("x-api-key", api_key_in("X-API-Key")), ("authorization", api_key_in("Authorization")), ("jwt", jwt)]
        {
            assert!(forwarding_front_door_reason(&front_door(Some(refused))).is_some(), "{label}");
        }
        for (label, accepted) in [("own header", api_key_in("X-Agent-Stream-Key")), ("mtls", mtls.clone())] {
            assert_eq!(forwarding_front_door_reason(&front_door(Some(accepted))), None, "{label}");
        }

        let mut bootstrapped = front_door(Some(mtls));
        if let crate::pipes::PipeType::IDECatalog { config } = &mut bootstrapped.pipe_type {
            config.client_auth = Some(
                serde_json::from_value(serde_json::json!({ "oauth_identifier_id": "ide-front-door" }))
                    .expect("a client auth config"),
            );
        }
        assert_eq!(
            forwarding_front_door_reason(&bootstrapped),
            Some("it publishes a sign-in bootstrap, whose token clients send in Authorization"),
            "a client that follows the bootstrap sends its sign-in token in Authorization"
        );
    }

    #[test]
    fn client_headers_replace_the_providers_own_of_the_same_name_only() {
        let mut provider = vec![
            ("x-api-key".to_string(), "stored".to_string()),
            ("Anthropic-Version".to_string(), "2023-06-01".to_string()),
        ];
        apply_client_headers(&mut provider, &[("anthropic-beta".to_string(), "b".to_string())]);
        assert!(provider.contains(&("Anthropic-Version".to_string(), "2023-06-01".to_string())));
        assert!(provider.contains(&("anthropic-beta".to_string(), "b".to_string())));

        apply_client_headers(&mut provider, &[("anthropic-version".to_string(), "2026-10-21".to_string())]);
        let versions: Vec<_> = provider
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case("anthropic-version"))
            .collect();
        assert_eq!(versions, vec![&("anthropic-version".to_string(), "2026-10-21".to_string())]);
        assert!(provider.contains(&("x-api-key".to_string(), "stored".to_string())));
    }

    #[test]
    fn upstream_url_follows_the_provider_endpoint() {
        let anthropic = anthropic_member();
        let crate::pipes::PipeType::LLM { provider, .. } = &anthropic.pipe_type else { unreachable!() };
        assert_eq!(upstream_url(provider, PassthroughEndpoint::Messages), "https://api.anthropic.com/v1/messages");
        assert_eq!(
            upstream_url(provider, PassthroughEndpoint::CountTokens),
            "https://api.anthropic.com/v1/messages/count_tokens"
        );

        let compatible = LLMProvider::Ollama {
            provider_type: "ollama".to_string(),
            model: "claude-opus-5-5".to_string(),
            api_key_secret: None,
            base_url: Some("http://gateway.internal:8080/".to_string()),
            api_schema: Some("anthropic".to_string()),
            _marketplace_source: None,
            temperature: None,
            max_tokens: None,
            top_p: None,
            frequency_penalty: None,
            presence_penalty: None,
        };
        assert_eq!(
            upstream_url(&compatible, PassthroughEndpoint::Messages),
            "http://gateway.internal:8080/v1/messages"
        );
        assert_eq!(
            upstream_url(&compatible, PassthroughEndpoint::CountTokens),
            "http://gateway.internal:8080/v1/messages/count_tokens"
        );
    }

    #[test]
    fn a_plain_anthropic_member_takes_pass_through() {
        assert_eq!(unsupported_reason(&anthropic_member()), None);
    }

    #[test]
    fn a_member_on_another_wire_format_is_refused() {
        let mut member = anthropic_member();
        member.pipe_type = crate::pipes::PipeType::LLM {
            provider: Box::new(LLMProvider::OpenAI {
                provider_type: "openai".to_string(),
                model: "gpt-5".to_string(),
                api_key_secret: None,
                organization_id: None,
                base_url: None,
                temperature: None,
                max_tokens: None,
                top_p: None,
                frequency_penalty: None,
                presence_penalty: None,
            }),
            endpoint_path: None,
        };
        assert_eq!(unsupported_reason(&member), Some("its upstream does not take the Anthropic Messages format"));
    }

    fn judge(enabled: bool) -> crate::pipes::judge_jury::JudgeConfig {
        serde_json::from_value(serde_json::json!({
            "enabled": enabled,
            "llm": { "provider_type": "openai", "model": "gpt-5-mini", "endpoint_url": "https://example.test/v1" }
        }))
        .expect("a Judge config")
    }

    fn prompt_guard(request_rules: usize) -> crate::pipes::prompt_guard::PromptGuardConfig {
        let request: Vec<_> = (0..request_rules)
            .map(|_| serde_json::json!({ "regex": { "rules": [] } }))
            .collect();
        serde_json::from_value(serde_json::json!({ "request": request })).expect("a Prompt Guard config")
    }

    #[test]
    fn a_member_running_a_conversation_stage_is_refused() {
        let with = |edit: fn(&mut PipeConfig)| {
            let mut member = anthropic_member();
            edit(&mut member);
            unsupported_reason(&member)
        };
        assert_eq!(with(|m| m.judge = Some(judge(true))), Some("it runs a Judge"));
        assert_eq!(
            with(|m| {
                m.cache = Some(crate::pipes::config::CacheConfig {
                    enabled: true,
                    ..Default::default()
                })
            }),
            Some("it caches responses")
        );
        assert_eq!(with(|m| m.forward_caller_token = true), Some("it forwards the caller's sign-in token"));
        assert_eq!(with(|m| m.prompt_guard = Some(prompt_guard(1))), Some("it runs Prompt Guard"));
    }

    #[test]
    fn a_member_whose_override_policy_would_change_the_body_is_refused() {
        let with = |max_tokens: Option<u32>, policy: ParameterOverrideConfig| {
            let mut member = anthropic_member();
            if let crate::pipes::PipeType::LLM { provider, .. } = &mut member.pipe_type
                && let LLMProvider::Anthropic { max_tokens: configured, .. } = provider.as_mut()
            {
                *configured = max_tokens;
            }
            member.override_policy = Some(policy);
            unsupported_reason(&member)
        };
        let capped = |rule| ParameterOverrideConfig {
            max_tokens: Some(rule),
            ..Default::default()
        };
        for rule in [OverridePolicy::GatewayWins, OverridePolicy::InjectIfMissing] {
            assert_eq!(with(Some(4096), capped(rule.clone())), Some("it overrides request parameters"), "{rule:?}");
        }
        assert_eq!(with(Some(4096), capped(OverridePolicy::ClientWins)), None, "the caller's value wins anyway");
        assert_eq!(with(None, capped(OverridePolicy::GatewayWins)), None, "no value of the Surface's own to set");
        assert_eq!(with(None, ParameterOverrideConfig::default()), None);
        let effort = ParameterOverrideConfig {
            reasoning_effort: Some(OverridePolicy::GatewayWins),
            reasoning_effort_value: Some("high".to_string()),
            ..Default::default()
        };
        assert_eq!(with(None, effort), Some("it overrides request parameters"), "a reasoning effort");
    }

    #[test]
    fn a_long_context_beta_is_metered_only_below_its_premium_threshold() {
        let beta = |value: &str| vec![("anthropic-beta".to_string(), value.to_string())];
        let long = serde_json::json!({ "messages": [{ "role": "user", "content": "word ".repeat(250_000) }] });
        let short = serde_json::json!({ "messages": [{ "role": "user", "content": "hello" }] });

        assert_eq!(metered(&long, &beta("context-1m-2025-08-07")), Err(Unmetered::LongContext));
        assert_eq!(
            metered(&long, &beta("interleaved-thinking-2025-05-14, context-1m-2025-08-07")),
            Err(Unmetered::LongContext),
            "a beta among several"
        );
        assert_eq!(metered(&short, &beta("context-1m-2025-08-07")), Ok(()), "below the premium threshold");
        assert_eq!(metered(&long, &beta("interleaved-thinking-2025-05-14")), Ok(()), "no long-context beta");
        assert_eq!(metered(&long, &[]), Ok(()));
    }

    #[test]
    fn a_regional_inference_geo_or_server_side_fallbacks_are_not_metered() {
        let with = |extra: serde_json::Value| {
            let mut body = serde_json::json!({ "messages": [{ "role": "user", "content": "hello" }] });
            body.as_object_mut()
                .unwrap()
                .extend(
                    extra
                        .as_object()
                        .unwrap()
                        .clone(),
                );
            metered(&body, &[])
        };
        assert_eq!(with(serde_json::json!({ "inference_geo": "us" })), Err(Unmetered::PricedOption));
        assert_eq!(
            with(serde_json::json!({ "inference_geo": { "region": "us" } })),
            Err(Unmetered::PricedOption),
            "any value other than global"
        );
        assert_eq!(with(serde_json::json!({ "fallbacks": "default" })), Err(Unmetered::PricedOption));
        assert_eq!(
            with(serde_json::json!({ "fallbacks": [{ "model": "claude-opus-4-8" }] })),
            Err(Unmetered::PricedOption)
        );
        assert_eq!(with(serde_json::json!({ "inference_geo": "global" })), Ok(()));
        assert_eq!(with(serde_json::json!({ "inference_geo": null, "fallbacks": null })), Ok(()));
        assert_eq!(with(serde_json::json!({})), Ok(()));
    }

    #[test]
    fn a_stage_that_is_off_or_empty_does_not_refuse() {
        let mut member = anthropic_member();
        member.prompt_guard = Some(prompt_guard(0));
        member.judge = Some(judge(false));
        member.cache = Some(crate::pipes::config::CacheConfig {
            enabled: false,
            ..Default::default()
        });
        assert_eq!(unsupported_reason(&member), None);
    }
}
