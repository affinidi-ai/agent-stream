//! Per-request context shared by every record a request produces: the trace id
//! (continuing the request's `traceparent` or Agent Gateway's
//! `X-Gateway-Trace-Id`), the caller, the member and teams the team gate
//! resolved, and the tenant that owns the surface.
//!
//! The pipe handler runs each request inside [`scope`] and fills the context in
//! as the request resolves. Governance capture, policy-decision audit and pipe
//! events read it with [`current`]. Work that outlives the handler's task, such
//! as a streamed response's completion, takes a [`current`] snapshot and
//! re-enters it with [`sync_scope`].

use std::cell::RefCell;
use std::future::Future;

use crate::governance::{CallerKey, UsageAttribution};
use crate::observability::trace_context::{self, TraceSource};
use crate::observability::warn_throttle::WarnThrottle;
use crate::source_auth::AuthenticatedIdentity;

tokio::task_local! {
    static REQUEST_CONTEXT: RefCell<RequestContext>;
    static REQUEST_TRACE: RequestTrace;
}

/// The trace the HTTP tracing middleware read from a request's headers, once
/// for the exported span and the records alike, and the id of the
/// `http.request` span it started, when OpenTelemetry tracing is on.
#[derive(Debug, Clone)]
pub struct RequestTrace {
    pub inbound: trace_context::InboundTrace,
    pub span_id: Option<String>,
}

/// Run `future` as the request whose trace is `trace`:
/// [`RequestContext::for_request`] inside it takes the trace from here
/// instead of reading the headers again.
pub async fn with_request_trace<F: Future>(
    trace: RequestTrace,
    future: F,
) -> F::Output {
    REQUEST_TRACE
        .scope(trace, future)
        .await
}

/// Rate limit for the warning that a request's trace headers disagree, which
/// any caller can trigger.
static DISAGREEMENT_WARNINGS: WarnThrottle = WarnThrottle::new();

#[derive(Debug, Clone, Default)]
pub struct RequestContext {
    pub trace_id: String,
    /// The id of this request's own span: the exported `http.request` span's
    /// when OpenTelemetry tracing is on, otherwise minted here. 16 lowercase
    /// hexadecimal digits, not all zero. Empty outside a request.
    pub span_id: String,
    /// The span the request named as its parent, in a valid `traceparent`.
    pub parent_span_id: Option<String>,
    /// Whether the trace id came from a request header or was minted here.
    pub trace_source: TraceSource,
    /// The authenticated caller's principal.
    pub identity: Option<CallerKey>,
    /// Keyed hash of the authenticated caller under the secret shared with
    /// Agent Gateway; absent when no secret is configured.
    pub principal_key: Option<String>,
    /// The identifier the surface's team attribution matches members by, so a
    /// record written before the team gate runs still names the member.
    pub member_identifier: Option<String>,
    /// Whether the member was named from a verified source (a JWT claim, an
    /// mTLS certificate field, an API key's name, or auto-provisioning from
    /// the authenticated identity) rather than a request header or body field.
    /// Set from the caller identity sources before the team gate, and from
    /// the gate's result after it.
    pub member_verified: Option<bool>,
    pub usage: UsageAttribution,
}

impl RequestContext {
    /// A context for an inbound request, continuing the trace its
    /// `traceparent` or `X-Gateway-Trace-Id` names. The headers arrive before
    /// authentication: a value is used only when it is valid, so a caller
    /// cannot inject arbitrary text into every record.
    pub fn for_request(headers: &axum::http::HeaderMap) -> Self {
        Self::warning_through(headers, &DISAGREEMENT_WARNINGS)
    }

    /// [`Self::for_request`], rate-limiting the disagreement warning with
    /// `warnings`.
    fn warning_through(
        headers: &axum::http::HeaderMap,
        warnings: &WarnThrottle,
    ) -> Self {
        let (trace, exported_span_id) = REQUEST_TRACE
            .try_with(|traced| (traced.inbound.clone(), traced.span_id.clone()))
            .unwrap_or_else(|_| (trace_context::inbound_trace(headers), None));
        if let Some(disagreement) = &trace.disagreement
            && let Some(requests) = warnings.record()
        {
            tracing::warn!(
                traceparent_trace_id = %disagreement.traceparent_trace_id,
                gateway_trace_id = %disagreement.gateway_trace_id,
                requests,
                "traceparent and X-Gateway-Trace-Id name different traces; continuing X-Gateway-Trace-Id"
            );
        }
        let parent_sampled = trace
            .continued_flags
            .map(trace_context::is_sampled);
        let ctx = Self {
            trace_id: trace.trace_id,
            span_id: exported_span_id.unwrap_or_else(trace_context::mint_span_id),
            parent_span_id: trace.parent_span_id,
            trace_source: trace.source,
            ..Default::default()
        };
        tracing::debug!(
            trace_id = %ctx.trace_id,
            span_id = %ctx.span_id,
            parent_span_id = ctx.parent_span_id.as_deref(),
            trace_source = ctx.trace_source.as_str(),
            parent_sampled,
            "request trace context"
        );
        ctx
    }

    pub fn set_identity(
        &mut self,
        identity: Option<&AuthenticatedIdentity>,
    ) {
        self.identity = identity.map(CallerKey::from_identity);
        self.principal_key = identity.and_then(crate::identity::identity_hash::compute_principal_key);
    }

    /// The canonical caller. Before the team gate has run, the member is looked
    /// up by the caller's identifier, as the gate would.
    pub async fn caller(&self) -> Option<CallerKey> {
        let member_id = match &self.usage.member_id {
            Some(id) => Some(id.clone()),
            None => self.lookup_member().await,
        };
        CallerKey::resolve(member_id.as_deref(), self.identity.as_ref())
    }

    /// Whether `caller` was named from a verified source: a member as
    /// `member_verified` says, unknown counting as a claim; an authenticated
    /// principal always, since it is a JWT subject, an API key's name or an
    /// mTLS certificate's principal.
    pub fn is_verified(
        &self,
        caller: &CallerKey,
    ) -> bool {
        match caller.kind {
            crate::governance::CallerIdentityKind::Member => self.member_verified == Some(true),
            crate::governance::CallerIdentityKind::Subject
            | crate::governance::CallerIdentityKind::ApiKey
            | crate::governance::CallerIdentityKind::Mtls => true,
        }
    }

    async fn lookup_member(&self) -> Option<String> {
        let identifier = self
            .member_identifier
            .as_deref()?;
        crate::members::store::global_member_store()?
            .find_for_gate(identifier)
            .await
            .map(|member| member.id)
    }
}

/// Run `fut` with `ctx` as its request context. Policy decisions made inside
/// it carry the context's trace id.
pub async fn scope<F: Future>(
    ctx: RequestContext,
    fut: F,
) -> F::Output {
    let trace_id = ctx.trace_id.clone();
    crate::observability::policy_audit::REQUEST_TRACE_ID
        .scope(trace_id, REQUEST_CONTEXT.scope(RefCell::new(ctx), fut))
        .await
}

/// Run `f` with `ctx` as its request context.
pub fn sync_scope<R>(
    ctx: RequestContext,
    f: impl FnOnce() -> R,
) -> R {
    let trace_id = ctx.trace_id.clone();
    crate::observability::policy_audit::REQUEST_TRACE_ID
        .sync_scope(trace_id, || REQUEST_CONTEXT.sync_scope(RefCell::new(ctx), f))
}

/// Run `f` attributing the policy decisions and audit records it writes to
/// `tenant_id`, for a path that has no request context of its own. A tenant the
/// current request context already carries wins, and an absent `tenant_id`
/// leaves the context untouched.
pub fn with_tenant<R>(
    tenant_id: Option<&str>,
    f: impl FnOnce() -> R,
) -> R {
    let Some(tenant_id) = tenant_id else {
        return f();
    };
    let mut ctx = current().unwrap_or_default();
    if ctx.usage.tenant_id.is_none() {
        ctx.usage.tenant_id = Some(tenant_id.to_string());
    }
    sync_scope(ctx, f)
}

/// A snapshot of the current request context, outside a request `None`.
pub fn current() -> Option<RequestContext> {
    REQUEST_CONTEXT
        .try_with(|ctx| ctx.borrow().clone())
        .ok()
}

/// The current request's trace id.
pub fn trace_id() -> Option<String> {
    REQUEST_CONTEXT
        .try_with(|ctx| ctx.borrow().trace_id.clone())
        .ok()
        .filter(|id| !id.is_empty())
}

/// The span a record of a request belongs to, beside its trace id: the
/// request's own span, the span it named as its parent, and where its trace id
/// came from. Every field is absent outside a request's span.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RequestSpan {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub span_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_span_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_source: Option<TraceSource>,
}

impl RequestSpan {
    /// The current request's span; empty outside a request or in a context
    /// that has no span of its own.
    pub fn current() -> Self {
        current()
            .map(|ctx| Self::of(&ctx))
            .unwrap_or_default()
    }

    /// The current request's span for a record under `trace_id`: empty unless
    /// `trace_id` is the current request's.
    pub fn current_for(trace_id: Option<&str>) -> Self {
        current()
            .map(|ctx| Self::of_trace(&ctx, trace_id))
            .unwrap_or_default()
    }

    /// The span of `request` for a record under `trace_id`: empty unless
    /// `trace_id` is the request's, so a record of another trace never claims
    /// a span of this request.
    pub fn of_trace(
        request: &RequestContext,
        trace_id: Option<&str>,
    ) -> Self {
        if trace_id == Some(request.trace_id.as_str()) {
            Self::of(request)
        } else {
            Self::default()
        }
    }

    /// The span of `request`; empty when it has no span of its own.
    pub fn of(request: &RequestContext) -> Self {
        if request.span_id.is_empty() {
            return Self::default();
        }
        Self {
            span_id: Some(request.span_id.clone()),
            parent_span_id: request.parent_span_id.clone(),
            trace_source: Some(request.trace_source),
        }
    }
}

/// The current request's trace id, or a new trace id in the written form for
/// work that runs outside a request.
pub fn trace_id_or_mint() -> String {
    trace_id().unwrap_or_else(trace_context::mint_trace_id)
}

/// The member, teams and tenant the current request is attributed to; empty
/// outside a request.
pub fn usage_attribution() -> UsageAttribution {
    REQUEST_CONTEXT
        .try_with(|ctx| ctx.borrow().usage.clone())
        .unwrap_or_default()
}

/// Update the current request context; a no-op outside a request.
pub fn update(f: impl FnOnce(&mut RequestContext)) {
    let _ = REQUEST_CONTEXT.try_with(|ctx| f(&mut ctx.borrow_mut()));
}

#[cfg(test)]
mod tests {
    #[test]
    fn with_tenant_attributes_work_without_a_request_context() {
        assert_eq!(with_tenant(Some("acme"), || usage_attribution().tenant_id), Some("acme".to_string()));
        assert_eq!(with_tenant(None, || usage_attribution().tenant_id), None);
        assert!(current().is_none());
    }

    #[test]
    fn with_tenant_keeps_the_tenant_a_request_already_carries() {
        let mut ctx = RequestContext::default();
        ctx.usage.tenant_id = Some("owner".to_string());
        let seen = sync_scope(ctx, || with_tenant(Some("other"), || usage_attribution().tenant_id));
        assert_eq!(seen, Some("owner".to_string()));
    }

    use super::*;
    use crate::observability::trace_context::tests::is_written_trace_id;
    use axum::http::{HeaderMap, HeaderValue};

    const TRACE_ID: &str = "4bf92f3577b34da6a3ce929d0e0e4736";

    fn request_with_gateway_trace_id(value: &[u8]) -> RequestContext {
        let mut headers = HeaderMap::new();
        headers.insert("X-Gateway-Trace-Id", HeaderValue::from_bytes(value).unwrap());
        RequestContext::for_request(&headers)
    }

    #[test]
    fn a_hyphenated_trace_id_is_rewritten_as_32_hex() {
        assert_eq!(request_with_gateway_trace_id(b"4bf92f35-77b3-4da6-a3ce-929d0e0e4736").trace_id, TRACE_ID);
        assert_eq!(request_with_gateway_trace_id(TRACE_ID.as_bytes()).trace_id, TRACE_ID);
    }

    #[test]
    fn an_upper_case_trace_id_is_lowercased() {
        assert_eq!(request_with_gateway_trace_id(b"4BF92F3577B34DA6A3CE929D0E0E4736").trace_id, TRACE_ID);
        assert_eq!(request_with_gateway_trace_id(b"4BF92F35-77B3-4DA6-A3CE-929D0E0E4736").trace_id, TRACE_ID);
    }

    #[test]
    fn braced_urn_and_all_zero_trace_ids_are_absent() {
        let invalid: [&[u8]; 8] = [
            b"{4bf92f35-77b3-4da6-a3ce-929d0e0e4736}",
            b"urn:uuid:4bf92f35-77b3-4da6-a3ce-929d0e0e4736",
            b"00000000000000000000000000000000",
            b"00000000-0000-0000-0000-000000000000",
            b" 4bf92f3577b34da6a3ce929d0e0e4736 ",
            b"4bf92f3577b34da6a3ce929d0e0e4736\xff",
            b"not-a-trace-id",
            b"",
        ];
        for value in invalid {
            let minted = request_with_gateway_trace_id(value).trace_id;
            assert!(is_written_trace_id(&minted), "{value:?} gave {minted}");
            assert_ne!(minted, TRACE_ID, "{value:?} is not continued");
        }
    }

    #[test]
    fn a_minted_trace_id_is_32_lowercase_hex() {
        let a = RequestContext::for_request(&HeaderMap::new());
        let b = RequestContext::for_request(&HeaderMap::new()).trace_id;
        assert!(is_written_trace_id(&a.trace_id), "{}", a.trace_id);
        assert!(is_written_trace_id(&b), "{b}");
        assert_ne!(a.trace_id, b);
        assert_eq!(a.trace_source, TraceSource::Minted);
        assert_eq!(a.parent_span_id, None);
    }

    const PARENT_SPAN_ID: &str = "00f067aa0ba902b7";

    /// A context for a request with `headers`, with a throttle of its own, so
    /// a test's disagreement warning never depends on another test.
    fn request_with(headers: &[(&'static str, &str)]) -> RequestContext {
        request_warning_through(headers, &WarnThrottle::new())
    }

    fn request_warning_through(
        headers: &[(&'static str, &str)],
        warnings: &WarnThrottle,
    ) -> RequestContext {
        let mut map = HeaderMap::new();
        for (name, value) in headers {
            map.append(*name, HeaderValue::from_str(value).unwrap());
        }
        RequestContext::warning_through(&map, warnings)
    }

    const OTHER_TRACE_ID: &str = "0af7651916cd43dd8448eb211c80319c";
    const TRACEPARENT: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

    #[test]
    fn a_repeated_traceparent_is_treated_as_absent() {
        let other_traceparent = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01";
        for repeated in [[TRACEPARENT, TRACEPARENT], [TRACEPARENT, other_traceparent]] {
            let alone = request_with(&[("traceparent", repeated[0]), ("traceparent", repeated[1])]);
            assert_eq!(alone.trace_source, TraceSource::Minted, "{repeated:?}");
            assert_eq!(alone.parent_span_id, None, "{repeated:?}");
            assert!(is_written_trace_id(&alone.trace_id), "{repeated:?}");
            assert!(![TRACE_ID, OTHER_TRACE_ID].contains(&alone.trace_id.as_str()), "{repeated:?}");

            let with_gateway = request_with(&[
                ("traceparent", repeated[0]),
                ("traceparent", repeated[1]),
                ("x-gateway-trace-id", TRACE_ID),
            ]);
            assert_eq!(with_gateway.trace_id, TRACE_ID, "{repeated:?}");
            assert_eq!(with_gateway.parent_span_id, None, "{repeated:?}");
            assert_eq!(with_gateway.trace_source, TraceSource::Header, "{repeated:?}");
        }

        let single = request_with(&[("traceparent", TRACEPARENT)]);
        assert_eq!(single.trace_id, TRACE_ID, "one traceparent is still continued");
        assert_eq!(
            single
                .parent_span_id
                .as_deref(),
            Some(PARENT_SPAN_ID)
        );
    }

    #[test]
    fn a_repeated_gateway_trace_id_is_treated_as_absent() {
        for repeated in [[TRACE_ID, TRACE_ID], [OTHER_TRACE_ID, TRACE_ID]] {
            let alone = request_with(&[("x-gateway-trace-id", repeated[0]), ("x-gateway-trace-id", repeated[1])]);
            assert_eq!(alone.trace_source, TraceSource::Minted, "{repeated:?}");
            assert!(is_written_trace_id(&alone.trace_id), "{repeated:?}");
            assert!(![TRACE_ID, OTHER_TRACE_ID].contains(&alone.trace_id.as_str()), "{repeated:?}");

            let with_traceparent = request_with(&[
                ("x-gateway-trace-id", repeated[0]),
                ("x-gateway-trace-id", repeated[1]),
                ("traceparent", TRACEPARENT),
            ]);
            assert_eq!(with_traceparent.trace_id, TRACE_ID, "{repeated:?}");
            assert_eq!(
                with_traceparent
                    .parent_span_id
                    .as_deref(),
                Some(PARENT_SPAN_ID),
                "{repeated:?}"
            );
            assert_eq!(with_traceparent.trace_source, TraceSource::Header, "{repeated:?}");
        }

        let single = request_with(&[("x-gateway-trace-id", OTHER_TRACE_ID)]);
        assert_eq!(single.trace_id, OTHER_TRACE_ID, "one X-Gateway-Trace-Id is still continued");
    }

    #[tokio::test]
    async fn a_repeated_header_never_reaches_a_record_or_a_log() {
        let repeated_trace_id = "5ce0e9a56015fec5aadfa328ae398115";
        let repeated_span_id = "53995c3f42cd8ad8";
        let repeated_traceparent = format!("00-{repeated_trace_id}-{repeated_span_id}-01");
        let (logs, contexts) = crate::observability::log_capture::capture_logs(async {
            [
                request_with(&[
                    ("traceparent", repeated_traceparent.as_str()),
                    ("traceparent", repeated_traceparent.as_str()),
                    ("x-gateway-trace-id", TRACE_ID),
                ]),
                request_with(&[("x-gateway-trace-id", repeated_trace_id), ("x-gateway-trace-id", repeated_trace_id)]),
            ]
        })
        .await;

        assert!(warnings(&logs).is_empty(), "a repeated header raises no disagreement: {logs}");
        assert_eq!(contexts[0].trace_id, TRACE_ID);
        for raw in [repeated_trace_id, repeated_span_id] {
            assert!(!logs.contains(raw), "{raw} is not logged: {logs}");
            for ctx in &contexts {
                assert!(!format!("{ctx:?}").contains(raw), "{raw} is not kept: {ctx:?}");
            }
        }
    }

    #[test]
    fn a_gateway_trace_id_is_a_header_trace_without_a_parent() {
        let ctx = request_with_gateway_trace_id(TRACE_ID.as_bytes());
        assert_eq!(ctx.trace_source, TraceSource::Header);
        assert_eq!(ctx.parent_span_id, None);
    }

    #[test]
    fn a_valid_traceparent_names_the_parent_span() {
        let ctx = request_with(&[("traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")]);
        assert_eq!(ctx.trace_id, TRACE_ID);
        assert_eq!(ctx.parent_span_id.as_deref(), Some(PARENT_SPAN_ID));
        assert_eq!(ctx.trace_source, TraceSource::Header);

        let higher_version = request_with(&[(
            "traceparent",
            "cc-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-what-the-future-will-be-like",
        )]);
        assert_eq!(higher_version.trace_id, TRACE_ID);
        assert_eq!(
            higher_version
                .parent_span_id
                .as_deref(),
            Some(PARENT_SPAN_ID)
        );
        assert!(!format!("{higher_version:?}").contains("future"), "nothing after the flags is kept");

        let same_trace = request_with(&[
            ("traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00"),
            ("x-gateway-trace-id", "4BF92F35-77B3-4DA6-A3CE-929D0E0E4736"),
        ]);
        assert_eq!(same_trace.trace_id, TRACE_ID);
        assert_eq!(
            same_trace
                .parent_span_id
                .as_deref(),
            Some(PARENT_SPAN_ID)
        );
    }

    #[test]
    fn each_request_context_has_its_own_non_zero_span_id() {
        let minted = RequestContext::for_request(&HeaderMap::new());
        let continued = request_with(&[("traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")]);
        let same_request_again =
            request_with(&[("traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")]);
        for ctx in [&minted, &continued, &same_request_again] {
            assert_eq!(trace_context::valid_span_id(&ctx.span_id), Some(ctx.span_id.as_str()), "{:?}", ctx.span_id);
        }
        assert_ne!(minted.span_id, continued.span_id);
        assert_ne!(continued.span_id, same_request_again.span_id, "a span id is minted per request");
        assert_ne!(continued.span_id, PARENT_SPAN_ID, "the request's span is not its parent's");
        assert_eq!(
            continued
                .parent_span_id
                .as_deref(),
            Some(PARENT_SPAN_ID)
        );
        assert_eq!(RequestContext::default().span_id, "", "there is no span outside a request");
    }

    fn warnings(logs: &str) -> Vec<&str> {
        logs.lines()
            .filter(|line| line.contains(" WARN "))
            .collect()
    }

    #[tokio::test]
    async fn the_gateway_trace_header_wins_when_the_headers_disagree() {
        let other_trace = "0af7651916cd43dd8448eb211c80319c";
        let (logs, ctx) = crate::observability::log_capture::capture_logs(async {
            request_with(&[
                ("traceparent", "cc-0af7651916cd43dd8448eb211c80319c-00f067aa0ba902b7-01-private-suffix"),
                ("x-gateway-trace-id", "4BF92F35-77B3-4DA6-A3CE-929D0E0E4736"),
            ])
        })
        .await;

        assert_eq!(ctx.trace_id, TRACE_ID);
        assert_eq!(ctx.parent_span_id, None, "a span of another trace is not this request's parent");
        assert_eq!(ctx.trace_source, TraceSource::Header);

        let warnings = warnings(&logs);
        assert_eq!(warnings.len(), 1, "{logs}");
        assert!(warnings[0].contains(TRACE_ID), "{logs}");
        assert!(warnings[0].contains(other_trace), "{logs}");
        for raw in ["private-suffix", "4BF92F35", "4bf92f35-77b3", "cc-0af7", PARENT_SPAN_ID] {
            assert!(!logs.contains(raw), "{raw:?} is not logged: {logs}");
        }
    }

    #[tokio::test]
    async fn the_disagreement_warning_is_rate_limited() {
        let disagreeing = [
            ("traceparent", "00-0af7651916cd43dd8448eb211c80319c-00f067aa0ba902b7-01"),
            ("x-gateway-trace-id", TRACE_ID),
        ];
        let throttle = WarnThrottle::new();
        let (logs, contexts) = crate::observability::log_capture::capture_logs(async {
            let in_one_interval = [
                request_warning_through(&disagreeing, &throttle),
                request_warning_through(&disagreeing, &throttle),
                request_warning_through(&disagreeing, &throttle),
            ];
            throttle.expire();
            let in_the_next = request_warning_through(&disagreeing, &throttle);
            (in_one_interval, in_the_next)
        })
        .await;

        let logged = warnings(&logs);
        assert_eq!(logged.len(), 2, "one warning in each interval: {logs}");
        assert!(logged[0].contains("requests=1"), "{logs}");
        assert!(logged[1].contains("requests=3"), "the next warning counts the two held back and its own: {logs}");
        for warning in &logged {
            assert!(warning.contains(TRACE_ID) && warning.contains(OTHER_TRACE_ID), "{logs}");
        }
        for ctx in contexts
            .0
            .iter()
            .chain([&contexts.1])
        {
            assert_eq!(ctx.trace_id, TRACE_ID, "the limit changes only the log");
            assert_eq!(ctx.parent_span_id, None);
        }
    }

    #[tokio::test]
    async fn headers_that_agree_or_are_invalid_raise_no_warning() {
        let (logs, contexts) = crate::observability::log_capture::capture_logs(async {
            [
                request_with(&[
                    ("traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
                    ("x-gateway-trace-id", "4bf92f35-77b3-4da6-a3ce-929d0e0e4736"),
                ]),
                request_with(&[
                    ("traceparent", "ff-0af7651916cd43dd8448eb211c80319c-00f067aa0ba902b7-01"),
                    ("x-gateway-trace-id", TRACE_ID),
                ]),
                request_with(&[
                    ("traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
                    ("x-gateway-trace-id", "{0af76519-16cd-43dd-8448-eb211c80319c}"),
                ]),
            ]
        })
        .await;

        assert!(warnings(&logs).is_empty(), "{logs}");
        assert!(!logs.contains("0af76519"), "an invalid header is not logged: {logs}");
        for ctx in &contexts {
            assert_eq!(ctx.trace_id, TRACE_ID);
        }
        assert_eq!(
            contexts[0]
                .parent_span_id
                .as_deref(),
            Some(PARENT_SPAN_ID)
        );
        assert_eq!(contexts[1].parent_span_id, None);
        assert_eq!(
            contexts[2]
                .parent_span_id
                .as_deref(),
            Some(PARENT_SPAN_ID)
        );
    }

    #[test]
    fn an_invalid_traceparent_is_ignored() {
        let invalid = [
            "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            "00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-extra",
            "00-4bf92f3577b34da6a3ce929d0e0e4736",
            "",
        ];
        for value in invalid {
            let alone = request_with(&[("traceparent", value)]);
            assert!(is_written_trace_id(&alone.trace_id), "{value:?}");
            assert_ne!(alone.trace_id, TRACE_ID, "{value:?} is not continued");
            assert_eq!(alone.parent_span_id, None, "{value:?}");
            assert_eq!(alone.trace_source, TraceSource::Minted, "{value:?}");
            assert!(!format!("{alone:?}").contains(PARENT_SPAN_ID), "no part of {value:?} is kept");

            let other_trace = "0af7651916cd43dd8448eb211c80319c";
            let with_gateway = request_with(&[("traceparent", value), ("x-gateway-trace-id", other_trace)]);
            assert_eq!(with_gateway.trace_id, other_trace, "{value:?}");
            assert_eq!(with_gateway.parent_span_id, None, "{value:?}");
            assert_eq!(with_gateway.trace_source, TraceSource::Header, "{value:?}");
        }
    }

    #[tokio::test]
    async fn the_context_is_visible_and_updatable_inside_its_scope_only() {
        assert!(current().is_none());
        update(|ctx| ctx.trace_id = "ignored".to_string());

        let ctx = RequestContext {
            trace_id: "trace-1".to_string(),
            ..Default::default()
        };
        let seen = scope(ctx, async {
            update(|ctx| ctx.usage.tenant_id = Some("acme".to_string()));
            let policy_trace = crate::observability::policy_audit::current_span_trace_id();
            (current().unwrap(), trace_id(), policy_trace)
        })
        .await;
        assert_eq!(
            seen.0
                .usage
                .tenant_id
                .as_deref(),
            Some("acme")
        );
        assert_eq!(seen.1.as_deref(), Some("trace-1"));
        assert_eq!(seen.2.as_deref(), Some("trace-1"), "policy decisions share the request trace id");
        assert!(current().is_none());
    }

    #[test]
    fn work_outside_a_request_mints_a_trace_id_and_work_inside_takes_the_requests() {
        let outside = trace_id_or_mint();
        let again = trace_id_or_mint();
        assert!(is_written_trace_id(&outside), "{outside}");
        assert_ne!(outside, again, "each piece of work outside a request starts its own trace");

        let request = RequestContext {
            trace_id: TRACE_ID.to_string(),
            ..Default::default()
        };
        assert_eq!(sync_scope(request, trace_id_or_mint), TRACE_ID);

        let without_trace = sync_scope(RequestContext::default(), trace_id_or_mint);
        assert!(is_written_trace_id(&without_trace), "a context without a trace id mints one: {without_trace}");
    }

    #[test]
    fn sync_scope_re_enters_a_snapshot() {
        let ctx = RequestContext {
            trace_id: "trace-2".to_string(),
            ..Default::default()
        };
        assert_eq!(sync_scope(ctx, trace_id).as_deref(), Some("trace-2"));
        assert!(trace_id().is_none());
    }

    fn context_with_member(member_verified: Option<bool>) -> RequestContext {
        let mut ctx = RequestContext::default();
        ctx.set_identity(Some(&AuthenticatedIdentity::ApiKey { key_name: "bot".to_string() }));
        ctx.usage.member_id = Some("m-1".to_string());
        ctx.member_verified = member_verified;
        ctx
    }

    #[tokio::test]
    async fn a_member_named_by_a_header_is_a_claim() {
        for member_verified in [Some(false), None] {
            let ctx = context_with_member(member_verified);
            let caller = ctx
                .caller()
                .await
                .expect("a caller");
            assert_eq!(caller, CallerKey::member("m-1"));
            assert!(!ctx.is_verified(&caller), "{member_verified:?}");
        }
    }

    #[tokio::test]
    async fn a_member_named_by_a_jwt_claim_is_verified() {
        let ctx = context_with_member(Some(true));
        let caller = ctx
            .caller()
            .await
            .expect("a caller");
        assert_eq!(caller, CallerKey::member("m-1"));
        assert!(ctx.is_verified(&caller));
    }

    #[tokio::test]
    async fn the_authenticated_principal_is_verified() {
        let identities = [
            AuthenticatedIdentity::JwtBearer {
                subject: "sub-1".to_string(),
                claims: serde_json::json!({}),
            },
            AuthenticatedIdentity::ApiKey { key_name: "bot".to_string() },
            AuthenticatedIdentity::Mtls {
                principal: "svc".to_string(),
                fingerprint: "fp".to_string(),
                subject_dn: "CN=svc".to_string(),
                issuer_dn: String::new(),
                sans: Default::default(),
                source: crate::source_auth::models::PeerCertSource::DirectTls,
            },
        ];
        for identity in identities {
            let mut ctx = RequestContext::default();
            ctx.set_identity(Some(&identity));
            ctx.member_verified = Some(false);
            let caller = ctx
                .caller()
                .await
                .expect("a caller");
            assert_ne!(caller.kind, crate::governance::CallerIdentityKind::Member);
            assert!(ctx.is_verified(&caller), "{caller:?}");
        }
    }

    #[tokio::test]
    async fn the_caller_is_the_member_once_the_gate_resolved_one() {
        let mut ctx = RequestContext::default();
        ctx.set_identity(Some(&AuthenticatedIdentity::ApiKey { key_name: "bot".to_string() }));
        assert_eq!(
            ctx.caller().await,
            Some(CallerKey::from_identity(&AuthenticatedIdentity::ApiKey { key_name: "bot".to_string() }))
        );

        ctx.usage.member_id = Some("m-1".to_string());
        assert_eq!(ctx.caller().await, Some(CallerKey::member("m-1")));
    }
}
