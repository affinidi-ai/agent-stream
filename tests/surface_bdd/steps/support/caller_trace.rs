use crate::world::{CallerTrace, SurfaceWorld};

/// A new W3C `traceparent` for the caller, with a fresh trace id and span id,
/// kept in the scenario so later steps compare against what was sent.
pub(crate) fn new_caller_traceparent(world: &mut SurfaceWorld) -> String {
    let trace_id = uuid::Uuid::new_v4()
        .simple()
        .to_string();
    let span_id = uuid::Uuid::new_v4()
        .simple()
        .to_string()[..16]
        .to_string();
    let traceparent = format!("00-{trace_id}-{span_id}-01");
    world.caller_trace = Some(CallerTrace {
        trace_id,
        span_id: Some(span_id),
    });
    traceparent
}

/// A new `X-Gateway-Trace-Id` for the caller in the hyphenated 8-4-4-4-12
/// form; the scenario keeps the same id as 32 lowercase hexadecimal digits.
pub(crate) fn new_caller_gateway_trace_id(world: &mut SurfaceWorld) -> String {
    let id = uuid::Uuid::new_v4();
    world.caller_trace = Some(CallerTrace {
        trace_id: id.simple().to_string(),
        span_id: None,
    });
    id.hyphenated().to_string()
}

/// The trace headers a Managed Agent sends: a new `traceparent`, a
/// `tracestate`, and an `X-Gateway-Trace-Id` naming the same trace.
pub(crate) fn new_caller_trace_headers(world: &mut SurfaceWorld) -> [(&'static str, String); 3] {
    let traceparent = new_caller_traceparent(world);
    let gateway_trace_id = uuid::Uuid::parse_str(&caller_trace(world).trace_id)
        .expect("the caller's trace id is 32 hexadecimal digits")
        .hyphenated()
        .to_string();
    [
        ("traceparent", traceparent),
        ("tracestate", "caller=00f067aa0ba902b7".to_string()),
        ("X-Gateway-Trace-Id", gateway_trace_id),
    ]
}

pub(crate) fn caller_trace(world: &SurfaceWorld) -> &CallerTrace {
    world
        .caller_trace
        .as_ref()
        .expect("the caller should have sent a trace header")
}
