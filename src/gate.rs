//! A request gate's decision. A gate lets the request through or denies it
//! for a reason; the handler renders that reason as its response where it
//! returns, so a gate never builds a `Response` itself.

/// What a request gate decided.
#[must_use]
pub enum Gate<D> {
    /// The request goes on.
    Continue,
    /// The request is refused for `D`, which the handler renders.
    Deny(D),
}
