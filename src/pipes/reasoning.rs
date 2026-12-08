//! Unified reasoning / thinking normalization.
//!
//! Reasoning is expressed differently by every dialect and every provider:
//! OpenAI Chat uses a `reasoning_effort` scalar, the OpenAI Responses API and
//! OpenRouter use a `reasoning` object, Anthropic uses a `thinking` block with a
//! token budget, and Gemini uses `thinkingConfig`. This module defines the one
//! **canonical** representation the pipeline carries — an OpenAI-style
//! `reasoning` object (superset) plus the legacy `reasoning_effort` scalar — and
//! the mappings that normalise every inbound dialect **into** it and shape it
//! **out** to each upstream wire format.
//!
//! See `docs/INFERENCE_CONTROLS.md`.

use serde_json::{Map, Value};

/// Thinking-token budgets mapped from an OpenAI-style effort level, used when a
/// caller asks for reasoning by effort but the upstream wants an explicit token
/// budget (Anthropic `thinking.budget_tokens`, Gemini `thinkingBudget`).
pub const BUDGET_MINIMAL: u64 = 512;
pub const BUDGET_LOW: u64 = 1024;
pub const BUDGET_MEDIUM: u64 = 4096;
pub const BUDGET_HIGH: u64 = 16384;

/// Anthropic requires an extended-thinking budget of at least 1024 tokens.
pub const ANTHROPIC_MIN_BUDGET: u64 = 1024;

/// Map an effort level to a thinking-token budget.
pub fn effort_to_budget(effort: &str) -> u64 {
    match effort {
        "minimal" => BUDGET_MINIMAL,
        "low" => BUDGET_LOW,
        "high" => BUDGET_HIGH,
        _ => BUDGET_MEDIUM,
    }
}

/// Map a thinking-token budget back to the nearest effort level, by distance
/// to each effort's budget (`high` above 10240).
pub fn budget_to_effort(budget: u64) -> &'static str {
    if budget <= (BUDGET_MINIMAL + BUDGET_LOW) / 2 {
        "minimal"
    } else if budget <= (BUDGET_LOW + BUDGET_MEDIUM) / 2 {
        "low"
    } else if budget <= (BUDGET_MEDIUM + BUDGET_HIGH) / 2 {
        "medium"
    } else {
        "high"
    }
}

/// The highest effort level whose budget fits within `cap` tokens, never below
/// `minimal`.
fn effort_within_budget(cap: u64) -> &'static str {
    if cap >= BUDGET_HIGH {
        "high"
    } else if cap >= BUDGET_MEDIUM {
        "medium"
    } else if cap >= BUDGET_LOW {
        "low"
    } else {
        "minimal"
    }
}

/// The reasoning controls resolved from a canonical body, independent of which
/// dialect or provider expressed them.
#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedReasoning {
    /// OpenAI-style effort level, when the caller expressed one.
    pub effort: Option<String>,
    /// Explicit thinking-token budget, when the caller expressed one.
    pub max_tokens: Option<u64>,
    /// Omit reasoning content from the response (still metered).
    pub exclude: bool,
    /// Whether reasoning is requested at all (Anthropic `thinking.type`).
    pub enabled: bool,
}

impl ResolvedReasoning {
    /// The effort level to send, defaulting through the budget or `"medium"`.
    pub fn effort_or_default(&self) -> String {
        if let Some(effort) = &self.effort {
            return effort.clone();
        }
        if let Some(budget) = self.max_tokens {
            return budget_to_effort(budget).to_string();
        }
        "medium".to_string()
    }

    /// The token budget a policy sees: the explicit budget, else the budget the
    /// effort implies, and never less than the budget of the effort itself.
    /// An adaptive Claude model enforces the effort, not a budget, so a smaller
    /// budget (including one the governor derived) does not lower what it may
    /// spend. `xhigh` and `max` have no budget of their own and count as `high`.
    pub fn policy_budget(&self) -> u64 {
        let effort_budget = match self.effort.as_deref() {
            Some("xhigh" | "max") => BUDGET_HIGH,
            Some(effort) => effort_to_budget(effort),
            None => 0,
        };
        self.budget(None)
            .max(effort_budget)
    }

    /// The thinking-token budget to send. Resolved from an explicit budget, else
    /// derived from effort. When `ceiling` is given the budget is clamped
    /// strictly below it (Anthropic requires `budget_tokens < max_tokens`).
    pub fn budget(
        &self,
        ceiling: Option<u64>,
    ) -> u64 {
        let raw = self
            .max_tokens
            .unwrap_or_else(|| effort_to_budget(&self.effort_or_default()));
        match ceiling {
            Some(limit) if limit > 1 && raw >= limit => limit - 1,
            _ => raw,
        }
    }
}

/// Resolve the canonical `reasoning` object (and the legacy `reasoning_effort`
/// scalar) into a single [`ResolvedReasoning`], or `None` when the caller did
/// not request reasoning at all.
pub fn resolve(body: &Value) -> Option<ResolvedReasoning> {
    let reasoning_obj = body
        .get("reasoning")
        .and_then(|r| r.as_object());
    let scalar = body
        .get("reasoning_effort")
        .and_then(|e| e.as_str());

    if reasoning_obj.is_none() && scalar.is_none() {
        return None;
    }

    let enabled = reasoning_obj
        .and_then(|o| o.get("enabled"))
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let exclude = reasoning_obj
        .and_then(|o| o.get("exclude"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let effort = reasoning_obj
        .and_then(|o| o.get("effort"))
        .and_then(|v| v.as_str())
        .or(scalar)
        .or_else(|| {
            body.pointer("/output_config/effort")
                .and_then(|v| v.as_str())
        })
        .map(str::to_string);
    let max_tokens = reasoning_obj
        .and_then(|o| o.get("max_tokens"))
        .and_then(|v| v.as_u64());

    Some(ResolvedReasoning {
        effort,
        max_tokens,
        exclude,
        enabled,
    })
}

/// Build a canonical `reasoning` object from an Anthropic `thinking` block.
///
/// `{ type: "enabled", budget_tokens }` → `{ enabled: true, max_tokens }`;
/// `{ type: "disabled" }` → `{ enabled: false }`.
pub fn reasoning_from_anthropic_thinking(thinking: &Value) -> Option<Value> {
    let obj = thinking.as_object()?;
    let kind = obj
        .get("type")
        .and_then(|t| t.as_str())
        .unwrap_or("enabled");
    let mut out = Map::new();
    if kind == "disabled" {
        out.insert("enabled".to_string(), Value::Bool(false));
        return Some(Value::Object(out));
    }
    out.insert("enabled".to_string(), Value::Bool(true));
    if obj
        .get("display")
        .and_then(|d| d.as_str())
        == Some("omitted")
    {
        out.insert("exclude".to_string(), Value::Bool(true));
    }
    if let Some(budget) = obj
        .get("budget_tokens")
        .and_then(|v| v.as_u64())
    {
        out.insert("max_tokens".to_string(), Value::from(budget));
    }
    Some(Value::Object(out))
}

/// Normalise an OpenAI Responses `reasoning` object (`effort` + display-only
/// `summary`) into the canonical `reasoning` object. `summary` is dropped.
pub fn reasoning_from_responses(reasoning: &Value) -> Option<Value> {
    let obj = reasoning.as_object()?;
    let mut out = Map::new();
    if let Some(effort) = obj
        .get("effort")
        .and_then(|v| v.as_str())
    {
        out.insert("effort".to_string(), Value::String(effort.to_string()));
    }
    if let Some(max) = obj
        .get("max_tokens")
        .and_then(|v| v.as_u64())
    {
        out.insert("max_tokens".to_string(), Value::from(max));
    }
    if out.is_empty() {
        return None;
    }
    Some(Value::Object(out))
}

/// Shape canonical reasoning for an **OpenAI Chat Completions** upstream, in
/// place.
///
/// Chat Completions accepts only the `reasoning_effort` scalar, and only on
/// reasoning-capable models. Translate the canonical `reasoning` object into the
/// scalar (never overwriting an explicit one), then remove the object. `max` is
/// Anthropic's top effort; OpenAI models differ on `xhigh`, so it is sent as
/// `high`, which every reasoning model accepts. On a
/// non-reasoning model, strip reasoning entirely so the upstream does not 400.
pub fn shape_openai_body(
    body: &mut Value,
    reasoning_model: bool,
) {
    let resolved = resolve(body);
    let Some(obj) = body.as_object_mut() else {
        return;
    };
    obj.remove("reasoning");
    if !reasoning_model {
        obj.remove("reasoning_effort");
        return;
    }
    let Some(resolved) = resolved else {
        return;
    };
    if !resolved.enabled {
        obj.remove("reasoning_effort");
        return;
    }
    let scalar = obj
        .entry("reasoning_effort".to_string())
        .or_insert_with(|| Value::String(resolved.effort_or_default()));
    if scalar.as_str() == Some("max") {
        *scalar = Value::String("high".to_string());
    }
}

/// The family and version of a Claude model id: `("opus", 4, 6)` for
/// `claude-opus-4-6`, and `("fable", 0, 0)` for the families that carry no
/// version. A dated snapshot suffix is not a minor version.
fn claude_model(model: &str) -> Option<(&'static str, u32, u32)> {
    let model = model.to_ascii_lowercase();
    let start = model.rfind("claude-")?;
    let mut parts = model[start + "claude-".len()..]
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|part| !part.is_empty());
    let family = match parts.next()? {
        "fable" => return Some(("fable", 0, 0)),
        "mythos" => return Some(("mythos", 0, 0)),
        "opus" => "opus",
        "sonnet" => "sonnet",
        "haiku" => "haiku",
        _ => return None,
    };
    let version = |part: Option<&str>| {
        part.filter(|part| part.len() <= 2)
            .and_then(|part| part.parse::<u32>().ok())
    };
    let major = version(parts.next())?;
    let minor = version(parts.next()).unwrap_or(0);
    Some((family, major, minor))
}

/// How a Claude model that thinks when `thinking` is omitted is told to stop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ThinkingOff {
    /// `thinking: { type: "disabled" }`, accepted at effort `high` or below.
    Disabled,
    /// `thinking: { type: "between_tools" }`, accepted at effort `high` or below.
    BetweenTools,
    /// Thinking cannot be turned off; `low` effort is the lightest setting.
    LowEffort,
}

/// A Claude model that thinks when `thinking` is omitted: how to turn that
/// off, and the effort it runs at by default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ThinkingByDefault {
    off: ThinkingOff,
    effort: &'static str,
}

/// The default-thinking behaviour of `model`, or `None` when the model only
/// thinks when asked (Opus and Sonnet 4.x, Haiku 4.x, unrecognised ids).
/// Models newer than any known one are treated as unable to turn thinking off.
fn thinking_by_default(model: &str) -> Option<ThinkingByDefault> {
    let (family, major, minor) = claude_model(model)?;
    let (off, effort) = match (family, major, minor) {
        ("fable" | "mythos", ..) => (ThinkingOff::LowEffort, "high"),
        ("opus", major, _) if major >= 6 => (ThinkingOff::LowEffort, "high"),
        ("opus", 5, minor) if minor >= 5 => (ThinkingOff::LowEffort, "medium"),
        ("opus", 5, _) => (ThinkingOff::Disabled, "high"),
        ("sonnet", major, _) if major >= 6 => (ThinkingOff::LowEffort, "high"),
        ("sonnet", 5, minor) if minor >= 5 => (ThinkingOff::BetweenTools, "high"),
        ("sonnet", 5, _) => (ThinkingOff::Disabled, "high"),
        ("haiku", major, _) if major >= 6 => (ThinkingOff::LowEffort, "medium"),
        ("haiku", 5, minor) if minor >= 5 => (ThinkingOff::Disabled, "medium"),
        _ => return None,
    };
    Some(ThinkingByDefault { off, effort })
}

/// How a Claude model takes extended thinking on the Anthropic Messages wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnthropicThinking {
    /// `thinking: { type: "enabled", budget_tokens }`: Claude 4.5 and earlier,
    /// and any model id not recognised as a later Claude model.
    Budget,
    /// `thinking: { type: "adaptive" }`, its depth set by `output_config.effort`:
    /// Claude Opus 4.6 and Sonnet 4.6, which still accept a budget but
    /// deprecate it.
    Adaptive,
    /// As [`Self::Adaptive`], plus `thinking.display`: Claude Opus 4.7 and
    /// later, Sonnet 5 and later, Haiku 5.5, Fable and Mythos. They reject a
    /// budget and leave the thinking text empty unless `display` asks for a
    /// summary.
    AdaptiveWithDisplay,
}

impl AnthropicThinking {
    /// The thinking shape `model` takes. Reads direct Anthropic ids and the
    /// Bedrock (`us.anthropic.claude-…-v1:0`), Vertex (`claude-…@date`) and
    /// router (`anthropic/claude-4.5`) forms; a dated snapshot suffix is not a
    /// minor version.
    pub fn for_model(model: &str) -> Self {
        let Some((family, major, minor)) = claude_model(model) else {
            return Self::Budget;
        };
        match (family, major, minor) {
            ("fable" | "mythos", ..) => Self::AdaptiveWithDisplay,
            ("opus", 4, 6) | ("sonnet", 4, 6) => Self::Adaptive,
            ("opus", 4, minor) if minor >= 7 => Self::AdaptiveWithDisplay,
            ("opus" | "sonnet", major, _) if major >= 5 => Self::AdaptiveWithDisplay,
            ("haiku", 5, minor) if minor >= 5 => Self::AdaptiveWithDisplay,
            ("haiku", major, _) if major >= 6 => Self::AdaptiveWithDisplay,
            _ => Self::Budget,
        }
    }

    /// The `output_config.effort` level for a canonical effort. `minimal` has no
    /// Anthropic level and runs as `low`; `xhigh` arrived with Opus 4.7, so an
    /// Opus or Sonnet 4.6 runs it as `high`.
    fn effort(
        self,
        effort: &str,
    ) -> &'static str {
        match effort {
            "minimal" | "low" => "low",
            "high" => "high",
            "xhigh" if self == Self::AdaptiveWithDisplay => "xhigh",
            "xhigh" => "high",
            "max" => "max",
            _ => "medium",
        }
    }
}

/// Shape canonical reasoning for an **Anthropic Messages** upstream, in place.
///
/// Picks the thinking shape the body's `model` takes (see
/// [`AnthropicThinking`]). A budget shape guarantees `max_tokens` leaves
/// headroom above the budget (Anthropic counts thinking against `max_tokens`);
/// an adaptive shape sends `output_config.effort` when the caller set an effort
/// or a budget, and leaves the depth to the model otherwise. Drops the sampling
/// params Anthropic rejects while thinking is on and removes the canonical
/// reasoning fields. No-op when reasoning is absent or explicitly disabled.
pub fn shape_anthropic_body(body: &mut Value) {
    let resolved = resolve(body);
    let model = body
        .get("model")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let thinking = AnthropicThinking::for_model(&model);
    let Some(obj) = body.as_object_mut() else {
        return;
    };
    let had_reasoning = obj
        .remove("reasoning")
        .is_some();
    let had_scalar = obj
        .remove("reasoning_effort")
        .is_some();
    if !had_reasoning && !had_scalar {
        return;
    }
    let Some(resolved) = resolved else {
        return;
    };
    if !resolved.enabled {
        if let Some(by_default) = thinking_by_default(&model) {
            switch_thinking_off(obj, by_default);
        }
        return;
    }

    // With thinking on, Anthropic requires the default temperature and rejects
    // `top_p`, so drop both rather than send a rejected combination.
    obj.remove("temperature");
    obj.remove("top_p");

    if thinking == AnthropicThinking::Budget {
        insert_budget_thinking(obj, &resolved);
        return;
    }

    let mut config = Map::new();
    config.insert("type".to_string(), Value::String("adaptive".to_string()));
    if thinking == AnthropicThinking::AdaptiveWithDisplay {
        let display = if resolved.exclude {
            "omitted"
        } else {
            "summarized"
        };
        config.insert("display".to_string(), Value::String(display.to_string()));
    }
    obj.insert("thinking".to_string(), Value::Object(config));

    if resolved.effort.is_some() || resolved.max_tokens.is_some() {
        let effort = thinking.effort(&resolved.effort_or_default());
        set_output_effort(obj, effort);
    }
}

fn set_output_effort(
    obj: &mut Map<String, Value>,
    effort: &str,
) {
    let output_config = obj
        .entry("output_config".to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    if !output_config.is_object() {
        *output_config = Value::Object(Map::new());
    }
    output_config["effort"] = Value::String(effort.to_string());
}

/// Tell a model that thinks by default to stop, for a request that disabled
/// reasoning. A shape accepted only at effort `high` or below also lowers a
/// caller's `xhigh` or `max` effort to `high`.
fn switch_thinking_off(
    obj: &mut Map<String, Value>,
    by_default: ThinkingByDefault,
) {
    let kind = match by_default.off {
        ThinkingOff::Disabled => "disabled",
        ThinkingOff::BetweenTools => "between_tools",
        ThinkingOff::LowEffort => {
            obj.remove("temperature");
            obj.remove("top_p");
            set_output_effort(obj, "low");
            return;
        }
    };
    obj.insert("thinking".to_string(), serde_json::json!({ "type": kind }));
    let above_high = obj
        .get("output_config")
        .and_then(|config| config.get("effort"))
        .and_then(Value::as_str)
        .is_some_and(|effort| effort_rank(effort) > effort_rank("high"));
    if above_high {
        set_output_effort(obj, "high");
    }
}

/// Bound the depth of a Claude model that thinks by default, for a request
/// that asked for no reasoning, to the Surface's reasoning cap.
///
/// A request with no effort of its own gets the cap's effort when that is
/// below the model's default, with the reasoning text left out as it was; a
/// native `output_config.effort` above the cap's effort is lowered to it.
/// `model` is the model the upstream runs, else the body's own. No-op without
/// a cap, for a model that only thinks when asked, or when the request asks
/// for reasoning (the cap governor has bounded it).
pub fn bound_default_thinking(
    body: &mut Value,
    model: Option<&str>,
    cap: Option<u64>,
) {
    let Some(cap) = cap.filter(|cap| *cap > 0) else {
        return;
    };
    let model = model
        .or_else(|| {
            body.get("model")
                .and_then(Value::as_str)
        })
        .unwrap_or_default();
    let Some(by_default) = thinking_by_default(model) else {
        return;
    };
    let cap_effort = effort_within_budget(cap);
    if let Some(effort) = body
        .pointer("/output_config/effort")
        .and_then(Value::as_str)
    {
        if effort_rank(effort) > effort_rank(cap_effort)
            && let Some(obj) = body.as_object_mut()
        {
            set_output_effort(obj, cap_effort);
        }
        return;
    }
    if resolve(body).is_some() || effort_rank(cap_effort) >= effort_rank(by_default.effort) {
        return;
    }
    body["reasoning"] = serde_json::json!({ "enabled": true, "effort": cap_effort, "exclude": true });
}

/// Insert `thinking: { type: "enabled", budget_tokens }`, raising `max_tokens`
/// above the budget when it leaves no room for an answer.
fn insert_budget_thinking(
    obj: &mut Map<String, Value>,
    resolved: &ResolvedReasoning,
) {
    let ceiling = obj
        .get("max_tokens")
        .and_then(|v| v.as_u64())
        .or_else(|| {
            obj.get("max_completion_tokens")
                .and_then(|v| v.as_u64())
        });
    let mut budget = resolved.budget(ceiling);
    if budget < ANTHROPIC_MIN_BUDGET {
        budget = ANTHROPIC_MIN_BUDGET;
    }

    let current_max = obj
        .get("max_tokens")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    if current_max <= budget {
        obj.insert("max_tokens".to_string(), Value::from(budget + ANTHROPIC_MIN_BUDGET));
    }
    obj.insert("thinking".to_string(), serde_json::json!({ "type": "enabled", "budget_tokens": budget }));
}

/// Build a Gemini `thinkingConfig` from canonical reasoning, or `None` when
/// reasoning is absent. A disabled request pins the budget to zero.
pub fn gemini_thinking_config(body: &Value) -> Option<Value> {
    let resolved = resolve(body)?;
    if !resolved.enabled {
        return Some(serde_json::json!({ "thinkingBudget": 0 }));
    }
    Some(serde_json::json!({
        "thinkingBudget": resolved.budget(None),
        "includeThoughts": !resolved.exclude,
    }))
}

/// Ordinal rank of an effort level, for bounding
/// (`minimal < low < medium < high < xhigh < max`).
fn effort_rank(effort: &str) -> u8 {
    match effort {
        "minimal" => 0,
        "low" => 1,
        "high" => 3,
        "xhigh" => 4,
        "max" => 5,
        _ => 2,
    }
}

/// Clamp the requested reasoning budget to a per-surface ceiling (governor).
///
/// Sets `reasoning.max_tokens` to at most `cap` and lowers every effort the
/// body carries (`reasoning.effort`, the legacy `reasoning_effort` scalar and
/// `output_config.effort`) to the highest effort whose budget fits the cap, so
/// budget-based upstreams (Anthropic, Gemini) and effort-based upstreams
/// (OpenAI, adaptive Claude) are both bounded. A budget derived from an effort
/// is never raised by lowering that effort. An effort above `high` (`xhigh`,
/// `max`) has no budget of its own, so a cap at or below the `high` budget
/// lowers it by rank, and a larger cap admits it. A `cap` of `0` disables the
/// governor. No-op when reasoning is absent, disabled, or already within the
/// ceiling.
pub fn apply_cap(
    body: &mut Value,
    cap: u64,
) {
    if cap == 0 {
        return;
    }
    let Some(resolved) = resolve(body) else {
        return;
    };
    if !resolved.enabled {
        return;
    }
    let requested = resolved
        .max_tokens
        .unwrap_or_else(|| effort_to_budget(&resolved.effort_or_default()));
    let capped_effort = effort_within_budget(cap);
    let admits = |effort: &str| cap > BUDGET_HIGH || effort_rank(effort) <= effort_rank(capped_effort);
    let lowered = |effort: &str| {
        if admits(effort) {
            effort.to_string()
        } else {
            capped_effort.to_string()
        }
    };
    let derived_effort = resolved.effort_or_default();
    let efforts_admitted = ["/reasoning/effort", "/reasoning_effort", "/output_config/effort"]
        .into_iter()
        .filter_map(|pointer| {
            body.pointer(pointer)
                .and_then(Value::as_str)
        })
        .chain(std::iter::once(derived_effort.as_str()))
        .all(admits);
    if requested <= cap && efforts_admitted {
        return;
    }

    let effort = lowered(&derived_effort);
    let budget = requested.min(cap);

    let Some(obj) = body.as_object_mut() else {
        return;
    };
    let reasoning = obj
        .entry("reasoning".to_string())
        .or_insert_with(|| serde_json::json!({}));
    if let Some(r) = reasoning.as_object_mut() {
        r.insert("max_tokens".to_string(), Value::from(budget));
        r.insert("effort".to_string(), Value::String(effort));
    }
    if let Some(scalar) = obj
        .get("reasoning_effort")
        .and_then(Value::as_str)
        .map(lowered)
    {
        obj.insert("reasoning_effort".to_string(), Value::String(scalar));
    }
    if let Some(configured) = obj
        .get("output_config")
        .and_then(|config| config.get("effort"))
        .and_then(Value::as_str)
        .map(lowered)
    {
        obj["output_config"]["effort"] = Value::String(configured);
    }
}

/// Extract canonical `reasoning_details` from an Anthropic content array.
///
/// `thinking` blocks become `{ type: "reasoning.text", text, signature? }` and
/// `redacted_thinking` blocks become `{ type: "reasoning.encrypted", data }`.
/// The signature is preserved so a later Anthropic round-trip can re-attach it.
pub fn anthropic_thinking_to_details(content_array: &[Value]) -> Vec<Value> {
    content_array
        .iter()
        .filter_map(|block| {
            match block
                .get("type")
                .and_then(|t| t.as_str())
            {
                Some("thinking") => {
                    let text = block
                        .get("thinking")
                        .and_then(|t| t.as_str())
                        .unwrap_or("");
                    let mut detail = serde_json::json!({ "type": "reasoning.text", "text": text });
                    if let Some(sig) = block
                        .get("signature")
                        .and_then(|s| s.as_str())
                    {
                        detail["signature"] = Value::String(sig.to_string());
                    }
                    Some(detail)
                }
                Some("redacted_thinking") => {
                    let data = block
                        .get("data")
                        .and_then(|t| t.as_str())
                        .unwrap_or("");
                    Some(serde_json::json!({ "type": "reasoning.encrypted", "data": data }))
                }
                _ => None,
            }
        })
        .collect()
}

/// Concatenate the visible reasoning text from canonical `reasoning_details`.
pub fn reasoning_text_from_details(details: &[Value]) -> String {
    details
        .iter()
        .filter(|d| {
            d.get("type")
                .and_then(|t| t.as_str())
                == Some("reasoning.text")
        })
        .filter_map(|d| {
            d.get("text")
                .and_then(|t| t.as_str())
        })
        .collect::<Vec<_>>()
        .join("")
}

/// Rebuild Anthropic content thinking blocks from canonical `reasoning_details`.
///
/// The inverse of [`anthropic_thinking_to_details`]: `reasoning.text` →
/// `{ type: "thinking", thinking, signature? }`, `reasoning.encrypted` →
/// `{ type: "redacted_thinking", data }`.
pub fn details_to_anthropic_thinking_blocks(details: &[Value]) -> Vec<Value> {
    details
        .iter()
        .filter_map(|detail| {
            match detail
                .get("type")
                .and_then(|t| t.as_str())
            {
                Some("reasoning.text") => {
                    let text = detail
                        .get("text")
                        .and_then(|t| t.as_str())
                        .unwrap_or("");
                    let mut block = serde_json::json!({ "type": "thinking", "thinking": text });
                    if let Some(sig) = detail
                        .get("signature")
                        .and_then(|s| s.as_str())
                    {
                        block["signature"] = Value::String(sig.to_string());
                    }
                    Some(block)
                }
                Some("reasoning.encrypted") => {
                    let data = detail
                        .get("data")
                        .and_then(|d| d.as_str())
                        .unwrap_or("");
                    Some(serde_json::json!({ "type": "redacted_thinking", "data": data }))
                }
                _ => None,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn resolve_none_when_absent() {
        assert!(resolve(&json!({ "messages": [] })).is_none());
    }

    #[test]
    fn resolve_from_scalar() {
        let r = resolve(&json!({ "reasoning_effort": "high" })).unwrap();
        assert_eq!(r.effort.as_deref(), Some("high"));
        assert!(r.enabled);
        assert!(!r.exclude);
    }

    #[test]
    fn resolve_object_wins_over_scalar() {
        let r = resolve(&json!({
            "reasoning_effort": "low",
            "reasoning": { "effort": "high", "exclude": true }
        }))
        .unwrap();
        assert_eq!(r.effort.as_deref(), Some("high"));
        assert!(r.exclude);
    }

    #[test]
    fn resolve_disabled() {
        let r = resolve(&json!({ "reasoning": { "enabled": false } })).unwrap();
        assert!(!r.enabled);
    }

    #[test]
    fn budget_from_effort_and_clamp() {
        let r = resolve(&json!({ "reasoning": { "effort": "high" } })).unwrap();
        assert_eq!(r.budget(None), BUDGET_HIGH);
        // Clamp strictly below the max_tokens ceiling.
        assert_eq!(r.budget(Some(1000)), 999);
    }

    #[test]
    fn budget_explicit_wins() {
        let r = resolve(&json!({ "reasoning": { "max_tokens": 8000 } })).unwrap();
        assert_eq!(r.budget(None), 8000);
        assert_eq!(r.effort_or_default(), "medium");
    }

    #[test]
    fn effort_default_medium() {
        let r = resolve(&json!({ "reasoning": { "enabled": true } })).unwrap();
        assert_eq!(r.effort_or_default(), "medium");
    }

    #[test]
    fn from_anthropic_thinking_enabled() {
        let out = reasoning_from_anthropic_thinking(&json!({ "type": "enabled", "budget_tokens": 2048 })).unwrap();
        assert_eq!(out["enabled"], json!(true));
        assert_eq!(out["max_tokens"], json!(2048));
    }

    #[test]
    fn from_anthropic_thinking_disabled() {
        let out = reasoning_from_anthropic_thinking(&json!({ "type": "disabled" })).unwrap();
        assert_eq!(out["enabled"], json!(false));
        assert!(
            out.get("max_tokens")
                .is_none()
        );
    }

    #[test]
    fn from_responses_reasoning_effort() {
        let out = reasoning_from_responses(&json!({ "effort": "low", "summary": "auto" })).unwrap();
        assert_eq!(out["effort"], json!("low"));
        assert!(out.get("summary").is_none());
    }

    #[test]
    fn from_responses_reasoning_empty_is_none() {
        assert!(reasoning_from_responses(&json!({ "summary": "auto" })).is_none());
    }

    #[test]
    fn budget_to_effort_boundaries() {
        assert_eq!(budget_to_effort(512), "minimal");
        assert_eq!(budget_to_effort(768), "minimal");
        assert_eq!(budget_to_effort(769), "low");
        assert_eq!(budget_to_effort(1024), "low");
        assert_eq!(budget_to_effort(2560), "low");
        assert_eq!(budget_to_effort(2561), "medium");
        assert_eq!(budget_to_effort(4096), "medium");
        assert_eq!(budget_to_effort(10240), "medium");
        assert_eq!(budget_to_effort(10241), "high");
        assert_eq!(budget_to_effort(16384), "high");
    }

    #[test]
    fn effort_within_budget_never_exceeds_the_cap() {
        assert_eq!(effort_within_budget(100), "minimal");
        assert_eq!(effort_within_budget(1023), "minimal");
        assert_eq!(effort_within_budget(1024), "low");
        assert_eq!(effort_within_budget(4095), "low");
        assert_eq!(effort_within_budget(4096), "medium");
        assert_eq!(effort_within_budget(8192), "medium");
        assert_eq!(effort_within_budget(16384), "high");
        assert_eq!(effort_within_budget(100_000), "high");
    }

    #[test]
    fn shape_openai_reasoning_model_sets_effort_and_strips_object() {
        let mut body = json!({ "reasoning": { "effort": "high" }, "messages": [] });
        shape_openai_body(&mut body, true);
        assert_eq!(body["reasoning_effort"], json!("high"));
        assert!(
            body.get("reasoning")
                .is_none()
        );
    }

    #[test]
    fn shape_openai_respects_explicit_scalar() {
        let mut body = json!({ "reasoning_effort": "low", "reasoning": { "effort": "high" }, "messages": [] });
        shape_openai_body(&mut body, true);
        assert_eq!(body["reasoning_effort"], json!("low"));
        assert!(
            body.get("reasoning")
                .is_none()
        );
    }

    #[test]
    fn shape_openai_non_reasoning_strips_everything() {
        let mut body = json!({ "reasoning_effort": "high", "reasoning": { "effort": "high" }, "messages": [] });
        shape_openai_body(&mut body, false);
        assert!(
            body.get("reasoning_effort")
                .is_none()
        );
        assert!(
            body.get("reasoning")
                .is_none()
        );
    }

    #[test]
    fn shape_openai_disabled_strips_effort() {
        let mut body = json!({ "reasoning": { "enabled": false }, "messages": [] });
        shape_openai_body(&mut body, true);
        assert!(
            body.get("reasoning_effort")
                .is_none()
        );
    }

    #[test]
    fn shape_anthropic_sets_thinking_and_headroom() {
        let mut body =
            json!({ "reasoning": { "effort": "high" }, "max_tokens": 32000, "temperature": 0.5, "messages": [] });
        shape_anthropic_body(&mut body);
        assert_eq!(body["thinking"]["type"], json!("enabled"));
        let budget = body["thinking"]["budget_tokens"]
            .as_u64()
            .unwrap();
        assert_eq!(budget, BUDGET_HIGH);
        assert!(
            body["max_tokens"]
                .as_u64()
                .unwrap()
                > budget
        );
        assert!(
            body.get("temperature")
                .is_none()
        );
        assert!(
            body.get("reasoning")
                .is_none()
        );
    }

    #[test]
    fn shape_anthropic_grows_max_tokens_below_min_budget() {
        // Ceiling below the 1024 minimum: budget floors at the minimum and
        // max_tokens grows above it so `budget_tokens < max_tokens` holds.
        let mut body = json!({ "reasoning": { "effort": "high" }, "max_tokens": 1000, "messages": [] });
        shape_anthropic_body(&mut body);
        let budget = body["thinking"]["budget_tokens"]
            .as_u64()
            .unwrap();
        assert_eq!(budget, ANTHROPIC_MIN_BUDGET);
        assert!(
            body["max_tokens"]
                .as_u64()
                .unwrap()
                > budget
        );
    }

    #[test]
    fn shape_anthropic_min_budget_when_low() {
        let mut body = json!({ "reasoning": { "max_tokens": 100 }, "max_tokens": 8000, "messages": [] });
        shape_anthropic_body(&mut body);
        assert_eq!(body["thinking"]["budget_tokens"], json!(ANTHROPIC_MIN_BUDGET));
    }

    #[test]
    fn shape_anthropic_noop_without_reasoning() {
        let mut body = json!({ "max_tokens": 8000, "temperature": 0.5, "messages": [] });
        shape_anthropic_body(&mut body);
        assert!(body.get("thinking").is_none());
        assert_eq!(body["temperature"], json!(0.5));
    }

    #[test]
    fn shape_anthropic_disabled_adds_nothing() {
        let mut body = json!({ "reasoning": { "enabled": false }, "max_tokens": 8000, "messages": [] });
        shape_anthropic_body(&mut body);
        assert!(body.get("thinking").is_none());
        assert!(
            body.get("reasoning")
                .is_none()
        );
    }

    #[test]
    fn gemini_thinking_config_from_effort() {
        let cfg = gemini_thinking_config(&json!({ "reasoning": { "effort": "low" } })).unwrap();
        assert_eq!(cfg["thinkingBudget"], json!(BUDGET_LOW));
        assert_eq!(cfg["includeThoughts"], json!(true));
    }

    #[test]
    fn gemini_thinking_config_exclude() {
        let cfg = gemini_thinking_config(&json!({ "reasoning": { "effort": "high", "exclude": true } })).unwrap();
        assert_eq!(cfg["includeThoughts"], json!(false));
    }

    #[test]
    fn gemini_thinking_config_disabled_zero_budget() {
        let cfg = gemini_thinking_config(&json!({ "reasoning": { "enabled": false } })).unwrap();
        assert_eq!(cfg["thinkingBudget"], json!(0));
    }

    #[test]
    fn gemini_thinking_config_none_without_reasoning() {
        assert!(gemini_thinking_config(&json!({ "messages": [] })).is_none());
    }

    #[test]
    fn anthropic_details_round_trip() {
        let content = vec![
            json!({ "type": "thinking", "thinking": "step one", "signature": "sig123" }),
            json!({ "type": "text", "text": "the answer" }),
            json!({ "type": "redacted_thinking", "data": "ENC" }),
        ];
        let details = anthropic_thinking_to_details(&content);
        assert_eq!(details.len(), 2);
        assert_eq!(details[0]["type"], json!("reasoning.text"));
        assert_eq!(details[0]["text"], json!("step one"));
        assert_eq!(details[0]["signature"], json!("sig123"));
        assert_eq!(details[1]["type"], json!("reasoning.encrypted"));
        assert_eq!(details[1]["data"], json!("ENC"));

        assert_eq!(reasoning_text_from_details(&details), "step one");

        let blocks = details_to_anthropic_thinking_blocks(&details);
        assert_eq!(blocks.len(), 2);
        assert_eq!(blocks[0]["type"], json!("thinking"));
        assert_eq!(blocks[0]["thinking"], json!("step one"));
        assert_eq!(blocks[0]["signature"], json!("sig123"));
        assert_eq!(blocks[1]["type"], json!("redacted_thinking"));
        assert_eq!(blocks[1]["data"], json!("ENC"));
    }

    #[test]
    fn anthropic_details_empty_when_no_thinking() {
        let content = vec![json!({ "type": "text", "text": "hi" })];
        assert!(anthropic_thinking_to_details(&content).is_empty());
        assert_eq!(reasoning_text_from_details(&[]), "");
    }

    #[test]
    fn apply_cap_clamps_budget_and_effort() {
        let mut body = json!({ "reasoning": { "effort": "high" }, "messages": [] });
        apply_cap(&mut body, 4096);
        assert_eq!(body["reasoning"]["max_tokens"], json!(4096));
        assert_eq!(body["reasoning"]["effort"], json!("medium"));
    }

    #[test]
    fn apply_cap_noop_within_ceiling() {
        let mut body = json!({ "reasoning": { "effort": "low" }, "messages": [] });
        apply_cap(&mut body, 8000);
        // low (1024) is within the ceiling, so nothing changes.
        assert!(
            body["reasoning"]
                .get("max_tokens")
                .is_none()
        );
        assert_eq!(body["reasoning"]["effort"], json!("low"));
    }

    #[test]
    fn apply_cap_from_scalar_creates_object_and_bounds_scalar() {
        let mut body = json!({ "reasoning_effort": "high", "messages": [] });
        apply_cap(&mut body, 1024);
        assert_eq!(body["reasoning"]["max_tokens"], json!(1024));
        assert_eq!(body["reasoning"]["effort"], json!("low"));
        assert_eq!(body["reasoning_effort"], json!("low"));
    }

    #[test]
    fn apply_cap_zero_disables() {
        let mut body = json!({ "reasoning": { "effort": "high" }, "messages": [] });
        apply_cap(&mut body, 0);
        assert!(
            body["reasoning"]
                .get("max_tokens")
                .is_none()
        );
    }

    #[test]
    fn apply_cap_noop_without_reasoning() {
        let mut body = json!({ "messages": [] });
        apply_cap(&mut body, 1024);
        assert!(
            body.get("reasoning")
                .is_none()
        );
    }

    #[test]
    fn apply_cap_lowers_an_effort_above_high_by_rank() {
        let mut body = json!({ "reasoning": { "effort": "xhigh" }, "messages": [] });
        apply_cap(&mut body, 4096);
        assert_eq!(body["reasoning"]["effort"], json!("medium"));
        assert_eq!(body["reasoning"]["max_tokens"], json!(4096));

        let mut body = json!({ "reasoning_effort": "max", "messages": [] });
        apply_cap(&mut body, 16384);
        assert_eq!(body["reasoning"]["effort"], json!("high"));
        assert_eq!(body["reasoning_effort"], json!("high"));
    }

    #[test]
    fn apply_cap_above_the_high_budget_admits_an_effort_above_high() {
        let mut body = json!({ "reasoning": { "effort": "xhigh" }, "messages": [] });
        apply_cap(&mut body, 32768);
        assert_eq!(body["reasoning"]["effort"], json!("xhigh"));
        assert!(
            body["reasoning"]
                .get("max_tokens")
                .is_none()
        );
    }

    #[test]
    fn apply_cap_above_the_high_budget_bounds_the_budget_but_keeps_an_effort_above_high() {
        let mut body = json!({ "reasoning": { "effort": "xhigh", "max_tokens": 100000 }, "messages": [] });
        apply_cap(&mut body, 32768);
        assert_eq!(body["reasoning"]["effort"], json!("xhigh"));
        assert_eq!(body["reasoning"]["max_tokens"], json!(32768));
    }

    #[test]
    fn apply_cap_on_effort_alone_keeps_a_smaller_budget() {
        let mut body = json!({ "reasoning": { "effort": "max", "max_tokens": 2000 }, "messages": [] });
        apply_cap(&mut body, 4096);
        assert_eq!(body["reasoning"]["effort"], json!("medium"));
        assert_eq!(body["reasoning"]["max_tokens"], json!(2000));
    }

    #[test]
    fn apply_cap_does_not_raise_a_budget_derived_from_a_lowered_effort() {
        let mut body = json!({ "reasoning": { "effort": "xhigh" }, "messages": [] });
        apply_cap(&mut body, 16384);
        assert_eq!(body["reasoning"]["effort"], json!("high"));
        assert_eq!(body["reasoning"]["max_tokens"], json!(4096));
    }

    #[test]
    fn apply_cap_between_effort_budgets_rounds_down() {
        let mut body = json!({ "reasoning": { "effort": "xhigh" }, "messages": [] });
        apply_cap(&mut body, 8192);
        assert_eq!(body["reasoning"]["effort"], json!("medium"));
        assert_eq!(body["reasoning"]["max_tokens"], json!(4096));
    }

    #[test]
    fn apply_cap_bounds_a_scalar_hidden_behind_a_lower_object_effort() {
        let mut body = json!({
            "reasoning": { "effort": "low" },
            "reasoning_effort": "max",
            "messages": []
        });
        apply_cap(&mut body, 4096);
        assert_eq!(body["reasoning"]["effort"], json!("low"));
        assert_eq!(body["reasoning_effort"], json!("medium"));
    }

    #[test]
    fn apply_cap_bounds_an_output_config_effort() {
        let mut body = json!({
            "reasoning": { "enabled": true },
            "output_config": { "effort": "xhigh", "format": { "type": "json_schema" } },
            "messages": []
        });
        apply_cap(&mut body, 4096);
        assert_eq!(body["output_config"]["effort"], json!("medium"));
        assert_eq!(body["output_config"]["format"], json!({ "type": "json_schema" }));
    }

    #[test]
    fn apply_cap_leaves_an_output_config_effort_alone_without_reasoning() {
        let mut body = json!({ "output_config": { "effort": "xhigh" }, "messages": [] });
        apply_cap(&mut body, 4096);
        assert_eq!(body, json!({ "output_config": { "effort": "xhigh" }, "messages": [] }));
    }

    #[test]
    fn shape_anthropic_adaptive_keeps_a_capped_output_config_effort() {
        let mut body = json!({
            "model": "claude-opus-5-5",
            "reasoning": { "enabled": true },
            "output_config": { "effort": "xhigh" },
            "messages": []
        });
        apply_cap(&mut body, 4096);
        shape_anthropic_body(&mut body);
        assert_eq!(body["output_config"]["effort"], json!("medium"));
    }

    #[test]
    fn apply_cap_bounds_the_effort_derived_from_an_in_cap_budget() {
        let mut body = json!({ "reasoning": { "max_tokens": 12000 }, "messages": [] });
        apply_cap(&mut body, 12000);
        assert_eq!(body["reasoning"]["effort"], json!("medium"));
        assert_eq!(body["reasoning"]["max_tokens"], json!(12000));
    }

    #[test]
    fn apply_cap_keeps_a_budget_whose_effort_fits() {
        let mut body = json!({ "reasoning": { "max_tokens": 1000 }, "messages": [] });
        apply_cap(&mut body, 12000);
        assert_eq!(body, json!({ "reasoning": { "max_tokens": 1000 }, "messages": [] }));
    }

    #[test]
    fn policy_budget_never_reports_less_than_the_budget_of_the_effort() {
        let budget = |reasoning: Value| {
            resolve(&json!({ "reasoning": reasoning }))
                .unwrap()
                .policy_budget()
        };
        assert_eq!(budget(json!({ "effort": "xhigh" })), 16384);
        assert_eq!(budget(json!({ "effort": "max" })), 16384);
        assert_eq!(budget(json!({ "effort": "xhigh", "max_tokens": 2000 })), 16384);
        assert_eq!(budget(json!({ "effort": "high", "max_tokens": 4096 })), 16384);
        assert_eq!(budget(json!({ "max_tokens": 2000 })), 2000);
        assert_eq!(budget(json!({ "effort": "low", "max_tokens": 8000 })), 8000);
        assert_eq!(budget(json!({ "effort": "medium" })), 4096);
        assert_eq!(budget(json!({ "enabled": true })), 4096);
    }

    #[test]
    fn anthropic_thinking_display_omitted_becomes_exclude() {
        let omitted = reasoning_from_anthropic_thinking(&json!({ "type": "adaptive", "display": "omitted" })).unwrap();
        assert_eq!(omitted, json!({ "enabled": true, "exclude": true }));
        let summarized =
            reasoning_from_anthropic_thinking(&json!({ "type": "adaptive", "display": "summarized" })).unwrap();
        assert_eq!(summarized, json!({ "enabled": true }));
    }

    #[test]
    fn shape_openai_sends_max_as_high() {
        let mut from_object = json!({ "reasoning": { "effort": "max" }, "messages": [] });
        shape_openai_body(&mut from_object, true);
        assert_eq!(from_object["reasoning_effort"], json!("high"));
        let mut explicit = json!({ "reasoning_effort": "max", "messages": [] });
        shape_openai_body(&mut explicit, true);
        assert_eq!(explicit["reasoning_effort"], json!("high"));
    }

    #[test]
    fn thinking_shape_follows_the_claude_model() {
        use AnthropicThinking::{Adaptive, AdaptiveWithDisplay, Budget};
        let cases = [
            ("claude-opus-5-5", AdaptiveWithDisplay),
            ("claude-opus-5", AdaptiveWithDisplay),
            ("claude-opus-4-8", AdaptiveWithDisplay),
            ("claude-opus-4-7", AdaptiveWithDisplay),
            ("claude-sonnet-5-5", AdaptiveWithDisplay),
            ("claude-sonnet-5", AdaptiveWithDisplay),
            ("claude-haiku-5-5", AdaptiveWithDisplay),
            ("claude-haiku-6", AdaptiveWithDisplay),
            ("claude-sonnet-4-7", Budget),
            ("claude-haiku-5-0", Budget),
            ("claude-haiku-4-6", Budget),
            ("claude-fable-5-2", AdaptiveWithDisplay),
            ("claude-mythos-5-2", AdaptiveWithDisplay),
            ("claude-opus-5-5[1m]", AdaptiveWithDisplay),
            ("CLAUDE-OPUS-5-5", AdaptiveWithDisplay),
            ("us.anthropic.claude-opus-4-7-v1:0", AdaptiveWithDisplay),
            ("anthropic.claude-sonnet-5-5", AdaptiveWithDisplay),
            ("claude-opus-4-6", Adaptive),
            ("claude-sonnet-4-6", Adaptive),
            ("claude-sonnet-4-6@20260101", Adaptive),
            ("claude-haiku-4-5", Budget),
            ("claude-haiku-4-5-20251001", Budget),
            ("claude-sonnet-4-5-20250929", Budget),
            ("us.anthropic.claude-sonnet-4-5-20250929-v1:0", Budget),
            ("claude-opus-4-5@20251101", Budget),
            ("anthropic/claude-opus-4.5", Budget),
            ("claude-opus-4-1-20250805", Budget),
            ("claude-opus-4-20250514", Budget),
            ("claude-3-7-sonnet-20250219", Budget),
            ("claude-sonnet-latest", Budget),
            ("gpt-5", Budget),
            ("", Budget),
        ];
        for (model, expected) in cases {
            assert_eq!(AnthropicThinking::for_model(model), expected, "{model}");
        }
    }

    #[test]
    fn shape_anthropic_sends_adaptive_thinking_with_display_to_current_models() {
        let mut body = json!({
            "model": "claude-opus-5-5",
            "reasoning": { "effort": "high" },
            "max_tokens": 2000,
            "temperature": 0.5,
            "messages": []
        });
        shape_anthropic_body(&mut body);
        assert_eq!(body["thinking"], json!({ "type": "adaptive", "display": "summarized" }));
        assert_eq!(body["output_config"], json!({ "effort": "high" }));
        assert_eq!(body["max_tokens"], json!(2000), "no budget headroom is added");
        assert!(
            body.get("temperature")
                .is_none()
        );
        assert!(
            body.get("reasoning")
                .is_none()
        );
    }

    #[test]
    fn shape_anthropic_sends_adaptive_thinking_without_display_to_4_6_models() {
        let mut body = json!({ "model": "claude-sonnet-4-6", "reasoning_effort": "low", "messages": [] });
        shape_anthropic_body(&mut body);
        assert_eq!(body["thinking"], json!({ "type": "adaptive" }));
        assert_eq!(body["output_config"]["effort"], json!("low"));
        assert!(
            body.get("reasoning_effort")
                .is_none()
        );
    }

    #[test]
    fn shape_anthropic_adaptive_omits_thinking_text_when_excluded() {
        let mut body = json!({ "model": "claude-opus-4-8", "reasoning": { "exclude": true }, "messages": [] });
        shape_anthropic_body(&mut body);
        assert_eq!(body["thinking"]["display"], json!("omitted"));
    }

    #[test]
    fn shape_anthropic_adaptive_leaves_depth_to_the_model_without_effort_or_budget() {
        let mut body = json!({ "model": "claude-opus-5-5", "reasoning": { "enabled": true }, "messages": [] });
        shape_anthropic_body(&mut body);
        assert_eq!(body["thinking"]["type"], json!("adaptive"));
        assert!(
            body.get("output_config")
                .is_none()
        );
    }

    #[test]
    fn shape_anthropic_adaptive_effort_from_budget_and_levels() {
        let effort_of = |model: &str, reasoning: Value| {
            let mut body = json!({ "model": model, "reasoning": reasoning, "messages": [] });
            shape_anthropic_body(&mut body);
            body["output_config"]["effort"].clone()
        };
        assert_eq!(effort_of("claude-opus-5-5", json!({ "max_tokens": 8000 })), json!("medium"));
        assert_eq!(effort_of("claude-opus-5-5", json!({ "max_tokens": 12000 })), json!("high"));
        assert_eq!(effort_of("claude-opus-5-5", json!({ "max_tokens": 1000 })), json!("low"));
        assert_eq!(effort_of("claude-opus-5-5", json!({ "effort": "minimal" })), json!("low"));
        assert_eq!(effort_of("claude-opus-5-5", json!({ "effort": "xhigh" })), json!("xhigh"));
        assert_eq!(effort_of("claude-opus-4-6", json!({ "effort": "xhigh" })), json!("high"));
        assert_eq!(effort_of("claude-opus-4-6", json!({ "effort": "max" })), json!("max"));
        assert_eq!(effort_of("claude-opus-5-5", json!({ "effort": "unknown" })), json!("medium"));
    }

    #[test]
    fn shape_anthropic_adaptive_keeps_other_output_config_fields() {
        let mut body = json!({
            "model": "claude-opus-5-5",
            "reasoning": { "effort": "low" },
            "output_config": { "format": { "type": "json_schema" } },
            "messages": []
        });
        shape_anthropic_body(&mut body);
        assert_eq!(body["output_config"]["format"], json!({ "type": "json_schema" }));
        assert_eq!(body["output_config"]["effort"], json!("low"));
    }

    #[test]
    fn shape_anthropic_keeps_the_budget_for_older_models() {
        let mut body = json!({ "model": "claude-haiku-4-5", "reasoning": { "effort": "high" }, "max_tokens": 32000, "messages": [] });
        shape_anthropic_body(&mut body);
        assert_eq!(body["thinking"], json!({ "type": "enabled", "budget_tokens": BUDGET_HIGH }));
        assert!(
            body.get("output_config")
                .is_none()
        );
    }

    #[test]
    fn shape_anthropic_disabled_leaves_a_model_that_does_not_think_by_default_alone() {
        for model in [
            "claude-opus-4-8",
            "claude-opus-4-6",
            "claude-sonnet-4-6",
            "claude-haiku-4-5",
            "claude-sonnet-4-7",
            "gpt-5",
        ] {
            let mut body = json!({ "model": model, "reasoning": { "enabled": false }, "messages": [] });
            shape_anthropic_body(&mut body);
            assert!(body.get("thinking").is_none(), "{model}");
            assert!(
                body.get("output_config")
                    .is_none(),
                "{model}"
            );
        }
    }

    #[test]
    fn shape_anthropic_disabled_sends_the_off_switch_the_model_accepts() {
        for (model, expected) in [
            ("claude-opus-5", "disabled"),
            ("claude-opus-5-20261001", "disabled"),
            ("claude-sonnet-5", "disabled"),
            ("claude-haiku-5-5", "disabled"),
            ("us.anthropic.claude-haiku-5-5-v1:0", "disabled"),
            ("claude-sonnet-5-5", "between_tools"),
        ] {
            let mut body = json!({ "model": model, "reasoning": { "enabled": false }, "messages": [] });
            shape_anthropic_body(&mut body);
            assert_eq!(body["thinking"], json!({ "type": expected }), "{model}");
            assert!(
                body.get("output_config")
                    .is_none(),
                "{model}"
            );
        }
    }

    #[test]
    fn shape_anthropic_disabled_runs_a_model_that_cannot_stop_thinking_at_low_effort() {
        for model in ["claude-opus-5-5", "claude-fable-5-2", "claude-mythos-5-2", "claude-opus-6"] {
            let mut body =
                json!({ "model": model, "reasoning": { "enabled": false }, "temperature": 0.2, "messages": [] });
            shape_anthropic_body(&mut body);
            assert!(body.get("thinking").is_none(), "{model}");
            assert_eq!(body["output_config"]["effort"], "low", "{model}");
            assert!(
                body.get("temperature")
                    .is_none(),
                "{model}"
            );
        }
    }

    #[test]
    fn shape_anthropic_disabled_lowers_an_effort_the_off_switch_rejects() {
        let mut body = json!({ "model": "claude-sonnet-5-5", "reasoning": { "enabled": false }, "output_config": { "effort": "max" } });
        shape_anthropic_body(&mut body);
        assert_eq!(body["thinking"], json!({ "type": "between_tools" }));
        assert_eq!(body["output_config"]["effort"], "high");

        let mut body = json!({ "model": "claude-opus-5", "reasoning": { "enabled": false }, "output_config": { "effort": "low" } });
        shape_anthropic_body(&mut body);
        assert_eq!(body["output_config"]["effort"], "low");
    }

    #[test]
    fn shape_anthropic_without_reasoning_sends_no_thinking_control() {
        let mut body = json!({ "model": "claude-opus-5-5", "messages": [] });
        shape_anthropic_body(&mut body);
        assert!(body.get("thinking").is_none());
        assert!(
            body.get("output_config")
                .is_none()
        );
    }

    #[test]
    fn thinking_by_default_follows_the_claude_model() {
        use ThinkingOff::{BetweenTools, Disabled, LowEffort};
        let cases = [
            ("claude-opus-4-8", None),
            ("claude-sonnet-4-6", None),
            ("claude-haiku-5-4", None),
            ("claude-opus-5", Some((Disabled, "high"))),
            ("claude-opus-5-5", Some((LowEffort, "medium"))),
            ("claude-sonnet-5", Some((Disabled, "high"))),
            ("claude-sonnet-5-5", Some((BetweenTools, "high"))),
            ("claude-haiku-5-5", Some((Disabled, "medium"))),
            ("claude-fable-5-2", Some((LowEffort, "high"))),
            ("anthropic/claude-mythos-5-2", Some((LowEffort, "high"))),
            ("claude-sonnet-6", Some((LowEffort, "high"))),
            ("gpt-5", None),
        ];
        for (model, expected) in cases {
            let got = thinking_by_default(model).map(|by_default| (by_default.off, by_default.effort));
            assert_eq!(got, expected, "{model}");
        }
    }

    #[test]
    fn bound_default_thinking_applies_the_cap_effort_to_a_request_without_reasoning() {
        let mut body = json!({ "model": "claude-opus-5", "messages": [] });
        bound_default_thinking(&mut body, None, Some(4096));
        assert_eq!(body["reasoning"], json!({ "enabled": true, "effort": "medium", "exclude": true }));
        shape_anthropic_body(&mut body);
        assert_eq!(body["thinking"], json!({ "type": "adaptive", "display": "omitted" }));
        assert_eq!(body["output_config"]["effort"], "medium");
    }

    #[test]
    fn bound_default_thinking_uses_the_upstream_model_over_the_body_model() {
        let mut body = json!({ "model": "gpt-4o", "messages": [] });
        bound_default_thinking(&mut body, Some("us.anthropic.claude-opus-5-v1:0"), Some(1024));
        assert_eq!(body["reasoning"]["effort"], "low");
    }

    #[test]
    fn bound_default_thinking_never_raises_the_models_default_depth() {
        let mut body = json!({ "model": "claude-opus-5-5", "messages": [] });
        bound_default_thinking(&mut body, None, Some(1024));
        assert_eq!(body["reasoning"]["effort"], "low");

        for cap in [4096, 16384] {
            let mut body = json!({ "model": "claude-opus-5-5", "messages": [] });
            bound_default_thinking(&mut body, None, Some(cap));
            assert!(
                body.get("reasoning")
                    .is_none(),
                "cap {cap}"
            );
        }
    }

    #[test]
    fn bound_default_thinking_lowers_a_native_output_config_effort() {
        let mut body = json!({ "model": "claude-opus-5", "output_config": { "effort": "max" }, "messages": [] });
        bound_default_thinking(&mut body, None, Some(4096));
        assert_eq!(body["output_config"]["effort"], "medium");
        assert!(
            body.get("reasoning")
                .is_none()
        );
    }

    #[test]
    fn bound_default_thinking_leaves_other_requests_alone() {
        let cases = [
            (json!({ "model": "claude-opus-5", "messages": [] }), None),
            (json!({ "model": "claude-opus-5", "messages": [] }), Some(0)),
            (json!({ "model": "claude-opus-4-8", "messages": [] }), Some(1024)),
            (json!({ "model": "gpt-5", "messages": [] }), Some(1024)),
            (json!({ "model": "claude-opus-5", "reasoning": { "enabled": false }, "messages": [] }), Some(1024)),
            (json!({ "model": "claude-opus-5", "reasoning_effort": "low", "messages": [] }), Some(1024)),
        ];
        for (body, cap) in cases {
            let mut shaped = body.clone();
            bound_default_thinking(&mut shaped, None, cap);
            assert_eq!(shaped, body, "{body} with cap {cap:?}");
        }
    }
}
