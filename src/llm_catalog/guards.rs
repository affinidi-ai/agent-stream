//! The check an automatic install runs on a downloaded model list before
//! anything is written. A list that retires a model a Surface uses, or gives
//! it a retirement date less than [`RETIREMENT_LEAD`] away, is held back.
//! Price changes never hold a list back.

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use serde_json::{Value, json};

use super::review::{find_model, find_provider, text};
use super::store::{ModelLifecycle, ModelStatus, model_lifecycle};
use crate::pipes::model_lifecycle::affected_pipes;
use crate::pipes::model_usage::ModelUsageIndex;

/// A retirement this close to the install, or closer, needs an operator.
pub(crate) const RETIREMENT_LEAD: chrono::Duration = chrono::Duration::days(14);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HoldReason {
    Retirement,
    /// The update mode was switched to manual before the install wrote anything.
    ManualMode,
    /// The source now serves a publication other than the one being installed.
    Superseded,
}

impl HoldReason {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Retirement => "retirement",
            Self::ManualMode => "manual_mode",
            Self::Superseded => "superseded",
        }
    }
}

/// Why the guard held a model list back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct GuardRefusal {
    pub reason: HoldReason,
    /// Model values that tripped the guard, sorted.
    pub models: Vec<String>,
    /// Names of the Surfaces that use them, sorted.
    pub surfaces: Vec<String>,
}

/// Run the retirement guard on the `published` providers against the
/// `stored` built-in providers. `usage` is the model usage of every Surface on
/// the appliance and `now` the install time.
pub(crate) fn check(
    stored: &[Value],
    published: &[Value],
    usage: &ModelUsageIndex,
    now: DateTime<Utc>,
) -> Result<(), GuardRefusal> {
    match retirements(stored, published, usage, now) {
        Some(refusal) => Err(refusal),
        None => Ok(()),
    }
}

/// "14 days", for notices and refusal messages.
pub(crate) fn retirement_lead_text() -> String {
    format!("{} days", RETIREMENT_LEAD.num_days())
}

fn models(provider: &Value) -> impl Iterator<Item = &Value> {
    provider
        .get("models")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
}

/// Retired, or due to retire before `horizon`.
fn due(
    lifecycle: &ModelLifecycle,
    horizon: DateTime<Utc>,
) -> bool {
    lifecycle.status == ModelStatus::Retired
        || lifecycle
            .retires_at
            .is_some_and(|retires_at| retires_at < horizon)
}

/// The Surfaces that use a stored model the publication retires, or gives a
/// retirement date less than [`RETIREMENT_LEAD`] after `now`, when the stored
/// catalog had it neither retired nor due that soon.
fn retirements(
    stored: &[Value],
    published: &[Value],
    usage: &ModelUsageIndex,
    now: DateTime<Utc>,
) -> Option<GuardRefusal> {
    let horizon = now + RETIREMENT_LEAD;
    let mut providers: Vec<Value> = Vec::new();
    for provider in published {
        let Some(stored_provider) = text(provider, "enum_value").and_then(|id| find_provider(stored, id)) else {
            continue;
        };
        let due_models: Vec<Value> = models(provider)
            .filter_map(|model| {
                let value = text(model, "value")?;
                let lifecycle = model_lifecycle(model).ok()?;
                let before =
                    find_model(stored_provider, value).map(|stored| model_lifecycle(stored).unwrap_or_default())?;
                if !due(&lifecycle, horizon) || due(&before, horizon) {
                    return None;
                }
                let status = match lifecycle.status {
                    ModelStatus::Active => ModelStatus::Deprecated,
                    other => other,
                };
                Some(json!({ "value": value, "status": status, "retires_at": lifecycle.retires_at }))
            })
            .collect();
        if !due_models.is_empty() {
            providers.push(json!({ "enum_value": text(stored_provider, "enum_value"), "models": due_models }));
        }
    }
    if providers.is_empty() {
        return None;
    }
    let affected = affected_pipes(usage, &providers).pipes;
    if affected.is_empty() {
        return None;
    }
    let models: BTreeSet<String> = affected
        .iter()
        .flat_map(|pipe| &pipe.references)
        .map(|reference| reference.model.clone())
        .collect();
    let surfaces: BTreeSet<String> = affected
        .into_iter()
        .map(|pipe| pipe.pipe_name)
        .collect();
    Some(GuardRefusal {
        reason: HoldReason::Retirement,
        models: models.into_iter().collect(),
        surfaces: surfaces.into_iter().collect(),
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::pipes::PipeConfig;
    use crate::pipes::model_usage::scan;

    fn now() -> DateTime<Utc> {
        "2026-12-02T00:00:00Z"
            .parse()
            .unwrap()
    }

    fn openai(models: Value) -> Vec<Value> {
        vec![json!({ "enum_value": "openai", "name": "OpenAI", "models": models })]
    }

    pub(crate) fn surface_using(
        id: &str,
        model: &str,
    ) -> PipeConfig {
        serde_json::from_value(json!({
            "id": id,
            "name": format!("Surface {id}"),
            "pipe_type": { "type": "llm", "provider": { "provider_type": "openai", "model": model } },
            "created_at": "2026-01-01T00:00:00Z",
        }))
        .unwrap()
    }

    fn retiring_in(days: i64) -> Vec<Value> {
        openai(json!([{
            "name": "gpt-4o",
            "value": "gpt-4o",
            "status": "deprecated",
            "retires_at": now() + chrono::Duration::days(days),
        }]))
    }

    fn used_by_alpha() -> ModelUsageIndex {
        scan(&[surface_using("alpha", "gpt-4o")])
    }

    #[test]
    fn the_retirement_guard_refuses_a_used_model_retiring_within_fourteen_days() {
        let stored = openai(json!([{ "name": "gpt-4o", "value": "gpt-4o" }]));

        let refusal = check(&stored, &retiring_in(13), &used_by_alpha(), now()).unwrap_err();
        assert_eq!(
            refusal,
            GuardRefusal {
                reason: HoldReason::Retirement,
                models: vec!["gpt-4o".to_string()],
                surfaces: vec!["Surface alpha".to_string()],
            }
        );
        assert_eq!(check(&stored, &retiring_in(14), &used_by_alpha(), now()), Ok(()));

        let retired = openai(
            json!([{ "name": "gpt-4o", "value": "gpt-4o", "status": "retired", "retires_at": "2027-06-01T00:00:00Z" }]),
        );
        assert!(check(&stored, &retired, &used_by_alpha(), now()).is_err());
    }

    #[test]
    fn the_retirement_guard_ignores_unused_models_and_retirements_already_due() {
        let stored = openai(json!([{ "name": "gpt-4o", "value": "gpt-4o" }]));
        assert_eq!(check(&stored, &retiring_in(3), &ModelUsageIndex::default(), now()), Ok(()));
        assert_eq!(check(&stored, &retiring_in(3), &scan(&[surface_using("beta", "gpt-5")]), now()), Ok(()));

        assert_eq!(check(&retiring_in(10), &retiring_in(3), &used_by_alpha(), now()), Ok(()));
    }

    #[test]
    fn price_changes_never_hold_a_list_back() {
        let priced = |input: f64| openai(json!([{ "name": "gpt-4o", "value": "gpt-4o", "cost_per_1k_input": input }]));
        for new in [0.0, 0.000_1, 0.2] {
            assert_eq!(check(&priced(0.002), &priced(new), &used_by_alpha(), now()), Ok(()), "{new}");
        }
    }

    #[test]
    fn the_lead_reads_as_text() {
        assert_eq!(retirement_lead_text(), "14 days");
    }
}
