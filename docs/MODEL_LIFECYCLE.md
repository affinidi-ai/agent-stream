# Model lifecycle policy

This policy says how a model in the built-in model list is deprecated and
retired, how much notice you get, and what happens to your Surfaces. The
mechanics are in
[`PROVIDERS_AND_CREDENTIALS.md`](PROVIDERS_AND_CREDENTIALS.md#model-lifecycle).

## Lifecycle states

| State | What it means |
| --- | --- |
| `active` | The model is supported. A model with no state is active. |
| `deprecated` | The provider will stop serving the model on its retirement date. The model still works until then. The model list names a replacement when there is one. |
| `retired` | The provider no longer serves the model. Requests to a Surface that uses it fail. |

A model is always deprecated before it is retired. A model is never removed
from the model list: only its state changes, so Surfaces that use it keep
showing it.

## Notice period

A model is deprecated at least **30 days** before its retirement date. A model
list that deprecates a model with less notice, or moves a retirement date to
less than 30 days away, is not published. Notices start when the deprecation is
installed on your appliance, so install model list updates when they are
offered.

## Where you see notices

- **Model pickers** label a deprecated model "deprecated, retires on {date}" and
  stop offering a retired model for new configurations.
- **Surfaces** that use a deprecated or retired model show a warning above the
  LLM Surfaces list and **Needs attention** with the removal date on each
  affected row. In the editor, each affected node has a dashed amber ring, the
  LLM node shows a popover with **Open LLM**, and the LLM panel says what to do.
  The dashboard never suggests or switches to a replacement: you choose the new
  model and save.
- **Notifications**: the Surface owner and every administrator get a
  notification when the model is deprecated, 30 days before retirement, 7 days
  before, and on retirement day. Each links to the configuration that uses the
  model.
- **Integrations**: a Surface that maps `model.deprecated`, `model.retiring` or
  `model.retired` to an integration, such as a webhook, receives the same stages.
  See [`INTEGRATIONS.md`](INTEGRATIONS.md#llm-surface-events).
- **Saving** a Surface that uses a deprecated model shows a warning, and requests
  to it log a daily warning on the Surface.

## Retirement day

From the retirement date on, a request to a Surface that can reach the retired
model fails with `410 Gone` and code `model_retired`. The error asks you to
choose another model and links to the configuration to change. Agent Stream
never switches a model by itself: you choose one, and the change takes effect
when you save.

## Why there is no restore button

The Models page no longer offers to restore the previous model list. Restoring
an older list would bring back lifecycle states and retirement dates the
provider has since changed, so Surfaces would lose their notices or show dates
that are no longer true. A model list update never removes a model, so there is
nothing a restore would bring back. Operators who must undo an installed list
can still call `POST /api/v1/llm-providers/refresh/rollback`.

## Changelog

Every published model list version has a changelog listing the models it adds,
deprecates and retires, with each retirement date and replacement.
