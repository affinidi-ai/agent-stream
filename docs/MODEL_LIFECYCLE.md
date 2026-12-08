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
showing it. The publishing tool enforces both: it refuses a model list that
retires a model the previous list did not deprecate, that retires a model
before the `retires_at` the previous list announced, or that drops a provider
or model the previous list had
([`tools/model_sync/README.md`](../tools/model_sync/README.md)).

## Notice period

A model is deprecated at least **30 days** before its retirement date. A model
list that deprecates a model with less notice, or moves a retirement date to
less than 30 days away, is refused by the publishing tool. Notices start when
the deprecation is installed on your appliance. An appliance with
`llm_catalog.refresh_url` set checks about once a day (every 24 hours plus up
to an hour). By default it tells catalog editors about a new model list and
waits for one of them to review and install it from Models > Built-in Models.
With **Automatically apply model list** set to **Automatic** there, it
installs each new model list by itself; as a backstop, it then holds back a list
that retires a model one of your Surfaces uses less than 14 days after the
install, and tells catalog editors, who can install it on purpose. An update replaces local edits to built-in models, so keep local
prices in a Surface's declared price or `cost_tracking` override, and local
providers in `custom_llm.json`.

## Where you see notices

- **Model pickers** label a deprecated model "deprecated, retires on {date}" and
  stop offering a retired model for new configurations.
- **Surfaces** that use a deprecated or retired model show a warning above the
  LLM Surfaces list and **Needs attention** with the removal date on each
  affected row. In the editor, each affected node has a dashed amber ring, the
  LLM node shows a popover with **Open LLM**, and the LLM panel says what to do.
  When the model is a failover or load-balancing target, they name it as such,
  warn that from its retirement date every request to the Surface fails, and ask
  you to replace that target.
  The dashboard never suggests or switches to a replacement: you choose the new
  model and save.
- **Notifications**: when a model catalog install deprecates a model your
  Surfaces use, its "Model catalog updated" notice says so and links to the
  LLM Surfaces list, for users whose role may view Surfaces. A Surface that
  notice names gets no separate deprecation notice for the model it names
  there. Another Surface using a model with the same name, from another
  provider, still gets its own. When more than 5 Surfaces
  are affected, the notice names only the 3 models that retire first, and each
  other model gets its own deprecation notice, as
  every model does when the notice could not be given or users already had a
  notice for the same model list from an earlier install. A user whose role may
  not view Surfaces is not told which models affect them, so they still get each
  deprecation notice for a Surface they own. The Surface owner and
  every administrator then
  get a notification 30 days before retirement, 7 days before, and on
  retirement day, each linking to the configuration that uses the model. A
  deprecation that reaches the appliance by any other route, or within 30
  days of retirement, gets its own notification.
- **Integrations**: a Surface that maps `model.deprecated`, `model.retiring` or
  `model.retired` to an integration, such as a webhook, receives the same stages.
  See [`INTEGRATIONS.md`](INTEGRATIONS.md#llm-surface-events).
- **Saving** a Surface that uses a deprecated or retired model shows a warning,
  and requests to a deprecated model log a daily warning on the Surface.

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
that are no longer true. A published model list never removes a model, and an
install keeps a stored model the list omits while it is disabled, deprecated or
retired, so there is nothing a restore would bring back. Operators who must undo an installed list
can still call `POST /api/v1/llm-providers/refresh/rollback`.

## Changelog

Every published model list version has a changelog listing the models it adds,
deprecates and retires, with each retirement date and replacement.
