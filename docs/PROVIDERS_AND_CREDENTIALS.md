# Providers and Credentials

How an LLM Surface reaches its upstream provider: which provider types exist,
where model prices come from, which endpoints a Surface forwards, which
credentials each call sends, how the call is priced, and who pays for it.

For the product concepts, see the hosted
[Providers and models](https://docs.affinidi.com/products/affinidi-trust-fabric/agent-stream/concepts/providers-and-models/)
page. This page documents the implementation, mainly in
[`src/pipes/types/llm.rs`](../src/pipes/types/llm.rs),
[`src/llm_catalog/`](../src/llm_catalog/),
[`src/pipes/executor.rs`](../src/pipes/executor.rs),
[`src/pipes/upstream_headers.rs`](../src/pipes/upstream_headers.rs),
[`src/pipes/key_source.rs`](../src/pipes/key_source.rs),
[`src/pipes/metering.rs`](../src/pipes/metering.rs),
[`src/pipes/shared_credential.rs`](../src/pipes/shared_credential.rs),
[`src/secrets/mod.rs`](../src/secrets/mod.rs) and
[`src/identity/handlers/pipe_pricing.rs`](../src/identity/handlers/pipe_pricing.rs).

In code a Surface is a *pipe* (`PipeConfig`).

## Moving parts

| Part | What it is |
| --- | --- |
| Provider | The upstream vendor and wire format, chosen by `provider_type` in the Surface's `pipe_type.provider` block. |
| Model catalog | The administrator-owned list of providers, endpoints, models and their prices (`llm.json`, plus `custom_llm.json`). |
| Provider key | The upstream's own API key, a secret reference in the provider config (`api_key_secret`, or `auth_secret` on a `custom` provider) or on an LLM target. |
| Upstream headers | Extra operator-named headers sent to the Surface's own upstream, each value resolved from the secrets store (`upstream_headers`). |
| Target headers | The same list on an individual LLM target (`LLMTarget.headers`), sent only to that target. |
| Caller's key | A provider key the caller sends with the request, used only when the Surface's `override_policy.api_key` admits it. |
| Key source | The label on every model call saying whose credentials it used: `client`, `customer` or `platform`. |
| Declared price | A per-upstream price (`upstream_pricing`, `LLMTarget.pricing`) that takes precedence over the catalog. |
| Call budget | The member and team budget each platform-key call is checked against before it is sent. |

## Provider types

`LLMProvider` ([`src/pipes/types/llm.rs`](../src/pipes/types/llm.rs)) is
deserialised from `provider_type`. Each type has a wire format (`api_schema`)
and either appends the caller's path to its base URL or calls a fixed endpoint
(`LLMProviderExt::supports_path_suffix` in
[`src/pipes/types/llm_provider_ext.rs`](../src/pipes/types/llm_provider_ext.rs)).

| `provider_type` | Wire format | Caller's path appended |
| --- | --- | --- |
| `openai` and every preset below | OpenAI | Yes |
| `mistral`, `together_ai`, `cohere` | OpenAI | Yes |
| `ollama` | OpenAI, unless its `api_schema` names another | Yes |
| `bedrock` | OpenAI-compatible gateway; Claude models use InvokeModel with the Anthropic schema | Yes, except Claude models |
| `anthropic` | Anthropic Messages | No |
| `gemini` | Gemini `generateContent` | No |
| `azure` | OpenAI, at a fixed deployment URL (`deployment_name`, `endpoint`, `api_version`) | No |
| `replicate`, `huggingface` | Provider-specific | No |
| `custom` | OpenAI, at a full `endpoint`; its key is `auth_secret`, sent in `auth_header` (no key is sent when `auth_header` is unset) | No |
| `m365_copilot` | Microsoft 365 Copilot Chat API; see [M365_COPILOT.md](M365_COPILOT.md) | No |

A Claude model on `bedrock` (`anthropic.claude-*` or a cross-region `<region>.anthropic.claude-*`
id) is called at `bedrock-runtime.<region>.amazonaws.com/model/<model>/invoke`. The base
upstream, a Decider candidate and a Judge or Juror all send the Anthropic Messages body that
`transform_to_bedrock_anthropic_format` builds (no `model`, `anthropic_version:
"bedrock-2023-05-31"` in the body), and the Anthropic response is converted back to OpenAI
Chat. InvokeModel answers in one piece, so such a Surface never streams token by token, and
neither does a Surface with such a Decider candidate. Bedrock reads images and documents
only inline: a request carrying an image URL or a stored file reference (`file_id`) is
refused with `400 unsupported_content` before anything is sent.

Every Surface accepts all three client dialects by default, whatever its provider,
unless its Client API formats control restricts them; see
[CLIENT_API_DIALECTS.md](CLIENT_API_DIALECTS.md).

### OpenAI-compatible presets

`groq`, `xai`, `openrouter`, `fireworks`, `cerebras`, `deepseek`, `moonshot`,
`sambanova`, `hyperbolic`, `nvidia` and `nebius` build an `LLMProvider::OpenAI`
with a preset base URL from
[`src/pipes/defaults.rs`](../src/pipes/defaults.rs) when no `base_url` is
given. They reuse the OpenAI schema, headers and path handling and keep their
own `provider_type` for attribution and pricing. An explicit `base_url` wins.

| `provider_type` | Preset base URL |
| --- | --- |
| `groq` | `https://api.groq.com/openai` |
| `xai` | `https://api.x.ai` |
| `openrouter` | `https://openrouter.ai/api` |
| `fireworks` | `https://api.fireworks.ai/inference` |
| `cerebras` | `https://api.cerebras.ai` |
| `deepseek` | `https://api.deepseek.com` |
| `moonshot` | `https://api.moonshot.ai` |
| `sambanova` | `https://api.sambanova.ai` |
| `hyperbolic` | `https://api.hyperbolic.xyz` |
| `nvidia` | `https://integrate.api.nvidia.com` |
| `nebius` | `https://api.studio.nebius.com` |

The shipped catalog lists each preset with real model ids and no prices, so a
preset model costs nothing until a price is added (and an operator key will not
serve it on a tenant's Surface; see
[An operator key never serves an unpriced model](#an-operator-key-never-serves-an-unpriced-model)).
A vendor whose API sits under a non-standard path uses `custom` with a full
endpoint, or a catalog provider with its own
[`api_version_prefix`](#api-version-prefix).

### Custom catalog providers

Any other `provider_type` is resolved against the merged catalog
(`resolve_custom_catalog_provider`): a provider defined in `custom_llm.json`
maps to the variant its `api_schema` implies, so it is usable in a Surface like
a built-in one. An unknown type that is not in the catalog fails to
deserialise.

#### API version prefix

An OpenAI-compatible client starts its path with `/v1`, and a provider that
appends the caller's path receives it under its base URL. A catalog provider
that is not one of the built-in types above, and whose `api_version_prefix`
names another prefix, receives that prefix in place of the leading `/v1`
(`upstream_path` in [`src/pipes/defaults.rs`](../src/pipes/defaults.rs)):

| `default_base_url` | `api_version_prefix` | Caller's path | Sent to |
| --- | --- | --- | --- |
| `https://llm.example.com/api` | `/v3` | `/v1/chat/completions` | `https://llm.example.com/api/v3/chat/completions` |
| `https://llm.example.com` | `/api/paas/v4` | `/v1/embeddings` | `https://llm.example.com/api/paas/v4/embeddings` |
| `https://llm.example.com` | `/v1`, empty or absent | `/v1/chat/completions` | `https://llm.example.com/v1/chat/completions` |
| `https://llm.example.com/api` | `/v3` | `/v3/chat/completions` | `https://llm.example.com/api/v3/chat/completions` |

Only a leading `/v1` segment is replaced; any other path is sent as the caller
wrote it. A Surface's own `base_url` replaces `default_base_url` and keeps the
prefix. The prefix changes only the address: the metering and
shared-credential rules apply as on any other provider that appends the
caller's path. A built-in `provider_type` keeps the paths fixed in code
whatever its catalog entry says.

The prefix is plain path segments: ASCII letters, digits, `.`, `-`, `_` and
`~`, with no `.` or `..` segment, query, fragment, escape or backslash
(`valid_version_prefix`). Create, update and custom save refuse any other
value with `400`. A stored value that is not one is not used, and the caller's
path is then sent as written. The prefix can therefore only choose a path
under the provider's base URL, which is the destination a stored key is
paired with
([Who may choose where a stored secret is sent](#who-may-choose-where-a-stored-secret-is-sent)).
It is set where `default_base_url` is set, on create, update and custom save
under `llm_catalog.edit`; a built-in refresh never changes a stored provider's
prefix.

The prefix applies wherever the caller's path is appended to such a provider.
That is the Surface's own provider, and a failover, load-balancing or
routing-rule target: each runs as a copy of the Surface with the target as its
provider, the target's `endpoint_url` as the base URL when it is absolute and
`default_base_url` when it is relative or empty, and the caller's path after
it. A Judge, juror, Decider router or candidate and Mirror merger call their
own `endpoint_url` instead, which the prefix does not touch: a relative one is
joined to `default_base_url` as written, so it names its own version
(`/v3/chat/completions`) or is an absolute URL.

![The custom catalog JSON editor with unsaved changes, defining a provider with enum_value acme_internal_llm, a default base URL, the openai api_schema, an API key label, a Chat Completions endpoint, and one model. A note says custom providers are merged into the runtime catalog without changing the shipped llm.json.](assets/diagrams/screenshot-providers-custom-catalog.png)

## Model catalog

The catalog ([`src/llm_catalog/`](../src/llm_catalog/)) is a JSON document
`{ "providers": [ ... ] }`. Each provider carries its `enum_value`,
`default_base_url`, `api_version_prefix`, `api_schema`, endpoints and models.
Each model carries its `value`, `cost_per_1k_input`, `cost_per_1k_output`,
capabilities, parameters and request profile. The catalog feeds:

- every price no Surface declares itself;
- the request-shaping profile per model (parameter aliasing, stripping and
  required defaults; see [INFERENCE_CONTROLS.md](INFERENCE_CONTROLS.md));
- the dashboard's provider and model lists.

![The LLM element's panel on a Surface in LLM Direct mode, with OpenAI as provider, the Chat Completions endpoint, the GPT-5.5 model and an OpenAI API key secret. A Catalog pricing box shows the model's price per 1K input and output tokens.](assets/diagrams/screenshot-providers-catalog-pricing.png)

### Files

| File | Role |
| --- | --- |
| `llm.json` in `[storage_paths] llm_configuration` | The built-in catalog. Seeded once from `config_files.llm` (the example is [`config/examples/llm.example.json`](../config/examples/llm.example.json)); the storage copy is authoritative and never overwritten by the seed. |
| `custom_llm.json` beside it | Operator-defined providers, merged after the built-in ones. Never seeded. |
| `llm.json.bak` beside it | The built-in catalog before the last refresh that changed it. Written by a refresh (an install that changes nothing keeps the existing backup), restored by a rollback. |
| `llm_catalog_refresh.json` beside it | The refresh record: the accepted publication, its `ETag`, every `version_id` seen and the SHA-256 of the installed `llm.json`. It can hold a signed catalog URL, so each write leaves it, and `llm.json`, readable and writable by the appliance's user only (mode `0600`). Removing it resets rollback protection; see [Refreshing the built-in catalog](#refreshing-the-built-in-catalog). |
| `llm_catalog_published.json` beside it | The catalog the last install downloaded, as published, used to tell local edits to built-in models from the publication's own values. |
| `llm_catalog_review.json` beside it | When the last update check succeeded, the update mode, and the last publication announced to catalog editors. |
| `model_lifecycle_notices.json` beside it | The [lifecycle notices](MODEL_LIFECYCLE.md) already sent, per Surface, model and stage, so none repeats. |

`LlmProviderCatalog` reads both from disk through a cache keyed on the two
files' modification times, so a manual edit or a catalog write takes effect on
the next read without a restart. A custom provider is dropped from the merge
when it fails provider validation (a warning names it in the log), reuses a
built-in `enum_value`, or repeats an earlier custom one. A custom file that is not valid JSON is ignored as a whole.

Both files are checked against the embedded schema
[`config/schemas/llm_catalog.schema.json`](../config/schemas/llm_catalog.schema.json)
on every write through the API, and so is a single provider sent on its own
(`POST /api/v1/llm-providers` and `PUT /api/v1/llm-providers/{enum_value}`).
`POST` refuses an `enum_value` a built-in provider already uses, compared
case-insensitively, a provider whose `models` is missing or empty ("lists no models"), and an
`endpoints[].path` that does not start with a single `/`. `POST`, `PUT` and a custom save
refuse an `api_version_prefix` that is not plain path segments
([API version prefix](#api-version-prefix)).

A provider's `default_base_url` is dialled with its provider key attached. On create,
update and custom save, a new or changed `default_base_url` must pass the
[strict outbound policy](INTEGRATIONS.md#strict-outbound-policy) (`check_base_url`,
`validate_resolved_webhook_url`); a URL it refuses gets `400`. The URL already stored
for the same provider passes, so built-in Ollama on `localhost` and a self-hosted
provider written to disk keep working. A built-in refresh never changes a stored
provider's `default_base_url`, and a provider new in the download must pass the same
check ([Refreshing the built-in catalog](#refreshing-the-built-in-catalog)). A URL that
passed the check is marked `default_base_url_public` (set by the server, never taken
from the request body), and the DNS check every outbound service client uses
(`validate_service_endpoint_addresses` in
[`src/url_validation.rs`](../src/url_validation.rs)) then refuses every address the
strict outbound policy refuses for that host at dial time, so a name that resolved
publicly at save cannot later be pointed at the internal network. A provider marked
public whose host is, or resolves to, a refused address, such as one in shared address
space (100.64/10) or the benchmarking range (198.18/15), fails every request until its
`default_base_url` is changed.

### Model lifecycle

A model may carry four lifecycle fields:

| Field | Meaning |
| --- | --- |
| `status` | `active`, `deprecated` or `retired`. A model without it is `active`. |
| `deprecated_at` | When the model was marked deprecated (RFC 3339). |
| `retires_at` | When the provider stops serving it (RFC 3339). Required for `deprecated` and `retired`. |
| `replacement` | The `value` of another `active` model of the same provider. |

These rules run with the rest of provider validation: on create, update and
custom save (`400`), and on a refresh, which refuses the whole publication. A
custom provider that breaks them is dropped from the merge, with a warning
naming it in the log. The catalog never deletes a model to retire it; only its
status changes. A refresh keeps a stored model the download omits when that
model is disabled (`"enabled": false`), or is `deprecated` or `retired`; it
drops an omitted model that is enabled and `active`.
`GET /api/v1/llm-providers` returns the fields as stored.

Dashboard model pickers label a deprecated model "deprecated, retires on
{date}" (the UTC date of `retires_at`). A retired model is not offered for a new
selection; a configuration that already uses it keeps showing it, labelled
"retired".

`GET /v1/pipes-model-lifecycle` lists the Surfaces that use a deprecated or
retired model, built from the [model usage](#model-usage) scan. Each entry has the
Surface's `tenant_id`, `pipe_id` and `pipe_name` and only the affected
`references`: each usage reference plus `model`, the lifecycle fields and a
`config_url`. A reference with a provider type matches that provider's model; one
without matches the model value only when every provider that marks it
deprecated or retired agrees on its lifecycle. `config_url` opens the LLM Surface
editor at the reference (`/llm/{id}?model_ref=<JSON Pointer>`), or the IDE Surface
editor (`/ide/{id}`) for a Catalogue member. It needs `pipes.view` and returns only
the Surfaces the caller may list.

The dashboard shows a warning strip above the LLM Surfaces list and **Needs
attention** on each affected row, a dashed amber ring on each affected builder
node, a popover above the LLM node that opens its panel, and a warning in the
LLM panel. It never suggests or switches to a replacement model; the builder
picks one and saves the Surface. Agent Stream never changes a model by itself.

#### Lifecycle notices

The Active instance gives staged notices a few minutes after startup, then every
24 hours, and after each catalog refresh that installs a publication. A notice
covers one Surface and one model it uses. It names the Surface, the model and the
retirement date, asks for another model without suggesting one, says before
`retired` that the Surface still works until that date, and links to the
configuration holding the model (`config_url`). It is sent at four stages, from
`retires_at`:

| Stage | When |
| --- | --- |
| `deprecated` | The model is `deprecated` and retires in more than 30 days. |
| `retiring_30_days` | 30 days or fewer before `retires_at`. |
| `retiring_7_days` | 7 days or fewer before `retires_at`. |
| `retired` | From `retires_at` on, or once the status is `retired`. |

A run sends only the stage a Surface and model are in now, so a model first seen
5 days before retirement gets `retiring_7_days`, not the earlier stages. Each
stage is sent once per Surface and model: the stages sent are recorded in
`model_lifecycle_notices.json` next to `llm.json`. While that record cannot be
read, no notice is sent. The stage is recorded after its notifications are created
and before its integration event fires, so a failed write fires no event; a run
after a partial failure skips users who already hold that stage's notification.
Recipients are the users who may manage the Surface:
its owner and every administrator, approved and not deleted. A Surface that uses
no deprecated or retired model gives no notice. The notification's `metadata`
holds `action: model_lifecycle`, `pipe_id`, `model`, `stage`, `retires_at`,
`replacement` (the catalog's, for integrations; the message does not name it)
and `config_url`; the Notifications page links to `config_url`.

Each stage also fires `model.deprecated`, `model.retiring` (both 30 and 7 days
before) or `model.retired` to the integrations the Surface maps to that event,
such as a webhook, once under the same record. Mappings in `[surface_defaults]
pipe_integrations` apply as for every other Surface event. Only Surfaces that map
these events, directly or through those defaults, receive them; the dashboard
notice reaches every affected Surface. See
[`INTEGRATIONS.md`](INTEGRATIONS.md#llm-surface-events).

#### Warnings and retirement

Saving a Surface that uses a deprecated or retired model succeeds, and the
dashboard shows a warning naming each model and its retirement date. A request to a
Surface that can dispatch to a deprecated model is served, and the Surface's log
gets a warning once a day per model.

From `retires_at` on (or once the status is `retired`), a request to a Surface
that can dispatch to that model is refused with `410 Gone`, code
`model_retired`. The message names the model and the `config_url` to change it,
and asks for another model without suggesting one. The `replacement` field still
carries the catalog's replacement for API callers:

```json
{ "error": { "message": "Model 'gpt-old' was retired on 2027-01-15 and can no longer be used. Choose another model for the Surface at /llm/p1?model_ref=...",
  "type": "invalid_request_error", "code": "model_retired",
  "model": "gpt-old", "replacement": "gpt-new", "config_url": "/llm/p1?model_ref=..." } }
```

The check covers the resolved Surface: the primary model, an enabled Judge,
jurors, Decider, the models of a switched-on Prompt Guard's switched-on PII
detectors and external guardrail, the cache embedder while the cache is on in
semantic mode, and failover and load-balancing targets even when switched off,
since per-request routing can still select them. A Variant is checked when a
request selects it, and a routing rule's inline target once it is chosen. A
chat or Sandbox request whose body names a `model` other than the configured one is also
checked for that model, under the Surface's provider, when the provider runs
the model a request names and the `model` override policy is not
`gateway_wins`.
Saving a Surface refuses a disabled model over the same targets, plus inline
routing targets while routing is on and each enabled Variant resolved; the two
checks share one list of the models a Surface can dispatch to
([`src/pipes/model_usage.rs`](../src/pipes/model_usage.rs)). The
check runs after source authentication and inbound policy, so a caller that
fails them gets that refusal, not the model's retirement details. The Sandbox
refuses such a request with `410 Gone` and the same message as plain text,
without the JSON body's `code`, `model`, `replacement` or `config_url`
([`src/pipes/api.rs`](../src/pipes/api.rs)). A drift evaluation of such a Surface
is refused too: an evaluation started on demand gets the same `410`, and a
scheduled one is skipped with a warning in the log. A realtime voice session is
closed with an `error` event carrying code `model_retired` and the same message.

### Model usage

`GET /v1/pipes-model-usage` lists the Surfaces that use each model, grouped by
tenant (`tenant_id`, `null` for appliance-wide) and then by model. It scans the
stored Surfaces on every call; nothing is indexed. `?model=<value>` (exact match,
1 to 512 characters) returns one model's Surfaces. Each reference names its
`kind` (`provider`, `ide_catalog_member`, `routing_target`, `prompt_guard_pii`,
`prompt_guard_external`, `judge`, `cache_embedder`, `juror`, `decider_router`,
`decider_candidate`, `decider_merger`, `failover_target` or
`load_balancing_target`), a JSON Pointer `path` into the stored Surface, and the
Variant `variant` when an override sets the model. Jury, Decider, failover and
load-balancing targets follow the Surface-save model check: a juror counts when it
and the Jury are enabled; the Decider counts when enabled, its router only with
the `route` strategy and its merger only when mirror mode merges; failover and
load-balancing targets count even when their block is off. A disabled Judge and a
disabled Variant are listed too, so a Surface that turns them back on is still
found. Deleted Surfaces are skipped. It needs `pipes.view` and returns only the Surfaces
the caller may list. After each install of a publication, automatic or not, the
appliance runs the same scan over every Surface and logs the number of tenants and
references.

### Refreshing the built-in catalog

When `llm_catalog.refresh_url` is set, the daily
[update check](#update-check) looks for a newer publication. In manual update
mode, the default, it tells catalog editors and installs nothing until one of
them runs a refresh. In automatic mode it installs each newer publication by
itself, unless the retirement guard holds it back for an operator. Only
appliances with `refresh_url` set, which by default means Atlas-managed ones,
check or install; without it, update `llm.json` by hand. An operator can run a
refresh at any time with `POST /api/v1/llm-providers/refresh`, which skips the
guard, and switch the mode with `PUT /api/v1/llm-providers/refresh/mode`. A
refresh body of `{"version_id": "..."}` installs only that publication: when the
source now serves another, the refresh answers `409` and installs nothing. The
body may also name the reviewed `publication_sequence` and `sha256`; when the
source serves another sequence or catalog under that `version_id`, the refresh
also answers `409`. Before either `409` answers, the appliance checks the source
again and records what it serves now as the pending publication, so **Update
available** and its review offer that one at once. If that check fails, the
`409` still answers, the failure is logged at `warn`, and the old pending
publication stays until the next check. On
Models > Built-in Models, holders of `llm_catalog.edit` see the installed
version and an **Automatically apply model list** strip to choose **Manual** or
**Automatic**. In manual mode, a pending publication shows **Update available ·
{version}**, which opens a review of the
models it adds, deprecates and retires and the Surfaces that use them, with an
install button that calls `POST /api/v1/llm-providers/refresh` with the reviewed
`version_id`, `publication_sequence` and `sha256`. The strip is hidden when `refresh_url` is unset. The dashboard has
no rollback control.

A refresh replaces the models and prices of built-in providers, so keep local
prices in a Surface's declared price or its `cost_tracking` override, and
local providers in `custom_llm.json`, which a refresh never touches.

- `llm_catalog.refresh_url` in `agent-stream.json` names a published catalog
  manifest. Absent or blank, the action is unavailable and
  `GET /api/v1/llm-providers/refresh` answers `available: false`. The same
  call answers `rollback_available`, which is `true` while `llm.json.bak`
  exists, `installed_version` (`null` while rolled back),
  `last_checked_at`, `update_mode` (`manual` or `automatic`) and `pending`:
  the newer publication the last check found that no install has accepted
  yet (`version`, `version_id`, `published_at`), or `null`.
- `PUT /api/v1/llm-providers/refresh/mode` with
  `{"update_mode": "manual" | "automatic"}` sets the update mode and answers
  the new status. Any other body answers `400`, and so does an appliance
  without `refresh_url`. The mode is stored as `update_mode` in
  `llm_catalog_review.json` next to `llm.json`, so it survives a restart; a
  record without it reads as `manual`. Every change logs a `WARN`
  `security_audit` event `llm_catalog_update_mode` with `actor_id`,
  `previous_mode` and `update_mode` ([OBSERVABILITY.md](OBSERVABILITY.md)).
  The request waits for a running refresh, so an automatic install that has
  not written anything yet sees a switch to manual and stops. A switch from
  manual to automatic with a publication pending installs it at once, in the
  background, through the daily check's guarded install: the same retirement
  guard, `security_audit` event and notices. A publication the guard refuses
  stays pending. The install takes only the pending publication: if the
  source serves another one by then, nothing is installed and the next daily
  check takes the new one up. A Standby installs nothing; the Active
  instance's next check does.
- `GET /api/v1/llm-providers/refresh/review` downloads the pending
  publication and runs the checks an install applies, without installing it,
  and answers `version`, `version_id`, `publication_sequence`, `sha256` (the
  catalog digest the manifest names), `providers` (per provider, the models
  it adds, each with its `status` and any `deprecated_at`, `retires_at` and
  `replacement`, and whether the provider is `installed` and `switched_on`),
  `new_model_count` (active new models of switched-on providers only; an
  install adds the others disabled), `removed_models` (installed models it
  newly marks deprecated or retired, and enabled `active` models a provider it
  lists omits, which the install removes; those carry `omitted: true` and
  `status: retired` with no dates, and come first) and `affected_pipes` (the Surfaces the
  caller may list that use them). A new provider whose id matches a custom
  provider is left out, as the install skips it. `affected_pipes` is empty
  unless the caller's role holds `pipes.view` and the access token used, if
  scoped, names it. A Surface reference that names no provider counts only
  when no other provider lists the same model. Each publication is
  downloaded once. It answers `404` while nothing is pending, `400` without
  `refresh_url`, `502` when the source serves a catalog that fails the
  checks, and `409` when the stored catalog stops the install.
- The URL is validated at startup (`LlmCatalogConfig::validate` in
  [`src/config/network.rs`](../src/config/network.rs)): it must be absolute,
  carry no credentials, use https and point at a public host. A plain http or
  private-network mirror needs `llm_catalog.allow_insecure_source: true`
  (default `false`); a URL naming a loopback, link-local or cloud metadata host
  is refused either way. Startup does not resolve the host; a name that resolves
  to such an address is refused by the refresh. A
  refused URL fails loading `agent-stream.json` (`NetworkConfig::load_from_file`).
- `POST /api/v1/llm-providers/refresh`
  ([`src/llm_catalog/refresh.rs`](../src/llm_catalog/refresh.rs)) checks each
  URL again before downloading it (`validate_service_endpoint_url`: http or
  https, no loopback, link-local or cloud metadata host or resolved address).
  Unless `allow_insecure_source` is set, both downloads go through
  `http_client::with_strict_validating_resolver`, which re-checks every
  resolved address at connect time against the
  [strict outbound policy](INTEGRATIONS.md#strict-outbound-policy). Neither
  follows a redirect. With `allow_insecure_source`, both downloads go through
  `http_client::with_service_endpoint_resolver` instead, which re-checks every
  resolved address at connect time but allows private ranges: loopback,
  link-local and cloud metadata addresses are still refused. Either way
  `HTTP_PROXY` and `HTTPS_PROXY` are ignored, so a mirror must be reachable
  directly. Over plain http the refresh also loses its
  integrity check: the `sha256` and `size_bytes` come from a manifest on the
  same host and channel, so anyone on the network path can serve a catalog of
  their own, or a manifest with a high `publication_sequence` that refuses
  every later publication until the sequence is reset. Use it only for a
  mirror on a network you trust.
  1. It downloads the manifest (10-second timeout, 64 KiB cap), sending the
     stored `ETag` as `If-None-Match`. A `304` reports `unchanged` while
     `llm.json` still matches; if `llm.json` changed during the refresh, the
     refresh answers `conflict` and the next one installs the publication
     again. The `ETag` is not sent while the record is marked rolled back or
     `llm.json` no longer matches the SHA-256 recorded when the publication
     was installed, and a `304` to a request without it is refused
     (`validation_failure`). The recorded SHA-256 is that of the file the
     refresh wrote, so an edit landing just after the install is not taken
     for the publication.
  2. It checks the manifest fields:

     | Field | Rule |
     | --- | --- |
     | `schema_version` | `1` |
     | `publication_sequence` | Positive. Lower than the accepted one, or equal with any other field changed: refused. More than 1,000,000 above the accepted one, or above 2^32 for a first publication: refused. Equal and unchanged: `unchanged`, unless the record is marked rolled back or `llm.json` no longer matches the installed SHA-256; then the publication installs again. |
     | `version_id` | Not empty, at most 128 characters, no control characters. One already used by another publication: refused. |
     | `version` | Not empty, at most 128 characters, no control characters. The release the catalog comes from, shown to the administrator. |
     | `catalogue_url` | https (http only with `allow_insecure_source`), same host and port as `refresh_url`, no credentials |
     | `sha256` | 64 lowercase hex characters |
     | `size_bytes` | 1 to 8 MiB |
     | `published_at` | RFC 3339 timestamp |

  3. It downloads `catalogue_url` (30-second timeout), reading no more than
     `size_bytes`, and refuses it unless its length equals `size_bytes` and
     its SHA-256 equals `sha256`. A longer catalog is a `hash_mismatch`, not a
     `transport_failure`.
  4. It records the publication in `llm_catalog_refresh.json` next to
     `llm.json`, marked rolled back, so a crash before step 6 installs it
     again on the next refresh.
  5. It validates the catalog against the schema (at least one provider,
     a `models` array on every provider, `enum_value`s unique ignoring case)
     and merges it into `llm.json`, copying the previous
     file to `llm.json.bak`. An install whose merge changes nothing keeps the
     existing backup (and writes one only when none exists). The new `llm.json` is written to a temporary
     file, flushed to disk and renamed into place, so the runtime never sees
     a partial catalog:
     - A provider already stored takes only `models`, `endpoints`,
       `endpoint_parameters` and `description` from the download. A field the
       download omits is removed; a provider without `models` is refused, so
       a download cannot strip a provider's models and prices. If `llm.json`
       holds two providers whose `enum_value`s differ only in case, the
       refresh is refused until one is removed. Everything else stays as stored, including
       `name`, `enabled`, `default_base_url`, `api_version_prefix`,
       `api_schema`, the `api_key_*` fields and
       `requires_forward_caller_token`, so a published file cannot change
       where or how a provider key is sent. Administrator changes to models
       and prices of a built-in provider are replaced, apart from each
       model's `enabled` switch; keep local prices in a Surface's declared
       price or `cost_tracking` override and local providers in the custom
       catalog, which a refresh never touches. Each install keeps the
       catalog it downloaded in `llm_catalog_published.json` next to
       `llm.json` (readable by the appliance's user only); the next install
       compares the stored models with it and lists the local edits it
       replaces in the catalog editors' installed notice. A rollback removes
       the file, so the install after it lists none.
     - Each model keeps the `enabled` switch of the stored model with the
       same `value`, so a refresh never turns on a model that was turned off
       and never turns off one an administrator has. A model new to a
       provider stored with `enabled: false` is added with `enabled: false`.
       A stored model with `enabled: false` is kept even when the download
       omits it or sends `models: []`, since the model gate allows a model
       the catalog does not list.
     - A provider only in the download is added with `enabled: false`, and
       each of its models too, after its `default_base_url` passes the
       public-address check a new provider gets. Its models stay off across
       later refreshes until an administrator enables them. It is also marked
       `added_by_refresh`, and while it carries that marker a Surface naming
       any of its models is refused, listed or not, even one whose own
       `enabled` switch was turned on. The save checks
       every target that can receive traffic: the primary model, an enabled
       Judge, juror, Decider router, candidate or merger, every failover or
       load-balancing target whether or not that block is turned on (a
       request can still route to one), and, while the Router is on, an
       inline routing target, including one whose rule names a blank
       Variant, on the base and on
       each enabled Variant. Saving the provider
       with `enabled: true` approves it and clears the marker; from then on an
       unlisted model is allowed as for any other provider, and each listed
       model still needs its own `enabled` switch. The server sets the marker,
       never the request body. In the dashboard, the provider's page shows
       **Enable provider and models** while it awaits approval; it saves the
       provider with `enabled: true` and every listed model switched on. One
       that lists no models is refused.
     - A provider only in the download whose `enum_value` matches any entry
       of `custom_llm.json` (ignoring case, valid or not) is skipped with a
       warning and named in `skipped`. While `custom_llm.json` exists but
       cannot be read or parsed, a download that adds providers is refused
       with `409`.
     - A provider only in `llm.json` is kept.
  6. It completes the record: the accepted manifest, its `ETag`, every
     `version_id` seen and the SHA-256 of the installed `llm.json`, no longer
     marked rolled back. A later edit of `llm.json`, by hand or through the
     API, or a restore from outside makes the next refresh install the
     publication again. If this write fails, the
     catalog stays installed, a warning is logged, and the next refresh
     installs the publication again.

  The record is written the same way as `llm.json`. An unreadable record
  refuses every refresh until it is fixed or removed, and is logged at
  `error` at startup. Removing the record resets rollback protection: the
  next refresh accepts any publication, older ones included. Restore a
  known-good copy from backup, or remove it only after confirming the
  current publication at the source. To recover from a wrong
  `publication_sequence`, use the reset route below instead. A refreshed catalog (`llm.json.bak` present) with no
  accepted publication on record logs a warning, since any publication is
  then accepted. If the record cannot be written in step 4, the refresh
  fails with `storage_failure` and nothing changes. If step 5 fails, the
  record is put back as it was. While `llm.json` cannot be read, the runtime
  keeps the last catalog it read.

  Any refusal or failed download leaves the catalog and the record
  untouched. One refresh or rollback runs at a time; a rollback waits for a
  running refresh. Each attempt counts in
  `agent_stream_llm_catalog_refresh_total` by `result` (`updated`,
  `unchanged`, `transport_failure`, `validation_failure`,
  `rollback_rejection`, `hash_mismatch`, `storage_failure`, `conflict`, and
  for the automatic install `retirement_guard`, `manual_mode` and
  `superseded`);
  `agent_stream_llm_catalog_publication_sequence` is the accepted sequence.
  A refusal caused by what the source served, or by what its host resolves
  to, answers `502` with the reason; `hash_mismatch` and `rollback_rejection`
  are logged at `error`, the rest at `warn`. A source refused by the address
  policy answers a fixed message; the host and address go only to the log.
  A refusal caused by the stored catalog (`conflict`: `llm.json` not valid
  after the merge, for example two ids that differ only in case; the catalog
  changed during the refresh; an unreadable `custom_llm.json`) answers `409`
  with the reason. A `storage_failure` answers `500` with a fixed message and
  logs the file and cause. No error names the manifest or catalog URL, so a
  credential in its query string stays out of the response and the log.
  Without `refresh_url` the refresh answers `400`.

  A successful refresh answers `200` with the catalog `version` and
  `publication_sequence`, and `outcome`:

  | `outcome` | Other fields |
  | --- | --- |
  | `updated` | `providers` (built-in providers after the merge), `added` (providers added disabled), `skipped` (ids skipped for matching a custom provider), `backup` (`true`) |
  | `unchanged` | None |

  Upgrading from 1.0.2 or earlier: a refresh on those versions replaced
  `llm.json` whole, so it could have changed where a built-in provider's key
  is sent, and later refreshes keep what it wrote. Before sending traffic,
  compare `llm.json` with the shipped seed
  ([`config/examples/llm.example.json`](../config/examples/llm.example.json))
  and correct:
  - a built-in provider's `default_base_url` that differs from the seed;
  - an `endpoints[].path` that does not start with a single `/` (it is used
    as a full URL);
  - a built-in provider not in the seed that you did not add yourself,
    including any whose `enum_value` matches a provider in `custom_llm.json`
    (it hides the custom one), and its enabled models.

  At startup the appliance logs a warning for each built-in provider with a
  non-relative endpoint path or an `enum_value` that matches a custom
  provider.
- `POST /api/v1/llm-providers/refresh/rollback` restores `llm.json.bak`. It
  keeps the accepted publication in `llm_catalog_refresh.json`, so a later
  refresh still refuses an older one, but marks it rolled back and drops its
  `ETag`, so the next refresh downloads and installs the accepted publication
  again instead of reporting `unchanged`. It does so whether or not
  `refresh_url` is set. If the record cannot be read or updated, the rollback
  fails and the catalog stays as it was. The dashboard has no rollback
  button; call the endpoint directly. A rollback holds until the next
  publication: the daily check installs only a higher sequence.
- `POST /api/v1/llm-providers/refresh/reset` with
  `{"publication_sequence": N}` recovers an appliance that a wrong or hostile
  publication pinned to a high sequence. N must be positive and lower than
  the accepted sequence. The next refresh then accepts a publication with a
  sequence of N or more, within the same 1,000,000 step. Every `version_id`
  already seen stays refused, the pinned one included, so the reset cannot
  install an earlier publication again; the publisher issues a new one. The
  catalog itself is unchanged. The answer is
  `{"previous_sequence", "publication_sequence"}`; `404` when no publication
  was accepted, `400` for an N out of range. Every attempt, refused or not,
  is logged as a `security_audit` event `llm_catalog_sequence_reset` with
  the caller ([OBSERVABILITY.md](OBSERVABILITY.md)).

### Update check

When `llm_catalog.refresh_url` is set and the notification store is
available, a background task
([`src/llm_catalog/update_check.rs`](../src/llm_catalog/update_check.rs))
checks the manifest a few minutes after startup, then every 24 hours. In
automatic update mode it installs a newer publication by itself; in manual
mode, the default, it waits for a catalog editor. Each wait adds a random delay of up to
an hour (two minutes for the first check), so appliances do not reach the
source at the same moment. The interval is fixed; there is no setting for it.
Only the Active instance checks and installs; a Standby looks again every five
minutes whether it has become Active, so a promoted instance runs its first
check within five minutes.

- The check downloads the manifest only, with the same transport rules and
  manifest checks as a refresh. It sends its own `ETag` as `If-None-Match`,
  kept apart from the refresh's, so a check never makes a refresh skip its
  download. Each successful check records its time as `last_checked_at` in
  `llm_catalog_review.json` next to `llm.json`.
- A valid publication the refresh would accept with a higher sequence than
  the accepted one, or the first, is recorded as pending in
  `llm_catalog_refresh.json`. Without a higher sequence nothing is installed,
  so a rollback holds until the next publication. An older, changed or reused
  publication is refused and logged at `warn`, as by a refresh.
- In manual mode the pending publication gives each holder of
  `llm_catalog.edit` an `available` notice, once per publication: a later
  check that finds the same publication gives none, and a newer one gives
  its own. The announced publication (`publication_sequence` and
  `version_id`) is recorded as `announced` in `llm_catalog_review.json`, so
  a notice a user deleted is not given again. Nothing is installed until a catalog editor runs
  `POST /api/v1/llm-providers/refresh`, which installs without the
  retirement guard. If the stored mode cannot be read, the check counts it as
  manual.
- In automatic mode the pending publication is installed at once through the
  refresh path above, with all its checks and merge rules. A switch from
  manual to automatic runs the same install for a publication already
  pending, without waiting for the next check. Before it writes anything,
  the install reads the mode again; if it was switched to manual, the
  install stops, is counted as `manual_mode`, and the publication is
  announced as in manual mode. If the source now serves a publication other
  than the pending one, the install stops, is counted as `superseded`, and
  the next check takes the new publication up.
- Before an automatic install writes anything, the retirement guard runs on the downloaded
  catalog ([`src/llm_catalog/guards.rs`](../src/llm_catalog/guards.rs)): the
  install is held back when a model an existing Surface uses becomes retired,
  or gets a `retires_at` less than 14 days after the install, and the stored
  catalog had it neither retired nor due within 14 days. The Surfaces are
  found with the model usage scan. A retirement 14 or more days out installs,
  and the lifecycle notices then warn the Surface owners. Price changes never
  hold an install back.

  A held-back publication leaves `llm.json` and the record unchanged and is
  counted as `retirement_guard` in
  `agent_stream_llm_catalog_refresh_total`. It stays pending, so the next
  daily check tries again. An operator installs it on purpose with
  `POST /api/v1/llm-providers/refresh`, which skips the guard.
- Every automatic install and every guard refusal logs a `WARN`
  `security_audit` event `llm_catalog_auto_install` with `outcome`
  (`installed` or `retirement_guard`), `version_id`,
  `publication_sequence`, `catalog_sha256` and
  `actor_id` `system:auto-install` ([OBSERVABILITY.md](OBSERVABILITY.md)).
- After an install, whether automatic or through
  `POST /api/v1/llm-providers/refresh`, every unread model list notification
  below the accepted sequence, and every one at it except its installed
  notice, is marked read for every user, the installed notice is given, and
  the model usage scan and lifecycle notices run. A refresh that answers
  `unchanged` only marks those notifications read, so the installed notice of
  the accepted publication stays unread.
- Model list notifications have type `system` and metadata `action`
  (`llm_catalog_update`), `outcome`, `version` and `version_id` (each trimmed,
  control characters removed, at most 64 characters), `publication_sequence`,
  `published_at` and `models`; no URL or hash from the manifest. Each user gets
  one per publication (`publication_sequence` and `version_id`, so a new
  publication after a sequence reset gets its own) and outcome; a user who
  deleted one gets it again on the next check that gives it, except an
  `available` notice, which the check gives once per publication.

  | `outcome` | Recipients | Content |
  | --- | --- | --- |
  | `installed` | Every approved, not deleted dashboard user | Title "Model catalog updated to v{version}"; text "Model catalog v{version}, published {date}, was installed automatically." ("was installed." for `POST /api/v1/llm-providers/refresh`). `models`: installed models the list newly marks deprecated or retired, and enabled `active` models it omits, which the install removed. For holders of `pipes.view`, when Surfaces use one of those models, the text adds "Surfaces on this appliance are unchanged and still working.", says action is needed, and asks the user to choose another model before the retirement date without suggesting one. A removed model is said to have been "removed from the model list" and has no date, so it is listed after the dated ones. Models are listed earliest `retires_at` first. With one Surface, the text names it, the model and the date. With up to 5 Surfaces, it names the Surfaces using each model and that model's date. With more, it gives a Surface count and date for the first 3 models, then how many more models are retiring. `link` is `/llm`, the LLM Surfaces list. When no Surface is affected, the text adds "No Surface on this appliance is affected. No action needed." and carries no `link`. Holders of `llm_catalog.edit` also get `overwritten` (`provider`, `model`, `field`): local edits to built-in models the install replaced. |
  | `available` | Approved, not deleted holders of `llm_catalog.edit` | Manual mode only. Title "New model list {version} available"; the text says the list is not installed until a catalog editor installs it with `POST /api/v1/llm-providers/refresh`, and that Surfaces keep their configured models. |
  | `held_back` | Approved, not deleted holders of `llm_catalog.edit` | `reason` (`retirement`), `models` that tripped the guard and `surfaces`. |
  | `failed` | Approved, not deleted holders of `llm_catalog.edit` | The text names what stopped the install. |

  `link`, `surfaces` and any mention of Surfaces appear only when the
  recipient's role holds `pipes.view` under the RBAC configuration. Lists are
  capped at 20 entries. The installed notice stands in for the deprecated-stage
  [model lifecycle notice](#model-lifecycle) of the models it names (with more
  than 5 Surfaces, only the first 3 models; the others keep their own
  deprecated-stage notice): the
  lifecycle run after the install records that stage as given and fires its
  `model.deprecated` integration event without a notification of its own. The
  30-day, 7-day and retirement-day notices are unchanged, and a model the
  install moves straight to one of those stages gets that stage's notice.
- A failed install (a hash mismatch, a refused publication, a transport
  error, a storage failure or a conflict) leaves the catalog as it was and is
  not retried before the next daily check. A failed check leaves the catalog
  and the pending publication as they were. Each check counts in
  `agent_stream_llm_catalog_check_total` by `result` (`update_available`,
  `up_to_date`, `not_modified`, `transport_failure`, `validation_failure`,
  `rollback_rejection`, `storage_failure`).
  `agent_stream_llm_catalog_available_sequence` is the newest sequence the
  source served; compare it with
  `agent_stream_llm_catalog_publication_sequence` to find appliances that are
  behind, for example while a publication is held back.
- Accepted risk: an automatic install trusts the publication host alone. The
  manifest and catalog are unsigned; TLS to `refresh_url` and the SHA-256 in a
  manifest served from the same host are the only checks. Whoever controls
  that host, the account behind it or the publishing CI can change, on every
  appliance in automatic update mode and within about 25 hours (the daily
  check plus up to an hour of jitter), the models and prices of built-in
  providers within the price limits, their endpoints, and model retirement
  dates, subject only to the retirement guard. Recovery is a rollback
  (`POST /api/v1/llm-providers/refresh/rollback`) on each appliance plus a sequence
  reset once a good publication is out. Signed publications are not
  implemented.

### Routes and permissions

Routes are in [`src/llm_catalog/router.rs`](../src/llm_catalog/router.rs).
Every route, reads included, needs the `llm_catalog.edit` RBAC feature
(`Feature::LlmCatalogEdit`, administrator by default; a token's permission
allow-list must name it), because the catalog prices every call no Surface
prices itself and its model switches decide what Surfaces may call. Surface
editors read the providers they pick from through `GET /v1/pipes/config` instead,
and the dashboard shows the **Models** page only to holders of
`llm_catalog.edit`.

| Method and path | Purpose | Feature |
| --- | --- | --- |
| `GET /api/v1/llm-providers` | The merged catalog | `llm_catalog.edit` |
| `GET /api/v1/llm-providers/{enum_value}` | One provider | `llm_catalog.edit` |
| `POST /api/v1/llm-providers` | Add a built-in provider | `llm_catalog.edit` |
| `PUT`, `DELETE /api/v1/llm-providers/{enum_value}` | Change or remove one | `llm_catalog.edit` |
| `GET /api/v1/llm-providers/custom` | The raw custom document and its parsed providers | `llm_catalog.edit` |
| `PUT /api/v1/llm-providers/custom` | Replace the custom document | `llm_catalog.edit` |
| `GET /api/v1/llm-providers/refresh` | Whether refresh is configured, whether a backup can be restored, the installed and pending publications, the last check and the update mode | `llm_catalog.edit` |
| `POST /api/v1/llm-providers/refresh` | Install from `refresh_url` now, without the automatic install's retirement guard | `llm_catalog.edit` |
| `PUT /api/v1/llm-providers/refresh/mode` | Set the update mode, `manual` or `automatic`; a switch to automatic installs a pending publication behind the retirement guard | `llm_catalog.edit` |
| `GET /api/v1/llm-providers/refresh/review` | What the pending publication adds, deprecates and retires, and the Surfaces it affects | `llm_catalog.edit` |
| `POST /api/v1/llm-providers/refresh/rollback` | Restore the backup | `llm_catalog.edit` |
| `POST /api/v1/llm-providers/refresh/reset` | Lower the accepted publication sequence | `llm_catalog.edit` |

Every write checks each model's and endpoint's `cost_per_1k_input` and
`cost_per_1k_output` (`validate_catalog_prices` in
[`src/llm_catalog/store.rs`](../src/llm_catalog/store.rs)): 0 to 100 USD per
1K tokens.

## Model discovery

`GET {route}/v1/models` on an LLM Surface is answered by Agent Stream from the
Surface's own configuration, with no provider call (`serve_models_list` in
[`src/pipes/handlers/http_handlers.rs`](../src/pipes/handlers/http_handlers.rs)).
It returns an OpenAI model list: the base model plus each Variant's model,
deduplicated, with `owned_by` set to the provider type.

```json
{ "object": "list", "data": [
  { "id": "gpt-4o", "object": "model", "created": 1750000000, "owned_by": "openai" },
  { "id": "gpt-4o-mini", "object": "model", "created": 1750000000, "owned_by": "openai" }
] }
```

It reads only the Surface configuration: no source auth, policy or team gate
runs for it. On an IDE Surface the same path returns the caller's filtered
menu instead; see [IDE_SURFACES.md](IDE_SURFACES.md#model-discovery).

## Non-chat endpoints and passthroughs

The data plane is one wildcard route per Surface, so the path after the
Surface's route reaches the executor as the *path suffix*. On a provider that
appends it, a call to `{route}/v1/embeddings` is sent to
`{base}/v1/embeddings`, or under the provider's own
[API version prefix](#api-version-prefix) where a catalog provider names one.
A provider with a fixed endpoint ignores the suffix and stays chat-only.

| Request | How it runs |
| --- | --- |
| JSON endpoints: chat, embeddings, moderations, rerank, image generation | The full pipeline, like chat. |
| `POST /v1/audio/speech` (text to speech) | Every handler gate, then the request-side executor stages, then a binary passthrough. |
| `POST /v1/files`, `/v1/audio/transcriptions`, `/v1/audio/translations` with `multipart/form-data` | Upload passthrough. |
| `GET` under `/v1/batches` or `/v1/files` | GET passthrough. |
| `GET /v1/models` | Answered locally; see [Model discovery](#model-discovery). |

Audio and image specifics (formats, sizes, realtime) are in
[MODALITIES.md](MODALITIES.md).

### Usage on non-chat responses

The response parser (`parse_auto` in
[`src/pipes/parsers/llm_parser.rs`](../src/pipes/parsers/llm_parser.rs)) reads
`usage.prompt_tokens` and treats a missing `completion_tokens` as zero, so
embeddings bill input only. A response with no `usage` block (moderations,
rerank) is metered as zero tokens when the path suffix is not
`/chat/completions`; a chat completion without usage is still an error (502).

Request-side chat stages are inert on these bodies by construction: pattern
guards read `messages`, and parameter rules only inject a model's catalog
`required_params`.

### Binary passthrough (text to speech)

`is_binary_endpoint` (a suffix ending in `/audio/speech`) routes the request to
`PipeExecutor::execute_binary`, which:

1. refuses a path that does not decode to a speech endpoint on a provider that
   appends it (`binary_endpoint`), on every key, with 400
   `binary_endpoint_unsupported` (a fixed-endpoint provider would receive it at
   its chat endpoint);
2. runs the circuit breaker, rate limit, request Prompt Guard and request
   Expert Witnesses;
3. prepares the base provider, applies the SSRF guard, budget, metering and
   shared-credential checks, and sends;
4. returns the upstream bytes verbatim with the upstream `Content-Type`.

Response-side stages do not apply, and a binary response is never stored in
the response cache. Pricing is under
[Text to speech](#text-to-speech).

### Upload passthrough

A `multipart/form-data` POST to `/v1/files` or a speech-to-text endpoint goes
to `proxy_file_upload`: source auth, the inbound policy gate and the team gate
run, then `execute_upload` forwards the body verbatim and returns the
provider's JSON. There is no JSON body, so model checks and guards are inert.

### GET passthrough (batches and files)

A `GET` on a Surface route normally serves the dashboard's single-page app.
Before that fallback, `handle_pipe_health` matches the longest route and, when
`is_proxyable_get_path` holds, hands the request to `proxy_api_get`:

- the suffix must contain `/v1/batches` or `/v1/files`;
- a suffix with a `.` or `..` segment, or with `%`, `;`, `\` or a control
  character anywhere, is never proxied, because a decoding proxy or servlet
  container could resolve it to another endpoint, and a URL parser drops tab,
  CR and LF before it resolves dot segments.

`proxy_api_get` runs source auth, the inbound policy gate (appliance-wide and
Surface policy, with VP evidence) and the team gate, in chat's order. The
policy input carries `http.method: "GET"`, the raw path, `action: "dispatch"`
and `resource.surface_type`; there is no body, so no `resource.model`.
`execute_get` then runs the circuit breaker, rate limit, provider auth and the
SSRF guard and returns the upstream bytes with their `Content-Type`, including
binary `/content` downloads. There are no guards and no metering.

`POST /v1/batches` (create) is an ordinary JSON call on the buffered path.

On a platform key under a budget, batches, uploads and polls are refused by the
metering rule; on a credential the tenant does not own, reads and uploads are
refused by the shared-credential rule. See
[Unmetered endpoints](#unmetered-endpoints) and
[Shared operator credentials](#shared-operator-credentials).

## Upstream headers

An upstream sometimes authenticates the gateway separately from the model: a
mesh ingress, a reverse proxy, or a tunnel with its own ingress key. Upstream
headers let any provider type send that second credential alongside the
provider's own key.

Each entry is `UpstreamHeader { name, secret_id }`. The value is resolved from
the secrets store at request time and is never stored on the Surface.

```json
"upstream_headers": [
  { "name": "x-asp-api-key", "secret_id": "ingress-key" }
]
```

`PipeExecutor::append_target_headers` adds them inside
`resolve_provider_headers`, the single point every buffered, streaming,
Microsoft 365 Copilot and Decider-candidate send goes through.

### Per-target headers

Every LLM target carries its own list in `LLMTarget.headers`
([`src/pipes/judge_jury/config.rs`](../src/pipes/judge_jury/config.rs)), sent
with every call to that target and nowhere else:

| Caller of the target | How its headers are attached |
| --- | --- |
| Judge (LLM and moderation mode), Jurors, Decider router | `build_target_headers` in `src/pipes/judge_jury/executor.rs` |
| Route Candidate, Summariser merger | `resolve_provider_headers` with the target's own list |
| Comparer or Summariser Candidate | `run_candidate_upstream` |
| Failover, load-balancing, per-request routing and inline routing-rule targets | `clone_with_failover_target`, which puts the target's own `headers` and `pricing` on the copy |

A Candidate that names exactly the base provider still sends its own list,
never the base's. The executor cache key (`effective_target_identity` in
`src/pipes/handlers/http_handlers.rs`) hashes the upstream's headers and price
with its `pipe_type`, so an inline routing target that differs from the base
only in its headers never shares the base's executor.

### Headers stay with their upstream

Upstream headers are that upstream's credential, so they never reach another
upstream:

- `surface_headers_for` returns `PipeConfig.upstream_headers` only for a
  provider equal to the Surface's own `pipe_type`.
- A failover, load-balancing or per-request routing target gets its own
  headers from `clone_with_failover_target`; a Decider target passes its own
  list explicitly.
- A Variant that overrides `pipe_type` gets no upstream headers unless it
  declares its own. The field is Variant-overridable and replaced wholesale.

Headers are also bound to the **origin** they were configured for.
`resolve_provider_headers` (through `TargetHeaders`, which pairs a list with
its endpoint) and `build_target_headers` check the URL the call is about to
use; if its scheme, host or port differs, `upstream_headers::ensure_same_origin`
refuses the call with the generic `HEADERS_OFF_ORIGIN` error.

Some provider types (`anthropic`, `gemini`, `cohere`, `together_ai`,
`replicate`) ignore `endpoint_url` and always call their vendor's host. For
those, `clone_with_failover_target` carries a target's headers only when
`provider_calls_target_endpoint` holds, and save-time validation refuses
headers on any target whose provider would not call its own `endpoint_url`.

Every HTTP client that sends upstream headers refuses redirects
(`http_client::with_service_endpoint_resolver` for the Judge, Jury and Decider, and the
executor's buffered and streaming clients): reqwest strips `Authorization` on
a cross-origin redirect but not a custom header.

### Save-time validation

`LLMHandler::validate_config` checks the base config, every Variant and every
target's `headers` (the error names the target). It refuses:

- a name that carries a credential: `authorization`, `proxy-authorization`, `api-key`,
  `x-api-key`, `x-goog-api-key`, `anthropic-version`;
- a gateway-owned `x-agent-stream-*` name;
- a hop-by-hop or entity header;
- a malformed name, validated exactly as sent (surrounding whitespace is
  refused, not trimmed);
- a duplicate name, an entry with no secret reference, or more than 16
  entries.

The tenancy check (`src/identity/handlers/pipe_tenancy.rs`) takes every header's
secret on the base, every target and every Variant from `secret_bindings`
(see [Who may choose where a stored secret is sent](#who-may-choose-where-a-stored-secret-is-sent)),
so a tenant cannot name another tenant's secret.

### Missing secrets fail the call

An unresolvable secret fails that call before it is sent; dropping a header the
upstream requires would turn a configuration error into an opaque 401. The
caller and the governance failure record get only the generic
`upstream_headers::CREDENTIAL_UNAVAILABLE` message, for a header and the
provider key alike. The secret reference goes to the log line only
(`credential_unavailable`).

### Dashboard

The **Upstream Headers** card on the Surface's LLM config tab edits
`upstream_headers`, per Variant, following the server's resolve rules: absent
under a `complete` override or an upstream swap means none; absent on a sparse
same-upstream Variant means inherited. A half-filled row is dropped rather than
failing the save. Target `headers` ride inside the target objects unchanged.

## Secret references

A Surface's secret reference may be a secret's internal `id` or its public
`secret_id`. `crate::secrets::resolve_reference` resolves it: internal id first
(store-generated, so no tenant can shadow it), then public id. It is the only
resolver of a Surface's references, used by the save-time tenancy check
(`authorize_secret_reference`, which also requires a scoped token to admit the
resolved secret's public `secret_id`), the tenant-ownership scan
(`add_reference`), the saved-Surface connection test (`test_pipe`, gated on
`pipes.execute`: it sends the saved key only to the saved endpoint), the PII
detector test (`detector_test`: a test with a key requires the saved Surface,
uses only a detector saved there with the same provider, endpoint, model and key
(`saved_detector`), never a key reference from the request alone, resolves it
through `resolve_authorized_secret` with the Surface's tenant as owner, and
refuses internal endpoints because it returns the reply:
`validate_strict_service_endpoint_url` before the call, and the call through
`http_client::with_strict_validating_resolver`, which follows no redirect and
re-checks every DNS answer), the periodic health check (`perform_pipe_health_check` in `src/pipes/manager.rs`)
and every request-time path. So a request only ever sends the secret that was
checked.

Integrations reference secrets through `<key>_secret_id` and `headers_secret_id` in their
`configuration`, checked on save by the same `authorize_secret_reference` and resolved at
every delivery through `SurfaceSecrets` for the integration's tenant. Pairing a secret with
a new destination, on save or on test, also needs `secrets.view`; see
[`INTEGRATIONS.md`](INTEGRATIONS.md#secrets-in-integration-configuration).

### Request-time resolution

Every request-time resolver goes through `SurfaceSecrets`
([`src/secrets/mod.rs`](../src/secrets/mod.rs)), built with the Surface's own
`tenant_id`: `PipeExecutor` (`resolve_secret`); the Judge, Jury and Decider
(`execute_judge`, `execute_jury`, `execute_decider`); realtime voice safety and
the realtime relay; the semantic cache and drift embedders; and API-key source
auth (`get_cached_secret`, whose cache keeps each secret's tenant and re-checks
it on every hit).

`SurfaceSecrets::resolve` re-checks the resolved secret with
`can_reference(surface tenant, secret tenant)` and fails the call closed
otherwise. A public `secret_id` freed and re-registered by another tenant is
therefore never sent for, or accepted by, a Surface that may not use it.

### Who may choose where a stored secret is sent

Each secret a Surface sends goes to one destination, so whoever pairs them chooses
who receives the value
([`src/identity/handlers/pipe_secret_bindings.rs`](../src/identity/handlers/pipe_secret_bindings.rs)).
`secret_bindings` is the single walk over every outbound secret site of a resolved
view: the provider key and upstream headers (to the provider's `get_endpoint`), every
`LLMTarget` key and header (Judge, jurors, Decider router, candidates and Mirror
merger, failover, load-balancing and routing targets), the Prompt Guard external
guardrail and PII detectors, expert-witness guardrails, the cache and drift embedders,
and the web-search engine. Source-authentication secrets only check inbound callers and
are not included. The tenancy reference check (`pipe_tenancy`) takes its secret
references from the same walk.

A destination is who receives the key, not every character of the URL:

- Gemini, Replicate, Hugging Face, Azure OpenAI and Claude on Bedrock build the model,
  deployment or API version into the URL, so their destination is the URL's origin
  (scheme, host and port). Changing the model there is not a new destination.
- Every other provider keeps the full endpoint, path included, because the editor chooses
  the path and a shared gateway host can route by it.
- An `LLMTarget`'s destination is its configured `endpoint_url` template plus the origin
  of `resolved_endpoint`, so a model change counts only when a `{model}` in the host moves
  the key.

On every save path, `authorize_secret_binding_change` requires `secrets.view` (role,
and a token's permission allow-list must name it, through `PipeCaller::holds`, shared
with the pricing rule) when the save adds a (secret, destination) pair the stored
Surface and its Variants lack: a new key reference, or a new endpoint for a referenced
key. Keeping or dropping pairs needs nothing, so an editor can still change everything
else, and a tenant's token is exempt for secrets its own tenant owns. Because the
pairing is held here, the saved-Surface connection test and the keyed PII detector
test, which only send a saved key to its saved destination, need no more than running
or editing the Surface.

Pairs saved before this rule existed stay approved, so at startup the appliance logs every
stored pair once, for the base and every Variant: one `security_audit` line with
`event = "stored_secret_binding"`, the Surface's `pipe_id` and `tenant_id`, the
`secret_reference` (never the value) and the `destination` with any URL credentials,
query and fragment removed (`stored_bindings` / `log_stored_bindings`). Operators review
this list before rotating keys, because a rotated key keeps its reference and goes to the
same destination.

### Secret routes

The secrets API ([`src/secrets/router.rs`](../src/secrets/router.rs)) limits every read to
the caller's tenant and, for a resource-scoped token, to secrets inside its namespace:

| Route | Purpose | Permission |
| --- | --- | --- |
| `GET /api/v1/secrets` | List secrets, without values | `secrets.view` |
| `POST /api/v1/secrets/new` | Create a secret | `secrets.edit` |
| `GET /api/v1/secrets/settings` | `secret_types` and `reveal_values` from the `secrets` block of `agent-stream.json`, as loaded at startup | `secrets.edit` |
| `GET /api/v1/secrets/tag/{tag}` | List the secrets carrying a tag, without values | `secrets.view` |
| `GET /api/v1/secrets/{id}` | Read one; the value only while `secrets.reveal_values` is on (see [Reading a secret back](#reading-a-secret-back)) | `secrets.view` |
| `PUT /api/v1/secrets/{id}` | Update one | `secrets.edit` |
| `DELETE /api/v1/secrets/{id}` | Delete one | `secrets.delete` |

### Secret updates and deletes

Updating or deleting a secret through `PUT` or `DELETE /api/v1/secrets/{id}`
([`src/secrets/handlers.rs`](../src/secrets/handlers.rs)) does two things, so
the next request uses the stored value:

- clears the secret's entries, by internal and public id, from the shared
  secrets cache that API-key source auth reads (`clear_secret_cache`; entries
  otherwise live 60 seconds);
- drops every cached Surface executor (`pipes::cache::invalidate_executors`).
  An executor keeps every upstream secret it has resolved (provider keys,
  Judge and Juror keys, upstream header secrets, search engine keys) for as
  long as it is cached; the next request rebuilds it from the stored values.

### Reading a secret back

`secrets.reveal_values` in `agent-stream.json` (default `true`) controls
whether a stored value can be read back. With it `false`,
`GET /api/v1/secrets/{id}` answers the record without its value and the
dashboard's secret editor does not offer to show it; values can still be set
and replaced. It also stops anyone pointing an integration's secret reference at
a new destination, since that would send the value to a host they chose, except a
reference to the URL the integration's type delivers to, whose value only reaches that
URL's host, when nothing else secret or routing goes with it; see
[`INTEGRATIONS.md`](INTEGRATIONS.md#secrets-in-integration-configuration).

**Accepted remaining risk, for Surfaces.** `reveal_values: false` does not stop a
`secrets.view` holder from obtaining a value through a Surface: they may still pair the
secret with a host they control
(see [Who may choose where a stored secret is sent](#who-may-choose-where-a-stored-secret-is-sent))
and read it from the request the Surface sends there. `secrets.view` is
administrator-only by default, so this is accepted. Grant it only to people who may hold
the values. Integrations are stricter: with `reveal_values: false` no one may pair a
secret other than the URL the integration's type delivers to with a new integration
destination, and a tenant's own token still needs `secrets.view` to do it.

**Accepted remaining risk, for integrations.** With `reveal_values: false`, a
`secrets.view` holder who references a URL secret as an integration's URL learns that
URL's host and port: the save pins them and the response returns them. The rest of the
value is never returned, and the request is refused if anything else secret or routing
goes with it, or if a saved signing secret would follow a moved destination; see
[`INTEGRATIONS.md`](INTEGRATIONS.md#secrets-in-integration-configuration).

**Accepted remaining risk, for integration answers to callers without `secrets.view`.**
A caller with `integrations.edit` but without `secrets.view` cannot learn why a saved
reference fails, but still learns whether it works: a rename, test or trigger of an
integration whose references still resolve to the pinned destination succeeds, while one
whose secret moved, no longer holds an allowed URL or is gone gets the one `403` (or, for a
trigger, the fixed `500` message). Hiding that would mean refusing every save, test and
trigger of a referenced integration to such a caller, so it is accepted; see
[`INTEGRATIONS.md`](INTEGRATIONS.md#publishers).

### Reference shape

- A reference that is not shaped like an id (`is_reference_shaped`: 1 to 256
  letters, digits, `-`, `_` or `.`, never `..`) resolves to nothing without
  reaching a store.
- A new secret's `secret_id` must have the same shape (`validate_secret_id`,
  checked by `create_secret` and `FilesystemSecretsStore::create`).
- At startup `report_unreferenceable_secrets` logs the id of every stored
  secret whose `secret_id` is not reference-shaped, so an operator can
  re-create it under a valid one.
- The uncached filesystem storage refuses to build a path from an id with a
  separator, a parent-directory step or a NUL (`is_safe_entity_id`). A
  deserialisation error there logs only the error's kind and position, never
  the (possibly decrypted) content.

## Key sources

Every model call knows where its credentials came from
(`crate::pipes::key_source::KeySource`):

| Source | Meaning | Owned? |
| --- | --- | --- |
| `client` | The caller's own key from the request, or the caller's own Anthropic credential an IDE Surface's pass-through forwards | Yes |
| `customer` | A secret of the Surface's tenant (`SurfaceSecrets::key_source`) | Yes |
| `platform` | An appliance-wide (operator) secret, or no key | No |

A call that sends credentials from two sources, such as a key plus
`upstream_headers` or target `headers`, is labelled with `KeySource::combine`
of them (`call_key_source`). The result is `platform` whenever any of them is
the operator's, so an owned key sent beside an operator ingress secret bills.
Only labels are ever logged, stored or sent; never key material.

### Choosing a call's key

`key_source::resolve_call_key(CallerKey, stored)` picks each call's key. The
caller's key is used only when it is `CallerKey::Offered` and the Surface's
`override_policy.api_key` admits it:

| `override_policy.api_key` | Key used |
| --- | --- |
| `client_wins` | The caller's key only |
| `inject_if_missing` | The caller's key, else the stored key |
| `gateway_wins` or unset | The stored key |

Otherwise the call uses its own stored key, resolved and labelled by
`SurfaceSecrets::resolve_key`.

![The LLM Configuration card with AWS Bedrock as provider, the DeepSeek V3.2 model, a Bedrock API key secret, the Inject If Missing model policy, and the API Key Policy set to Gateway Wins, which always uses the gateway's key and ignores the caller's.](assets/diagrams/screenshot-providers-llm-configuration.png)

Combined with the offering rules below and the billed-cost rules, a call's key and label
are chosen like this:

```mermaid
flowchart TB
    call["Model call"] --> main{"Main call of the Surface's<br/>default upstream?"}
    main -- no --> stored["Its own stored key"]
    main -- yes --> policy{"Caller sent a key and<br/>override_policy.api_key admits it?"}
    policy -- yes --> client["client: the caller's key"]
    policy -- no --> stored
    stored --> owner{"Whose secret?"}
    owner -- "the Surface's tenant" --> customer["customer"]
    owner -- "appliance-wide, or no key" --> platform["platform"]
    client --> owned["Owned: billed cost is zero"]
    customer --> owned
    platform --> billed["Billed cost equals cost"]
```

### Which calls are offered the caller's key

The caller's key, identity pass-through (`forward_caller_token`), and the caller's
own credential an IDE Surface's Anthropic pass-through forwards
(`forward_caller_credential`), are offered **only to the main call of the Surface's
default upstream**:

- `resolve_provider_headers` takes `main_call`, which is false for a Decider
  Candidate, the Summariser merger and every Comparer or Summariser Candidate.
- Failover, load-balancing and per-request routed targets run on an executor
  built with `PipeExecutor::for_target` (`primary: false`) and get no caller
  headers.
- The handler also uses `PipeExecutor::for_target` for a routing rule's inline
  target, and for a Variant (canary split, routing rule or `$alias`) whose
  upstream is another provider type or origin than the Surface's default
  upstream (`PipeConfig::keeps_default_upstream`).
- The Judge, Jurors, Decider router, model PII detector, Expert Witness, cache
  and drift embedders and realtime relay pass `CallerKey::NotOffered`.

A caller-supplied body `api_key` is stripped from every call the caller's key
is not offered to, and from the whole-body text a Judge, moderation Judge or
Decider router evaluates when a request has no user text (`payload_text` in
`src/pipes/judge_jury/executor.rs`).

### Where the caller's key comes from

The HTTP handler resolves a request's `key_source::CallerCredentials` once
(`caller_credentials` in `src/pipes/handlers/http_handlers.rs`, also used by
the GET and upload passthroughs). Its `Debug` output redacts every value. It
holds `authorization` and `upstream_authorization`
(`X-Agent-Stream-Upstream-Authorization`) as received, which identity
pass-through forwards, and `provider_key`, the only value the `api_key` policy
may offer.

`provider_key` is the bearer token in `Authorization` (on the Anthropic
dialect `x-api-key` is copied there), else the one in
`X-Agent-Stream-Upstream-Authorization`. `Authorization` comes first because
the dedicated header is also the dual-token channel for a caller's upstream
identity, such as a Graph token for a Microsoft 365 Copilot member.
`provider_key` is never taken:

- from a header the Surface's front door reads
  (`SourceAuthConfig::reads_header`; `credential_header_name` returns a
  `jwt_bearer`'s own `token_header`);
- from either header on a request an IDE Surface dispatched (its
  `Authorization` belongs to the IDE front door and its dedicated header
  carries a member's identity token);
- from a value equal to a front-door credential
  (`SourceAuthMiddleware::is_front_door_credential`: the presented credential
  with or without its scheme, any key of an API-key front door's secret,
  compared in constant time, any active managed key of an API Key Provider
  front door's `agent_id`, or any unexpired JWT a JWT front door's strategy and
  audiences accept; a key or JWT that cannot be checked is withheld). This
  covers an SDK that fills `Authorization` from the key it also sends in the
  front door's header.

So a Surface whose front door reads `Authorization` takes the caller's key from
`X-Agent-Stream-Upstream-Authorization` alone. The sandbox treats its
`caller_token` as both.

Save-time validation (`LLMHandler::validate_caller_key_channel`, base and every
resolvable Variant) refuses `client_wins` or `inject_if_missing`:

- on a Surface whose front door reads `X-Agent-Stream-Upstream-Authorization`;
- on a Surface whose upstream stores no key (no `api_key_secret`, no
  `upstream_headers`) but declares a non-zero price (`upstream_pricing` or a
  `cost_tracking` price; `keyless_upstream_declares_a_price`). Such an
  upstream may not check the key, so any value would label its priced calls
  `client` and make them free.

### Identity pass-through

`forward_caller_token` sends the caller's bearer token (the
`X-Agent-Stream-Upstream-Authorization` value when present, else
`Authorization`) as the upstream `Authorization`. Save-time validation requires
`jwt_bearer` source auth, so the forwarded token has been verified. The call is
labelled `platform`, because the operator's upstream bills it, unless the
provider bills the signed-in user (`LLMProviderExt::requires_forward_caller_token`,
the `copilot` wire schema), where it is `client`. The response cache keeps a separate
scope for each forwarded token (see
[`RESILIENCE_AND_CACHING.md`](RESILIENCE_AND_CACHING.md#keys-and-scopes)).

### The caller's own credential on Anthropic pass-through

An IDE Surface with `anthropic_passthrough.forward_caller_credential` puts the caller's
`x-api-key`, else its `Authorization`, in `CallerCredentials::passthrough_credential`.
`build_provider_headers` sends it unchanged in place of every provider credential header
and labels the call `client`; an operator secret in the target headers makes it
`platform`, as for any owned key sent beside one. `execute_anthropic_passthrough` refuses
the call on any executor but the Surface's primary one, so the stored key is never sent
in the caller's place. The IDE Surface's own source auth must read neither header, a value
equal to a front-door credential (`SourceAuthMiddleware::is_front_door_credential`, with
or without its scheme) is never forwarded, and a member that stores no key
(`LLMHandler::upstream_stores_a_key`) is refused unless its provider is `anthropic`, whose
API checks every credential (`forwarding_unsupported_reason`). The upstream's refusal of the credential, or its 429, is relayed with the caller's
status and does not count against the circuit breaker, and a refusal of the credential
gets a generic Anthropic error, never the provider's body; see
[`IDE_SURFACES.md`](IDE_SURFACES.md#the-callers-own-credential).

### A refused caller key is final

An upstream refuses the call's credentials (`refuses_credentials`) with any 401
or 403, or a 400 carrying Google AI Studio's `API_KEY_INVALID` reason, the
`invalid_api_key` code, or xAI's `Incorrect API key provided`. When the call
sent a credential of the caller's (`ProviderHeaders.sent_caller_credential`:
its own key or a forwarded identity token), the refusal becomes
`PipeError::CallerKeyRejected`: never retried or failed over, not a
circuit-breaker failure, and returned with the upstream's status and code
`caller_key_rejected`. A refusal of a stored key stays `UpstreamResponse` and
fails over normally.

No refusal keeps the provider's body, because it can echo part of the key: not
in the error, the log, the Governance Record or the caller's response. The
Judge, Jurors, Decider router and Comparer or Summariser Candidates follow the same rule.

## Shared operator credentials

A provider keeps files, batches, vector stores, stored responses and
conversations per key, so every tenant whose Surfaces spend the same operator
key shares one store. When a tenant's Surface spends a credential its tenant
does not own (an operator provider key, an operator secret in
`upstream_headers`, or a forwarded identity token), it runs inference only
([`src/pipes/shared_credential.rs`](../src/pipes/shared_credential.rs)):

- a caller-chosen path must name a stateless endpoint (`is_inference_path`):
  `/chat/completions`, `/completions`, `/responses`, `/embeddings`,
  `/messages`, `/audio/speech`, `/images/generations`, `/moderations` (each
  bare or under `/v1`), or a Gemini `models/{model}:generateContent` or
  `:streamGenerateContent`. An empty suffix (the configured endpoint) is
  allowed;
- the body must not name a provider-stored object (`names_stored_object`):
  file ids, vector stores, stored responses, batches, cached content, file
  search, a container by id, a custom skill, a stored conversation or a stored
  prompt;
- file and batch reads and file uploads are refused outright.

Refusals are 403 with `shared_credential_read_refused`,
`shared_credential_upload_refused` or `shared_credential_call_refused`. Speech
to text stays allowed.

This rule follows ownership and applies with or without a budget; the metering
rule follows the key source and applies only while a budget is in scope. Both
run before anything is sent, in this order: spent budget
(429 `team_quota_exceeded`), metering (403 `*_not_metered`), then this rule.
So under a budget a tenant's file read, upload or batch on the operator's key
gets the metering refusal, and the shared-credential codes appear only for a
call metering admits, such as a chat completion that names a stored file. Any
spend a refused request already incurred, such as a Judge call, is billed
before the refusal is returned.

## Pricing

### Declared prices

`TargetPricing { input_per_million, output_per_million }`
([`src/pipes/types/llm.rs`](../src/pipes/types/llm.rs)) on `LLMTarget.pricing`
and `PipeConfig.upstream_pricing` is the upstream's own price. It is
Variant-overridable like `upstream_headers`: a Variant that swaps `pipe_type`
without its own price inherits none.

A declared price is used as-is, **zero included**, ahead of the `cost_tracking`
override and the catalog, so an operator's own model named like a catalog
model (`gpt-4o`) is never charged from the catalog. It applies in every
bucket: the main stage (`calculate_main_llm_cost`, failover attempts through
the clone's `upstream_pricing`), the streamed main stage
(`StreamingUpstream.pricing`), Comparer or Summariser Candidates and the merger, the Judge,
Jury and Decider (`display_stage_usage`), and the `lowest_cost` load-balancing
pick and per-request `max_price` and `sort: price` routing. Targets that
declare nothing use the override or the catalog.

### Price limits

- A declared price is checked as it is read (`#[serde(try_from)]`): finite,
  0 to `MAX_PRICE_PER_MILLION_TOKENS` (100,000 USD per 1M tokens).
- At save, the `cost_tracking` override must be 0 to 100 USD per 1K tokens.
- `TokenPricing::calculate_cost` and every running total (`BudgetTracker`,
  `TeamUsageTracker`) add `billable_cost`, never below zero.

Every save path, including the Variant API and promote, runs
`LLMHandler::validate_config`. The dashboard form round-trips
`upstream_pricing` unedited.

### Who may price an upstream

Every budget counts the cost these prices produce, so the price of an upstream
belongs to whoever pays it
([`src/identity/handlers/pipe_pricing.rs`](../src/identity/handlers/pipe_pricing.rs)).

**Tenant Surfaces.** At save, inside `validate_pipe_references` (create,
update, both Variant APIs, promote), `validate_declared_price_secrets` resolves
every secret each priced upstream sends (its key and every header's secret, on
the base and every resolved Variant). On a tenant's Surface the save is refused
unless each is the tenant's own. An upstream that sends no secret may carry a
price.

**Appliance-wide Surfaces, or callers with no tenant context.**
`authorize_price_change` requires the `pipes.pricing` RBAC feature
(`Feature::PipesPricing`, administrator by default; a token's permission
allow-list must name it) when the save adds a price site the stored Surface lacks.
A price site is an upstream (provider, model, endpoint and the secrets it
spends), the bucket its spend is counted in (`llm`, `judge`, `jury` or
`decider`), and its price and that price's source (declared or the override).
Keeping, dropping or not touching stored prices needs nothing; moving a kept
price onto another key, into another bucket, or between the override and a
declared price needs the feature.

**At request time** the resolved secret's tenant rides back from resolution
(`ProviderHeaders.own_price_honoured`, `TargetCallHeaders`,
`StreamingUpstream.own_price_honoured`). When a tenant's Surface spends an
operator secret, `priced_cost` bills the highest of the declared price, the
override and the catalog price, so a stored price can never lower what the
operator's key costs.

### The model a call is billed for

A caller may name its own `model` unless `override_policy.model` is
`gateway_wins`, so every bucket prices, and applies the catalog floor to,
`model_run` ([`src/pipes/executor.rs`](../src/pipes/executor.rs)):

| Provider | Model billed |
| --- | --- |
| Runs the model a request names (`LLMProviderExt::runs_requested_model`): OpenAI and presets, Anthropic, Mistral, Together AI, Cohere, Ollama, Custom, non-Claude Bedrock | The `model` in the outbound body |
| Fixed by endpoint or deployment: Gemini, Claude on Bedrock, Azure OpenAI, Replicate, Hugging Face, Microsoft 365 Copilot | The configured model |

This covers the buffered and streamed main stage, Comparer or Summariser Candidates, and
failover, load-balancing and routing copies. The Judge, Jurors and Decider
router always send their target's own `model`. Every catalog price used for
billing comes from `catalog_price`.

### An operator key never serves an unpriced model

Before anything is sent, `ensure_priced_spend` refuses a call whose
`own_price_honoured` is false (a tenant's Surface spending an operator secret)
when the catalog has no price for the model it would run. The error is the
generic `MODEL_NOT_PRICED`. The check runs on the buffered and streamed main
stage, each Comparer or Summariser Candidate, and every Judge, Juror and Decider router call
(`ensure_target_priced`). Calls on the tenant's own secrets, or on an
appliance-wide Surface, keep their declared price, the override or zero.
Pricing a model at zero in the catalog lets an operator key serve it.

### Text to speech

Text to speech is priced by characters, not tokens. `execute_binary` counts the
characters of the body's `input` text (`binary_input_units`) and prices them as
input units at the upstream's input price (declared, override, then catalog),
which is per 1K characters for a catalog price, the unit OpenAI prices `tts-1`
in. A body with no `input` text costs nothing.

The handler records `BinaryResponse.cost` and its `billed_cost()` by key source:
the billed cost into the member budget, and (when `enable_metrics` is on) the
cost into the usage series. Both record **zero tokens**: the character count
is used only to compute the cost. The response carries
`x-agent-stream-cost-usd`, `x-agent-stream-billed-cost-usd` and
`x-agent-stream-key-source`.

On a platform key under a budget, a speech model with no price, or one the
catalog prices by output, is refused with 403 `model_not_metered`; see
[Unmetered endpoints](#unmetered-endpoints).

### Realtime

Realtime has no price model. A realtime turn records `billed_cost` as `0` on an
owned key and leaves it unset on a platform key. The voice-safety Jurors' text
usage is billed per turn: `RealtimeGuard` hands it over in
`GuardOutcome.jury_usage`, and the relay records it with `record_team_usage`
against the gate's `TeamUsageContext` (`SessionCtx.team`).

## Billed cost

| Field | Meaning |
| --- | --- |
| `StageUsage.cost` | Catalog-priced spend, whatever the key |
| `StageUsage.billed_cost` | Zero for an owned key, else `cost` (`StageUsage::call`) |
| `StageUsage.key_sources` | Calls per key source |
| `ExecutionMetrics.billed_cost` | Grand total billed |
| `ExecutionMetrics.key_source` | The main call's source |

The member and team budget (`record_team_usage`) counts **billed** cost only.
Tokens and the per-Surface budgets still count everything. The figures
surface in:

- **Response headers:** `x-agent-stream-billed-cost-usd` and
  `x-agent-stream-key-source`, beside `x-agent-stream-cost-usd`; see
  [OBSERVABILITY.md](OBSERVABILITY.md).
- **Telemetry:** a `Sample` stores `owned_cost` and `key_sources`; series
  points expose `billed_cost` and `requests_by_key_source`. Grand-total series
  count requests by the main call's key; stage series count that stage's calls.
- **Spend report:** `catalog_cost_usd`, `billed_cost_usd` and
  `requests_by_key_source`; the CSV adds
  `billed_cost_usd,requests_client,requests_customer,requests_platform`.
- **Governance:** `RecordMetrics`, `StageUsageEntry` and `StageEntry` carry
  optional `billed_cost` and `key_source(s)`, omitted when absent so older
  records keep their hash.

### Failed requests bill what they spent

A buffered attempt that fails, or is blocked by a response-side guard or
Witness, after its Judge, Decider router, Comparer or Summariser Candidates or main calls ran
carries their spend:

- `PipeError::with_incurred` records it per attempt in `execute_once`. A
  content rejection carries it as its own usage; a Judge or Jury rejection
  already carries the attempt's whole spend.
- Retries and failover, load-balancing and routing pools carry every failed
  attempt's spend forward (`take_incurred`), onto the final error or into the
  serving attempt's metrics (`ExecutionMetrics::absorb_incurred`).
- A server-tools turn that fails carries the turns already served.

The buffered handler records that spend to the member budget, the usage series
and the governance failure record, as the streaming path does.

### Streams always bill

On a key that bills:

- `request_usage_chunk` forces `stream_options.include_usage` on the
  completions shape (`metering::is_completions_call`).
- `streaming::StreamMeter` reads usage from chat usage chunks, Responses
  `response.completed`, Anthropic `message_start` and `message_delta` (with
  cache counts, 1-hour writes included) and Gemini chunks. It counts streamed
  output, and takes reported usage only from a final event. Gemini
  `thoughtsTokenCount` bills as output.
- When the client disconnects, the reader drains the upstream until that final
  event, within these bounds; each drain holds a `DrainPermit`, and past a
  concurrency cap the stream stops at once.

| Bound | Value |
| --- | --- |
| `DRAIN_MAX_SECS` | 600 seconds |
| `DRAIN_MAX_BYTES` | 32 MiB |
| `DRAIN_MAX_PER_MEMBER` | 16 concurrent drains |
| `DRAIN_MAX_PER_SURFACE` | 256 concurrent drains |
| `MAX_PENDING_BYTES` | 8 MiB for one final line |

When the final usage never arrives, `StreamOutcome::billed_tokens` bills the
larger of the partial usage and a `StreamEstimate`:

- the whole request, by `estimate_request_tokens`;
- output text with each ASCII digit as a token, other ASCII at four characters
  a token and other scripts at two bytes a token;
- images at `INLINE_MEDIA_TOKENS` (1,600);
- a reasoning model's cap or `REASONING_ALLOWANCE_TOKENS` (16,384), a floor
  that also applies to any stream a drain cut or the caps refused
  (`StreamOutcome.drain_cut`), whatever the model.

Estimated usage is flagged as `usage_estimated` in governance and counted in
`agent_stream_stream_usage_estimated_total`.

## Budget checks

### The team gate

The team gate (`team_pre_check`) checks access, per-minute rates and token caps
(`TeamUsageTracker::token_block_reason`). It does not refuse a spent budget;
that happens per call.

On a Surface that enforces usage, a gate that cannot run (no member or team
store, or no member and no seeded anonymous member) refuses the request with
503 `team_gate_unavailable` instead of skipping, so no request runs without a
budget in scope. On such a Surface the gate hands the request a
`teams::call_budget::CallBudget` (member, teams, `allow_individual_overage`) in
`TeamUsageContext.call_budget`. See
[USAGE_LIMITS_AND_ATTRIBUTION.md](USAGE_LIMITS_AND_ATTRIBUTION.md).

### Per-call admission

The request runs inside `call_budget::scope`, set by `run_in_request_context`
and the GET and upload passthroughs. Drift replay scopes each session with the
Surface owner's budget.

Every model call asks `executor::admit_call(key_source, BudgetedCall, ..)` just
before it is sent: an owned key always runs; a platform key is refused with
`PipeError::BudgetExhausted` while `TeamUsageTracker::budget_block_reason`
(member, then team budgets) says the budget is spent.

The budget is read once, at the request's first platform-key call, and that
answer holds for the rest of the request (a `tokio::sync::OnceCell` in the
`CallBudget`). A request that started billing runs to completion and is
recorded whole; a refusal can only come before the request has billed
anything.

| Call | Effect of a refusal |
| --- | --- |
| Upstream (`BudgetedCall::Upstream`): main call, stream, failover, load-balancing or routed target, Comparer or Summariser Candidate or merger, passthrough | The target is unavailable: `moves_to_next_target` hands the request to the next target, and `pool_exhausted` returns the refusal when none served. Never retried; never reaches the circuit breaker. |
| Safety or decision stage (`BudgetedCall::Stage`): Judge, Juror, Decider router, LLM PII detector, Expert Witness | The request is refused, whatever the stage's own `fail_open` / `fail_closed` policy. |
| Embedder | `EmbedError::BudgetRefused`: the semantic cache serves as on a miss, drift skips the distance sample, and a refused drift replay stops the run (`RunStatus::Stopped`). Each is counted in `agent_stream_budget_skipped_total{kind}`. |

The handlers answer a refusal with the team gate's 429 `team_quota_exceeded`
body (`platform_refused`), a `team_gate` governance block and a `pipe.error`
event.

### Keyless calls

Who pays an upstream that receives no credential is not knowable. A keyless
call (`ProviderHeaders.keyless`, `TargetCallHeaders.keyless`) asks the budget
only when it is priced: its declared price, the override, or the catalog price
of the model it runs (`keyless_call_priced`, `target_priced`). A file upload or
poll (`UpstreamCall::Upload`, `UpstreamCall::Poll`) bills nothing. A keyless
LLM PII detector, Expert Witness or embedder never asks.

### Stages are admitted up front

`admit_platform_stages` (buffered model turns and streams) asks the budget
about every Judge, Juror, Decider router, LLM PII detector and Expert Witness
the Surface runs on a platform key, and about the Summariser merger (as an
upstream, so a failover target may still serve), before the request makes any
call. It resolves their keys without calling. So a response-side Jury or
Witness never refuses a request after the customer's own main call ran.

### Unmetered endpoints

While a budget is in scope, `resolve_provider_headers` refuses a platform-key
call whose spend Agent Stream does not meter, whether or not the member has
credit left: `PipeError::NotMetered { unmetered, call: Upstream }`
(`PipeExecutor::metered`, by `UpstreamCall`; rules in
[`src/pipes/metering.rs`](../src/pipes/metering.rs)).

| Call | Metered when |
| --- | --- |
| Model call to the configured endpoint | Always |
| Model call whose path the caller chose (an appended suffix) | Only chat completions, messages, embeddings and non-`background` Responses (`metering::json_call`, matched percent-decoded with dot segments resolved; an ambiguous decoding is never metered) |
| Binary call | Only `audio/speech` (`metering::binary_call`), and only for a priced model (its own price where `own_price_honoured`, else the catalog's) without a catalog output rate |
| Upload or poll | Never |

`metering::request_body` also refuses, on every model call:

- hosted tools, `plugins`, `web_search_options`, `search_parameters` and
  search models (`tool_not_metered`);
- audio or image output (`modality_not_metered`). An image-output model
  (`metering::is_image_output_model`: `-image` or `nano-banana` in the id) is
  refused unless the catalog prices its image output
  (`cost_per_1k_output_image`);
- stored provider context, `previous_response_id` or `conversation`
  (`stored_context_not_metered`);
- a Gemini Pro request above 200k estimated tokens unless the catalog prices
  that tier (`context_not_metered`). With a tier, `catalog_price_for_input`
  prices it; with no tier, reported input above the threshold bills at
  `LONG_CONTEXT_INPUT_RATIO` (2x) and `LONG_CONTEXT_OUTPUT_RATIO` (1.5x).

An IDE Surface's Anthropic pass-through also refuses a request whose
`anthropic-beta` names a `context-1m` beta and which is estimated above 200k
input tokens (`context_not_metered`, `anthropic_passthrough::metered`; see
[IDE_SURFACES.md](IDE_SURFACES.md#what-runs)), and one with an `inference_geo` other than
`global` (billed at a regional premium) or with server-side `fallbacks` (a refused attempt
billed beside the answer, and the fallback model at its own price) (`option_not_metered`).
Refusing them, rather than dropping them, keeps a caller's data-residency request from
being ignored.

`strip_cost_raising_parameters` drops a `service_tier` other than `auto`,
`default`, `flex` or `standard_only`, and a `speed` other than `standard`
(Anthropic's fast mode, billed at a premium).

`PipeError::platform_refusal` and `PlatformRefusal` carry either refusal
(budget or metering) through retries, pools and Comparer or Summariser Candidates. The handlers
answer `NotMetered` with 403 `permission_error` and the kind's code
(`batch_not_metered`, `endpoint_not_metered`, `model_not_metered`,
`tool_not_metered`, `modality_not_metered`, `context_not_metered`,
`stored_context_not_metered`, `option_not_metered`), a `metering` governance block and a `pipe.error`
event with that code.

### Realtime sessions

The relay runs `team_pre_check` at open (access, rates, token caps). While a
budget is in scope it refuses a session whose key, or the key of a Juror its
voice safety calls, is a platform key, whether or not credit remains
(`session_refusal`, code `realtime_not_metered`). Realtime then runs only on
the customer's stored key. Where no budget is in scope, a platform session runs
unpriced, and its Jurors' text usage is billed per turn.

## Known limitations

- **Realtime relay ignores upstream headers.** The realtime WebSocket relay
  builds its own upstream connection and does not send `upstream_headers`.
- **GET passthrough uses the default Variant.** `proxy_api_get` resolves the
  Surface without a Variant, so batch and file polling ignores `$alias`,
  routing rules and canary splits.
- **Passthroughs leave no per-execution detail.** Text-to-speech and GET
  passthroughs write no per-execution activity-log entry; text to speech
  still feeds the member budget and the usage series.
- **Deleting a secret does not check referencing Surfaces.** A token's scope
  pattern governs both which secrets it may reference and which it may create,
  so another tenant can re-register a freed public `secret_id`. The
  request-time `can_reference` re-check keeps that from taking effect.
- **Automatic model list installs trust the publication host.** Publications
  are unsigned; see the accepted risk under [Update check](#update-check).

## Related

- [ROUTING.md](ROUTING.md): failover, load balancing, Comparer, Summariser and Decider
  targets.
- [INFERENCE_CONTROLS.md](INFERENCE_CONTROLS.md): per-request routing,
  `max_price`, `sort: price` and request shaping.
- [CLIENT_API_DIALECTS.md](CLIENT_API_DIALECTS.md): the Anthropic and Responses
  dialects, which every Surface accepts by default.
- [MODALITIES.md](MODALITIES.md): speech, transcription, images and realtime.
- [ACCESS_TOKENS.md](ACCESS_TOKENS.md): tenant ownership of secrets and
  Surfaces, and token scope patterns.
- [USAGE_LIMITS_AND_ATTRIBUTION.md](USAGE_LIMITS_AND_ATTRIBUTION.md): budgets,
  members and teams.
- [M365_COPILOT.md](M365_COPILOT.md): identity pass-through to the `copilot`
  schema.
- [IDE_SURFACES.md](IDE_SURFACES.md): IDE Surface dispatch and its front door.
- [GOVERNANCE_RECORDS.md](GOVERNANCE_RECORDS.md): the records that carry
  billed cost and key sources.
- [OBSERVABILITY.md](OBSERVABILITY.md): the `x-agent-stream-*` response
  headers.
