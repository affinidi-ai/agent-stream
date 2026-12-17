# IDE Surfaces

How an IDE Surface publishes one governed model menu, the Catalogue, to editors
and OpenAI-compatible agents; how it dispatches each request to a member LLM
Surface; the public `.well-known/agent-stream` bootstrap that lets a client
configure itself from the Access Point URL; OAuth Identifiers; and the bundled
VS Code extension.

For the product concepts, see the hosted
[Surfaces](https://docs.affinidi.com/products/affinidi-trust-fabric/agent-stream/concepts/surfaces/)
page. This page documents the implementation, mainly in
[`src/pipes/catalog.rs`](../src/pipes/catalog.rs) (the stored and published
types),
[`src/pipes/handlers/http_handlers.rs`](../src/pipes/handlers/http_handlers.rs)
(dispatch, discovery and the bootstrap),
[`src/identity/handlers/pipes.rs`](../src/identity/handlers/pipes.rs) (save
validation and previews) and
[`src/oauth_identifiers/`](../src/oauth_identifiers/).

## Moving parts

| Part | What it is |
| --- | --- |
| IDE Surface | A `PipeConfig` whose `pipe_type` is `ide_catalog` (`PipeType::IDECatalog`). It has no upstream of its own. |
| Catalogue | The ordered `members` list: each member names one LLM Surface, optionally pinned to a Variant. |
| Front door | The IDE Surface's own `source_auth`, `opa_policy` and `rate_limit`, evaluated before any member is chosen. |
| Model Policy | An optional OPA policy on one Catalogue member, evaluated when that model is dispatched. |
| Bootstrap | The public `GET {route}/.well-known/agent-stream` document carrying sign-in identifiers and paths. |
| OAuth Identifier | A stored, public set of OAuth 2.0 / OIDC sign-in identifiers that a Surface references by id. |
| Upstream slot | A second sign-in a member needs for its upstream token, published in the bootstrap and sent in `X-Agent-Stream-Upstream-Authorization`. |
| Anthropic pass-through | An opt-in setting that sends Anthropic Messages requests to Anthropic members unchanged; see [Anthropic pass-through](#anthropic-pass-through). |
| Project attribution | An opt-in setting that counts each request against the project it names, one of the caller's Teams; see [Project attribution](#project-attribution). |
| Personal keys | An opt-in setting that issues each developer who signs in a managed API key of their own; see [Personal keys](#personal-keys). |

![Editors such as the VS Code extension and OpenAI-compatible agents sign in with corporate SSO through Microsoft Entra and use one Access Point URL. The IDE Surface answers discovery on GET /v1/models with entitled models only, and dispatches POST /v1/chat/completions through a Model Policy, refusing with 403 when it denies, to backing LLM Surfaces that apply their own guardrails, budgets, and policy before reaching model providers](assets/diagrams/ide-sso-flow.png)

## Configuration

An IDE Surface is managed through the same Surface API, storage and `pipes.*`
RBAC features as an LLM Surface; there are no separate IDE permissions. Its
type-specific block is `IdeCatalogConfig`:

```json
{
  "id": "ide",
  "name": "Engineering IDE",
  "route": "/llm/ide",
  "pipe_type": {
    "type": "ide_catalog",
    "config": {
      "members": [
        { "pipe_id": "gpt4o", "mnemonic": "gpt-4o", "display_name": "GPT-4o", "order": 1, "default": true },
        { "pipe_id": "claude", "variant_alias": "fast", "mnemonic": "claude-fast", "order": 2,
          "opa_policy_id": "premium-models" },
        { "pipe_id": "copilot", "mnemonic": "m365", "display_name": "Microsoft 365 Copilot",
          "upstream_oauth_identifier_id": "graph-copilot" }
      ],
      "client_auth": { "oauth_identifier_id": "ide-front-door" }
    }
  },
  "source_auth": { "type": "jwt_bearer", "jwt_verification_strategy_id": "entra", "audiences": ["api://agent-stream"] },
  "rate_limit": { "enabled": true, "requests_per_minute": 600 }
}
```

### Catalogue members

`IdeCatalogMember`:

| Field | Meaning |
| --- | --- |
| `pipe_id` | The member LLM Surface. Required. |
| `variant_alias` | A Variant of that Surface to expose; absent exposes the base. |
| `mnemonic` | The client-facing model id. Absent or blank, the id is `{pipe_id}` or `{pipe_id}${alias}` (`model_id()`). |
| `display_name` | Picker label; falls back to the mnemonic, the member's model, then the model id. |
| `group`, `order`, `default` | Curation: the menu sorts by `order`, then display name. |
| `expose` | Default `true`. `false` keeps the member in the Catalogue but withholds it from discovery and dispatch. |
| `metadata` | Optional `description`, `max_input_tokens`, `max_output_tokens`, `capabilities` and `sunset_at`, copied to the published entry. |
| `upstream_oauth_identifier_id` | An OAuth Identifier for this member's upstream token; see [Upstream slots](#upstreams-upstream-slots). |
| `opa_policy_id` | The member's Model Policy: a policy definition of the IDE type (`package ide.policy`). |
| `node_id` | Dashboard canvas identity only; the server never reads it. |

In the dashboard, each Catalogue member is edited in its own panel: the LLM Surface, the
display name and mnemonic, upstream sign-in, the Model Policy, the advertised context
window, and whether the member is published.

![The Catalogue member panel: an LLM Surface selector, the display name shown in the client IDE, the mnemonic used as the model id, toggles for upstream sign-in and for enforcing an OPA policy on this model, maximum input and output tokens advertised to the IDE, and an Enabled toggle that publishes the member to the IDE model list](assets/diagrams/screenshot-ide-surfaces-member-panel.png)

### Save-time validation

Every create and update runs `IdeCatalogConfig::validate` and
`validate_ide_catalog`:

- every member names a non-blank `pipe_id` of a Surface the caller may list (below), and
  that Surface is an **LLM** Surface;
- a `variant_alias` names a real Variant of that Surface;
- every `model_id()` is unique across the Catalogue;
- with `project_attribution` on, every member's LLM Surface attributes usage to Teams
  (`team_attribution` enabled; see [Project attribution](#project-attribution));
- `client_auth`, when present, has a non-blank `provider`, and for `entra`
  without an OAuth Identifier reference also a `tenant_id`, a `client_id` and
  at least one scope;
- a member the stored Catalogue does not already list must be a Surface the
  caller may change (its owner, an administrator, or a token of its tenant; see
  [Surface ownership](RBAC.md#surface-ownership)) and, for an access token, inside
  its tenant and resource pattern. A dispatched request skips the member's own
  source authentication, so listing a Surface opens it to the IDE Surface's callers
  (`may_list_ide_member`). A member that does not exist and one the caller may not
  list both answer the same `403`, and the type and Variant checks above run only
  after it, so a save never reveals whether, or as what, a Surface the caller
  cannot see exists.

The tenancy check (`pipe_tenancy.rs`) treats every member `pipe_id`, every
member Model Policy, every OAuth Identifier reference (`client_auth`, each
member's upstream, and `sandbox_oauth_identifier_id`) and the JWT verification
strategy as references, so a tenant's IDE Surface can only name its own or
shared resources. Creating one counts against the `surfaces.ide` appliance
limit.

## Dispatch

`POST {route}/v1/chat/completions` (and any other POST suffix) on an IDE
Surface runs its own front door, then becomes a request to one member LLM
Surface. The order, in `handle_chat_completions`:

1. **IDE source auth.** The IDE Surface's own `source_auth` authenticates the
   caller.
2. **Appliance-wide IDE policy**, when one is assigned to the `ide` Surface
   type.
3. **IDE Surface policy**, the Surface's own `opa_policy`. Both policies are
   deny-overrides and fail closed.
4. **IDE rate limit**, the IDE Surface's own aggregate `rate_limit`, held in an
   executor cached under the IDE Surface's id. Members' own limits still apply
   after dispatch.
5. **Project**, with [project attribution](#project-attribution): the project the
   `X-Agent-Stream-Project` header names is read and checked for form; the member's team
   gate checks it against the caller's Teams in step 8.
6. **Member lookup.** The request's `model` must equal the `model_id()` of an
   exposed member; the member's Surface must exist and be enabled.
7. **Model Policy**, when the member has `opa_policy_id`, under the
   front-door identity. A policy that is set but not compiled fails closed.
8. **Member LLM Surface pipeline.** The request is re-pointed at the member
   Surface (and its Variant) and continues from the Router and Variant stage
   on: the member's inbound policy, team gate, usage limits, guards, executor
   and recording. The member's source auth is skipped; the identity
   authenticated at the IDE front door is carried in.

```mermaid
flowchart TB
    A[IDE source auth] --> B[Appliance-wide IDE policy]
    B --> C[IDE Surface policy]
    C --> D[IDE rate limit]
    D --> P["Project header,<br/>with project attribution"]
    P --> E["Member lookup by model id"]
    E --> F[Model Policy]
    F --> G["Member LLM Surface pipeline,<br/>from the Router and Variant stage"]
```

Before step 8 the `model` field is removed from the body, so the member's own
provider configuration supplies the upstream model. Circuit breaking, retry
and failover belong to the member, not the IDE front door.

`POST {route}/v1/vp-challenge` is the exception: it dispatches nothing. When an
exposed, enabled member has VP evidence enabled, it issues the VP challenge
that member redeems in step 8, after IDE source auth only. An IDE Surface takes
no VP evidence of its own: saving one with VP evidence is refused. See
[POLICY.md](POLICY.md#getting-a-vp-challenge).

The front-door policy input sets `action: "dispatch"`,
`resource.surface_type: "ide"`, `resource.model` to the requested id, and
`input.request`:

| Field | Value |
| --- | --- |
| `input.request.purpose` | `"dispatch"` here, `"discovery"` on `GET /v1/models` |
| `input.request.forwarded_upstream_auth` | `true` when the caller sent `X-Agent-Stream-Upstream-Authorization` |

So one `ide.policy` can admit discovery without a token while requiring a
signed-in caller for dispatch, or require an upstream token for some models.
See [POLICY.md](POLICY.md).

### Refusals

| Status | `code` | Cause |
| --- | --- | --- |
| 401 | `source_authentication_failed` | IDE source auth failed |
| 503 | — | Source auth required but the middleware is unavailable |
| 403 | `policy_denied` | Appliance-wide or IDE Surface policy denied |
| 403 | `policy_error` / `policy_evaluation_error` | Appliance-wide / IDE Surface policy could not be evaluated |
| 429 | `rate_limit_exceeded` | IDE rate limit |
| 400 | `model_required` | No `model` in the body |
| 404 | `model_not_found` | No exposed member has that id, or its Surface is missing |
| 404 | `model_not_available` | The member Surface is disabled |
| 403 | `model_policy_denied` | Model Policy denied |
| 403 | `model_policy_evaluation_error` | Model Policy could not be evaluated |
| 400 | `passthrough_not_supported` | An Anthropic pass-through request reached a member that cannot take one, or one that cannot be sent the caller's own credential; see [Anthropic pass-through](#anthropic-pass-through) |
| 401 | `caller_credential_required` | The IDE Surface forwards the caller's own Anthropic credential and the request carried none of its own |
| 404 | `ingress_format_not_accepted` | The IDE Surface does not accept the request's API format; one that forwards the caller's own Anthropic credential accepts Anthropic Messages requests and token counts only |
| 400 | `project_required` | Project attribution requires a project and the request named none |
| 400 | `project_invalid` | The `X-Agent-Stream-Project` header is sent more than once, is not UTF-8 text, has a control character, or is longer than 256 characters |
| 403 | `project_not_permitted` | From the member's team gate: the project is not one of the caller's Teams or names more than one of them, the caller is not a recognised Member or is in no Team, or the member's `allowed_teams` does not permit that Team |
| 400 | `project_attribution_unavailable` | A request named a project but the member Surface attributes no usage to Teams |

After dispatch, refusals are the member LLM Surface's own; see
[ARCHITECTURE.md](../ARCHITECTURE.md#front-door-and-gates). Its team gate and the
standalone model scope check the caller's model allow-list against the model the member
runs, as discovery does, so a model discovery hides for that reason is refused with
`403 model_not_allowed`.

### Credentials on a dispatched request

The IDE front door's credential authenticates the caller only:

- Apart from the caller's own credential below, a dispatched request never offers
  `Authorization` or `X-Agent-Stream-Upstream-Authorization` to a member's provider as the
  caller's own provider key. The front door's source auth and tenant are
  captured before the request is re-pointed. See
  [PROVIDERS_AND_CREDENTIALS.md](PROVIDERS_AND_CREDENTIALS.md#where-the-callers-key-comes-from).
- A member with `forward_caller_token` forwards
  `X-Agent-Stream-Upstream-Authorization` when the caller sent it, else the
  front-door token. This is the dual-token path a Microsoft 365 Copilot member
  uses; see [M365_COPILOT.md](M365_COPILOT.md).
- An Anthropic pass-through request on an IDE Surface that forwards the caller's
  own credential sends the caller's `x-api-key` or `Authorization` upstream; see
  [The caller's own credential](#the-callers-own-credential).

### Attribution to the IDE Surface

Every dispatched execution is recorded on the member Surface and mirrored onto
the IDE Surface (`mirror_front_door_execution`): usage telemetry, operational
metrics, cost, the activity log and a `[PIPE:{ide}]` log line. The log line names
the member and gives the call's input tokens, with the prompt-cache writes (and
their 1-hour part, on a stream) and reads they include, and its output tokens
beside its cost, so the cost can be checked against the provider's prices.
Failures, guard rejections with the spend they incurred, and response-cache hits
are mirrored too. So the IDE Surface's own Monitoring and Logs show its traffic,
and the cost recorded on it equals the member's cost for the same execution.

The mirror feeds only the IDE Surface's own series (`surface:{ide}`, its stages,
`ops:surface:{ide}` and `rejection:surface:{ide}:*`), and its connection record is
tagged `front_door`. The member's record is the one that counts the call in the
appliance-wide series (`surfaces:all`, `ops:all`, `rejection:all:*`), the Dashboard's
appliance-wide totals and charts, the Prometheus, OpenTelemetry and CloudWatch
exports, and the caller's Member and Team series, so each dispatched call is counted
there once. The spend report lists the IDE Surface's row but leaves it out of its
totals. Usage recorded by Agent Stream 1.0.2 and earlier can still count such a call
twice; the dashboard and the spend report mark it
([USAGE_LIMITS_AND_ATTRIBUTION.md](USAGE_LIMITS_AND_ATTRIBUTION.md#usage-recorded-by-agent-stream-102-and-earlier)).

## Anthropic pass-through

A dispatched request is converted to the OpenAI-canonical form and back (see
[CLIENT_API_DIALECTS.md](CLIENT_API_DIALECTS.md)), which keeps only the fields the
conversion maps. A client that depends on Anthropic-only request fields and headers, such
as Claude Code, loses them. With `anthropic_passthrough` on, an Anthropic Messages request
is sent to its member as the caller wrote it
([`src/pipes/anthropic_passthrough.rs`](../src/pipes/anthropic_passthrough.rs)):

```json
"config": {
  "members": [{ "pipe_id": "claude", "mnemonic": "claude-opus-5-5" }],
  "anthropic_passthrough": { "enabled": true }
}
```

| Path on the IDE Surface | What happens |
| --- | --- |
| `{route}/v1/messages` | The body goes upstream unchanged, apart from `model`, which becomes the member's model, a body `api_key`, which is removed, and, on a platform key while a budget is in scope, a `service_tier` or `speed` that only raises the cost (see [PROVIDERS_AND_CREDENTIALS.md](PROVIDERS_AND_CREDENTIALS.md)). `anthropic-version` and `anthropic-beta` are sent as the caller sent them, in place of the provider's own, unless the IDE Surface's source auth reads its credential from one: that header is never sent upstream. The answer, streamed or not, comes back unchanged, metered from Anthropic's own `usage`. |
| `{route}/v1/messages/count_tokens` | Sent to the upstream's `count_tokens` endpoint and answered unchanged. A count costs nothing: whether it succeeds or fails, it is not metered or recorded, takes no rate-limit slot, needs no catalog price and leaves the circuit breaker as it was. An open breaker, a spent budget or a body the platform key cannot meter still refuses it, as they would the message it counts. |

A query string such as `?beta=true` is ignored. Both paths are Anthropic Messages requests,
so the IDE Surface's accepted client API formats must include Anthropic Messages. OpenAI
Chat and Responses requests on the same IDE Surface are converted as before.

The member's upstream must take the Anthropic Messages format: an `anthropic` provider, or
an OpenAI-compatible provider with `api_schema: "anthropic"`, whose base URL gets the
caller's path. Pass-through applies to the whole Catalogue, so every member must be able to
take it (see [What runs](#what-runs)): a Catalogue that also lists GPT or Gemini members
cannot turn it on. Publish those through a second IDE Surface without pass-through.

### What runs

Every gate up to the content stages runs as for any dispatched request: the IDE front door,
then the member's Router and Variant stage, inbound policy, team gate, model allow-list and
Surface usage limits, then the checks of document ingestion (its allow-list and size cap),
the audio gate and the image gate, which refuse but change nothing. The Router reads the
body as the caller wrote it, since that is what the upstream receives; the other gates read
its converted form, which carries the same images and documents. An image a tool returned
is gated like the caller's own: a member that does not accept image input refuses it rather
than dropping it, since the body goes upstream unchanged.

Before the call the executor checks the circuit breaker, the rate limit, the platform-key
budget and metering, and the shared-credential rules. On a platform key while a budget is
in scope, a server tool is refused with 403 `tool_not_metered`, as on any request, and a
request that opens the 1M-token context window with a `context-1m` beta and is estimated
above 200,000 input tokens is refused with 403 `context_not_metered`, and a request with an
`inference_geo` other than `global` or with server-side `fallbacks` is refused with 403
`option_not_metered`: each bills above the catalog price, or at another model's price. A
token count bills nothing, so it is sent whatever the platform-key budget and none of these
metering checks apply to it. A streamed call is bounded only while it connects; a buffered call and a
token count end at the member's `request_timeout_seconds`, like any buffered call, and one
that runs out is a 504. The answer is recorded like a streamed call on the member and
mirrored onto the IDE Surface: usage, cost, Governance Records (with the text of the
answer), `pipe.executed`, usage alerts and drift, whose replay session keeps the system
prompt.

The stages that read or rewrite the conversation do not run: prompt references, document
extraction, the context-window guard, failover, load balancing and retries. A member cannot
take pass-through when it configures Prompt Guard rules, a Judge, a Jury, a Decider, an
Expert Witness, the response cache or server tools, when its override policy would set a
request parameter (a `temperature`, `max_tokens`, `top_p`, `frequency_penalty` or
`presence_penalty` its provider sets, or a reasoning effort, under
`gateway_wins` or `inject_if_missing`), or when it forwards the caller's token
(`forward_caller_token`). Saving the IDE Surface refuses such a member (base or the Variant
it names). A request that still reaches one, after a later edit or through a Variant or
routing rule, is refused with 400 `passthrough_not_supported` once every gate above has
run, as is any pass-through request to an IDE Surface that sets `max_reasoning_tokens`,
which cannot bound a body that goes upstream unchanged. The reason is logged, not told to
the caller. On `/v1/messages` the refusal is an Anthropic `invalid_request_error`, whose
envelope has no code; its message says the model cannot be served as an Anthropic
pass-through.

### Answers and errors

A refusal from the upstream comes back with its status, body and `retry-after`,
unconverted, and is recorded as a failed request, as is a stream that sends an Anthropic
`error` event (such as `overloaded_error`) after its 200. An answer comes back with its
body and content type only: the upstream's other headers, such as `request-id`, are not
relayed, and `anthropic-ratelimit-*` would describe the member's stored key. An answer
whose body cannot be read is a 502 `api_error`. A refusal of the credentials sent (see
[PROVIDERS_AND_CREDENTIALS.md](PROVIDERS_AND_CREDENTIALS.md#a-refused-caller-key-is-final))
gets a generic Anthropic error in place of the provider's body, which can echo part of a
key. The circuit breaker counts a failed send, a timeout, a server error or a 429 as a failure,
except a 429 to a call sent the caller's own credential, which is that caller's limit; any
other refusal is the request's own and leaves it as it was. On both paths, errors
Agent Stream raises itself, such as a policy denial or a spent quota, use the Anthropic
error envelope, as for any Anthropic Messages request.

### The caller's own credential

By default the member's own stored key is sent upstream and the caller's credentials are
not. With `forward_caller_credential`, each caller's own Anthropic credential is sent in
its place, so the provider meters and bills each caller on their own key or sign-in:

```json
"anthropic_passthrough": { "enabled": true, "forward_caller_credential": true }
```

- The caller's `x-api-key` is sent when it sent one, else its `Authorization`, unchanged
  and whatever the member's `override_policy.api_key` (`caller_credential` in
  [`src/pipes/anthropic_passthrough.rs`](../src/pipes/anthropic_passthrough.rs)). The
  member's stored key and every other provider credential header are dropped, and
  `anthropic-beta` is forwarded as for any pass-through request, which a sign-in token
  needs.
- The IDE Surface's source auth must read neither `x-api-key` nor `Authorization`: use
  mTLS, an API key in its own header, or a JWT read from its own `token_header`. JWT
  sign-in on `Authorization`, and so the bootstrap sign-in and the VS Code extension, cannot
  be used. Saving refuses forwarding without pass-through, without source auth, with source
  auth that reads either header, or with `client_auth` set, since a client that follows the
  bootstrap sends its sign-in token in `Authorization`. To record each developer against their own Member,
  give each a front-door credential of their own: a managed API key per developer
  (`api_key_provider`), whose key id is an `api_key` identifier on their Member, or a
  certificate bound by `email_san`. Every key of an `api_key` secret authenticates as that
  secret's id, so it cannot tell developers apart.
- The IDE Surface accepts Anthropic Messages requests and token counts only. A request in
  another API format would be sent the member's stored key, so it is refused with 404
  `ingress_format_not_accepted`.
- Only the member's own upstream is sent the credential. Saving refuses a member that
  stores no key (no API key, no `upstream_headers`) unless it calls Anthropic's own API
  (provider type `anthropic`): such an upstream may not check the credential, so any value
  would make its calls the caller's, billing nothing whatever their price. A request that
  reaches such a member after a later edit, that a Variant, routing rule or canary split
  sends to another upstream, or whose front door, after an edit on disk, reads either
  header or publishes a bootstrap, is refused with 400 `passthrough_not_supported` rather
  than sent the stored key. Saving does not check a Variant's upstream: a Catalogue member
  that names a Variant on another upstream refuses every request, and an LLM Surface that
  splits traffic to another upstream refuses that share. The reason is logged, not told to
  the caller.
- A request that carries neither header, or carries a front-door credential in it (with or
  without its scheme, any key of an API-key front door's secret, any active managed key
  issued for an API Key Provider front door's `agent_id`, or any unexpired JWT a JWT front
  door's strategy and audiences accept), is refused with 401
  `caller_credential_required` before any provider is called. On `/v1/messages` it is an
  Anthropic `authentication_error`, whose envelope has no code; its message asks for the
  credential in `x-api-key` or `Authorization`. A token count is refused the same way.
- The call is labelled `client`
  ([key sources](PROVIDERS_AND_CREDENTIALS.md#key-sources)): its billed cost is zero, its
  catalog cost is still recorded against the Member and Teams, and Member and Team budgets
  do not refuse it; token caps and Surface usage limits, which count catalog cost, still
  apply. The platform-key rules above do not apply either: `service_tier` and `speed` are
  kept, and server tools and the 1M-token window are not refused, so the recorded catalog
  cost leaves out what they add. An operator secret in the member's `upstream_headers`
  makes the call `platform` again.
- An upstream refusal of the credential gets the generic Anthropic error described above,
  never the provider's body, and is never failed over or counted against the circuit
  breaker; nor is a 429. The credential is never logged.
- A member may call an Anthropic-compatible host of the operator's choosing, such as a
  proxy, and that host receives every caller's credential. Saving an IDE Surface that
  forwards to such a member (any provider type but `anthropic`) logs a warning naming the
  host, and the dashboard warns while forwarding is on. Saving cannot tell whether that
  host checks each caller's credential: one that serves on a key of its own whatever the
  caller sends serves those callers outside Member and Team budgets. Anyone who can edit a
  member LLM Surface can point it at a host of their own and receive the callers'
  credentials, so give edit rights on the members of such an IDE Surface only to people
  you would trust with them.

### Clients

A client sets the IDE Surface's Access Point as its Anthropic base URL; for Claude Code that
is `ANTHROPIC_BASE_URL`. Each Catalogue member's model id (its mnemonic) must be the model
id the client sends, including any model it uses for background tasks: a model the
Catalogue does not list is refused with 404 `model_not_found`. The client authenticates to
the IDE Surface's own source auth (see [SOURCE_AUTH.md](SOURCE_AUTH.md)); an `x-api-key`
header is read as `Authorization` on `/v1/messages` and `/v1/messages/count_tokens` (see
[CLIENT_API_DIALECTS.md](CLIENT_API_DIALECTS.md#authentication-header-mapping)).

With `forward_caller_credential`, the client keeps its own Anthropic credential and presents
the IDE Surface's credential separately. For Claude Code, set `ANTHROPIC_BASE_URL` to the
Access Point, then either sign in with a Claude subscription or set `ANTHROPIC_API_KEY`, and
send the IDE Surface's key in the header its source auth reads, for example
`ANTHROPIC_CUSTOM_HEADERS="X-Agent-Stream-Key: <key>"`, or use a client certificate for
mTLS.

## Project attribution

A caller's request counts against every Team the caller belongs to, so a Member on two
projects charges both. With `project_attribution` on, a request names the project it is
for in the `X-Agent-Stream-Project` header, and its usage, token caps and budgets count that
one Team only ([`src/teams/project.rs`](../src/teams/project.rs)). A project is a Team:
there is no separate project record.

```json
"config": {
  "members": [{ "pipe_id": "claude", "mnemonic": "claude-opus-5-5" }],
  "project_attribution": { "enabled": true, "required": true }
}
```

To set it up:

1. Create a Team for each project and add the developers who work on it as its Members
   (see [USAGE_LIMITS_AND_ATTRIBUTION.md](USAGE_LIMITS_AND_ATTRIBUTION.md#teams)).
2. On every Catalogue member LLM Surface, turn on **Surface use contributes to team
   quotas** (`team_attribution`), with a caller identity source that reads the identity
   callers sign in to the IDE Surface with, such as the `email` claim of its JWT, or
   `{ "type": "api_key" }` when callers use [personal keys](#personal-keys), so the
   member's team gate finds the same Member.
3. On the IDE Surface, turn on **Project attribution**, and **Require every request to
   name a project** if every request must name one.
4. In each repository, have the client send the header with that project's Team id. An id
   does not change when the Team is renamed.

How a request is handled:

- The header names one of the caller's own enabled Teams: by its id, else by a name that
  matches exactly one of them, ignoring case. It is read as UTF-8 text, trimmed, and may be
  at most 256 characters with no control characters, sent once; otherwise the request is
  refused with 400 `project_invalid`. An empty header names no project.
- A project that is not one of the caller's Teams or names more than one of them, a caller
  the member does not recognise as a Member or who is in no Team, and a Team the member's
  `allowed_teams` does not permit are all refused with 403 `project_not_permitted`. The
  refusal never says whether a Team the caller is not in exists. When the IDE Surface or
  the member is owned by a tenant, a Team or Member another tenant owns counts as absent,
  also on a shared member (see
  [USAGE_LIMITS_AND_ATTRIBUTION.md](USAGE_LIMITS_AND_ATTRIBUTION.md#the-team-gate)).
- The member LLM Surface's team gate does the narrowing, so the member must attribute
  usage to Teams (`team_attribution`). Saving the IDE Surface refuses a member that does
  not. A request that names a project and still reaches such a member, for example after
  its team attribution was turned off, is refused with 400
  `project_attribution_unavailable` and recorded as a refusal, rather than served without
  its project.
- With `required`, a request that names no project is refused with 400
  `project_required`. Without it, such a request counts against every Team of the caller's,
  as on any Surface.
- The header is read after the IDE front door has authenticated and admitted the caller,
  and is never sent upstream. It works for every client dialect, with or without Anthropic
  pass-through. On `/v1/messages` the refusal comes in the Anthropic error envelope, which
  has no code; its message names the problem.

> **Other Teams do not cap a request that names a project.** Such a request is charged to
> the named Team and checked against that Team's budget and caps only, so a developer in
> several Teams can name whichever one still has budget left. The Member's own budget,
> token cap and rate limits still apply to every request: set them to bound what each
> developer spends in total.

Usage then reads per project from the Team views: `GET /v1/teams/{id}/usage`, and the
spend report with `scope=team` (see
[USAGE_LIMITS_AND_ATTRIBUTION.md](USAGE_LIMITS_AND_ATTRIBUTION.md#spend-report)). The
Team totals are per project; the per-Member rows within a Team's usage show each Member's
usage across all their Teams, not within that project alone.

A client that sends custom headers can name the project per repository. For Claude Code,
set it in the repository's `.claude/settings.json`, here for the Team named `payments`; the
Team's id, shown on its details page in the dashboard, also works and survives a rename:

```json
{ "env": { "ANTHROPIC_CUSTOM_HEADERS": "X-Agent-Stream-Project: payments" } }
```

Claude Code reads a single `ANTHROPIC_CUSTOM_HEADERS` value, one header per line. When the
IDE Surface's key also goes in a custom header, put both headers in that one value, and
keep it in `.claude/settings.local.json` so the key is not committed:

```json
{
  "env": {
    "ANTHROPIC_CUSTOM_HEADERS": "X-Agent-Stream-Key: <key>\nX-Agent-Stream-Project: payments"
  }
}
```

Limits of project attribution:

- The [VS Code extension](#vs-code-extension)'s chat models send no project header, so
  their requests count against every Team of the caller's, and are refused with `required`
  on. Claude Code connected through the extension does send one.
- Model discovery (`GET /v1/models`) ignores the header: it lists the models the caller's
  Teams may use, not those the named project may use.
- When the member's team attribution reads the caller from a request header or body
  field, whoever sets that value chooses the Member, and with it the Teams a project can
  name. Use those identity sources only behind a proxy that sets them (see
  [USAGE_LIMITS_AND_ATTRIBUTION.md](USAGE_LIMITS_AND_ATTRIBUTION.md#team-attribution-on-a-surface)).
- The IDE Surface's own policies run before the header is checked, so they see it in
  `input.http.headers` as the caller sent it.

## Personal keys

With `personal_keys` on, a developer signs in and the IDE Surface issues them a managed API
key of their own ([`src/pipes/personal_keys.rs`](../src/pipes/personal_keys.rs)). The key
authenticates as the identity their sign-in token named, so their Member, Teams and project
attribution apply without an operator handing keys out. They sign in again for a new key
before it expires.

Personal keys cannot be combined with
[forwarding the caller's own credential](#the-callers-own-credential): personal keys need
`client_auth`, and forwarding refuses an IDE Surface that publishes a sign-in bootstrap, since
a client that follows it sends its sign-in token in `Authorization`.

```json
{
  "id": "claude-code",
  "route": "/llm/claude-code",
  "source_auth": {
    "type": "api_key_provider",
    "extraction": { "source": "http_header", "field": "X-Agent-Stream-Key" },
    "agent_id": "claude-code"
  },
  "pipe_type": {
    "type": "ide_catalog",
    "config": {
      "client_auth": { "oauth_identifier_id": "ide-front-door" },
      "personal_keys": {
        "enabled": true,
        "sign_in": { "jwt_verification_strategy_id": "entra", "audiences": ["api://agent-stream"] },
        "identity_claim": "oid",
        "lifetime_days": 30
      }
    }
  }
}
```

| Field | Default | Notes |
| --- | --- | --- |
| `sign_in` | required | The check the sign-in token must pass: a JWT verification strategy and the accepted audiences, as for `jwt_bearer` source auth ([SOURCE_AUTH.md](SOURCE_AUTH.md)). |
| `identity_claim` | `email` | The token claim that names the developer and that their Member is identified by. Pick one the identity provider verifies and the user cannot change, such as Entra's `oid`; Entra ID tokens carry `email` only as an optional claim and never mark it verified. With `email`, the token must also carry `email_verified` as `true`; a token that leaves it out, or sets it to anything else, is refused. A value shaped like a managed API key id (`askey_…`, `atgk_…`) is refused. |
| `lifetime_days` | `30` | Days a key stays valid, 1 to 90. The bundled clients replace a key once less than 7 days, or half its lifetime, are left, whichever is shorter. |
| `required_scope` | none | A scope the sign-in token must grant for a key to be issued: one of the space-separated names in its `scp` or `scope` claim, or an entry when the claim is a list. Without it, any token that passes `sign_in` is issued a key, including one obtained for another use of the same API. Give the name as the token carries it: Entra lists `personal_key.issue` for the scope `api://agent-stream/personal_key.issue`. One name of up to 256 visible characters, with no spaces. |

To issue keys only to the connect clients, expose a scope for it on the app registration
(for Entra, **Expose an API** on the registration the audiences name, for example
`personal_key.issue`), add the full scope to the OAuth metadata's `scopes` so the clients
request it at sign-in, and set `required_scope` to the name the token carries. A token
another tool obtained for the same API without that scope is then refused a key.

Before turning personal keys on, add each developer's sign-in identity, the value of
`identity_claim` (for Entra's `oid`, the user's Object ID), as an identifier of their
Member. A key authenticates as that identity, so a Member identified only by a key an
operator issued is not found: its Teams and projects no longer apply to the developer, and
disabling it no longer stops them being issued a key. A Member may list several
identifiers, so the old key id can stay while both are in use.

Saving refuses personal keys without `client_auth`, which tells clients how to sign in, and
unless the IDE Surface's source auth is `api_key_provider`, reading its key from a header,
with `agent_id` set to the IDE Surface's own id, so personal keys are kept apart from other
Surfaces' keys. Another Surface whose `api_key_provider` names the IDE Surface's id as its
`agent_id` shares those keys and accepts personal keys too, so do not point one at an IDE
Surface that issues them.

### Issuing a key

```http
POST {route}/v1/personal-key
Authorization: Bearer {sign-in token}
```

```json
{
  "key": "assec_…",
  "key_id": "askey_…",
  "header": "X-Agent-Stream-Key",
  "identity": "dana@example.com",
  "expires_at": "2027-01-01T00:00:00Z",
  "projects": [
    { "id": "7d0c5a52-3f1e-4c55-9a43-4a3f8b0e2c11", "name": "payments" },
    { "id": "0b8e7c1d-6a2f-4e09-8d5b-2f6c9e1a7b34", "name": "search" }
  ],
  "project_required": true
}
```

- The key is returned once, with `Cache-Control: no-store`. It is stored hashed, as every
  managed API key is, and listed with the IDE Surface's API keys with the developer as its
  `client_id` and `ide_sign_in` as its issuer method. The dashboard's API key lists mark it
  **Personal**, show when it expires, and show it as **Expired** once that time passes.
- A personal key cannot be rotated: rotating it would hand its new secret to whoever rotated
  it and stop it naming the developer, so `POST /api/v1/api-keys/{agent_id}/{key_id}/rotate`
  refuses it with 400 and the dashboard offers no Rotate for it. The developer gets a new key
  by signing in again.
- `header` names the header to send it in. With [project attribution](#project-attribution)
  on, `projects` lists the developer's enabled Teams, each by `id` and `name`, and is empty
  when they are in none; `project_required` is `true` when every request must name a
  project. Without project attribution both are left out. A request should name its project
  by `id`: an id is never ambiguous, any text may be a Team name but not every name can be
  sent in a header, and a name stops matching when the Team is renamed.
- Each new key removes the developer's earlier keys except the newest that is still valid,
  and every personal key on the Surface that has expired. So at most two of theirs are valid
  at once, and the previous key keeps working while the developer switches to the new one.
  Revoked keys stay listed until an operator deletes them.
- The path takes no other credential: it does not run the IDE Surface's source auth, policies
  or rate limit. Who may sign in is decided by the identity provider and the JWT
  verification strategy. Each client address may ask for 30 keys a minute, counted apart
  from dashboard sign-ins; past that it is answered 429 `too_many_requests` with
  `Retry-After`.
- On an IDE Surface owned by a tenant, a Member or Team that another tenant owns is treated
  as absent: the developer is issued a key as if they had no Member, and `projects` never
  lists another tenant's Team.
- Refusals: 404 `not_found` (the Surface issues no personal keys), 401 `sign_in_failed` (no
  sign-in token, or one that does not verify), 403 `sign_in_refused` (the token does not
  grant `required_scope`, names no one in `identity_claim`, names them by an email it does
  not mark as verified, or the developer's Member is disabled), 503 `personal_keys_unavailable` (the Surface cannot take
  keys, its personal key settings are not valid, the sign-in cannot be checked because its
  JWT verification strategy is missing or its key set cannot be fetched, the API key store or
  the Member store is unavailable, or the appliance's API key limit is reached; the reason is
  logged).
- Each key issued, and each refused sign-in, is logged to the `security_audit` target
  (`personal_key_issued`, with how many of the developer's own keys it superseded, and
  `personal_key_refused`); the key itself is never logged. A sign-in that cannot be checked
  is logged as an error, not as a refusal.

### Checking a key

```http
GET {route}/v1/personal-key
X-Agent-Stream-Key: assec_…
```

```json
{
  "identity": "dana@example.com",
  "projects": [
    { "id": "7d0c5a52-3f1e-4c55-9a43-4a3f8b0e2c11", "name": "payments" }
  ],
  "project_required": true
}
```

- A client holding a key asks whether the IDE Surface still accepts it, and which projects
  its developer may name now, without signing in again. The answer never carries the key,
  and is sent with `Cache-Control: no-store`.
- The key travels in the IDE Surface's key header, as on any request. `projects` and
  `project_required` are read afresh on each request and follow the same rules as when the
  key is issued, so a Team the developer joined or left since then shows here.
- Refusals: 404 `not_found` (the Surface issues no personal keys), 401 `key_not_accepted`
  (no key, or one that is unknown, revoked, expired, or not a personal key, such as one an
  operator created), 403 `sign_in_refused` (the developer's Member is disabled), 503
  `personal_keys_unavailable` (the Surface cannot take keys, or caller authentication or the
  Member store is unavailable; the reason is logged).

### Identity on requests

A personal key authenticates as the identity it was issued to rather than its key id
([SOURCE_AUTH.md](SOURCE_AUTH.md#api-key)). A Catalogue member whose `team_attribution`
lists `{ "type": "api_key" }` among its `caller_identity_sources` therefore resolves the
Member whose identifier is that value, for example their email. A key an operator creates
authenticates as its key id.

To stop a developer:

- Disable, do not delete, their Member. No new key is issued to them, and Catalogue members
  that attribute usage to Teams refuse their requests at once with 403. A developer with no
  Member, or a deleted one, is still issued a key.
- Revoke their keys with the IDE Surface's API keys: Catalogue members that do not attribute
  usage to Teams serve a valid key until it expires. While their sign-in still works they can
  sign in for another key, so disable the Member or their account at the identity provider
  as well.

Turning personal keys off stops new keys; the keys already issued stay valid until they
expire or are revoked.

### Connecting Claude Code

The [VS Code extension](#vs-code-extension) command **Agent Stream: Connect Claude Code to
this workspace** and the terminal helper
[`clients/claude-code-connect`](../clients/claude-code-connect/README.md) each read the
bootstrap, sign the developer in with its `auth`, take a key from `personal_key_path`, and
write the repository's `.claude/settings.local.json`:

```json
{
  "env": {
    "ANTHROPIC_BASE_URL": "https://gateway.example.com/llm/claude-code",
    "ANTHROPIC_CUSTOM_HEADERS": "X-Agent-Stream-Key: assec_…\nX-Agent-Stream-Project: 7d0c5a52-3f1e-4c55-9a43-4a3f8b0e2c11"
  }
}
```

- Both sign in with Microsoft Entra ID, which never marks an email as verified, so the IDE
  Surface needs `identity_claim` set to `oid` and each developer's Object ID among their
  Member's identifiers.
- Claude Code reads one `ANTHROPIC_CUSTOM_HEADERS` value, and the local file overrides the
  committed `.claude/settings.json`, so the key and the project are written together with
  the committed header lines and any the developer added to the local file.
- The project is the first of the one the committed file names, by Team id or name, and
  the one the local file already names, that is one of the developer's `projects`; else the
  developer's only project, or the one they pick. The Team id is written, and the client
  shows its name. A repository can only choose among the developer's own projects. With
  `project_required` and no projects, the client stops and says to ask an administrator
  for a Team.
- The file is written owner-only: with mode 0600, and on Windows with an access list that
  grants only the developer's account. In a git repository its path is always added to
  `.git/info/exclude`, and the client refuses to write the key when the file is tracked,
  still not ignored, or when git is missing or cannot read the repository. Git is run from
  `PATH`, never from the repository.
- The Access Point comes only from the developer's own configuration (`agentStream.endpoint`,
  or the helper's `--url`), never from the repository, so a repository cannot send their
  sign-in elsewhere.
- Both reuse a key until less than 7 days, or half its lifetime, are left, then issue a new
  one. On each connect a cached key is first [checked](#checking-a-key), which also brings
  the developer's current `projects`, and a key the IDE Surface no longer accepts, revoked
  or replaced, is replaced. The extension also checks the key every few hours while VS Code
  is open, renews it when it can sign in silently, and updates the other connected folders
  that are open.
- The extension and the helper keep separate keys, and each new key leaves at most two of
  the developer's keys valid. When Claude Code answers 401, connect again in that folder
  (or run the helper with `--renew`).

## Model discovery

`GET {route}/v1/models` on an IDE Surface (`serve_ide_models`) returns the
caller's menu:

1. IDE source auth, then the IDE Surface's own policy with
   `purpose: "discovery"`. A Surface with no source auth admits an anonymous
   caller. The appliance-wide policy is not evaluated for discovery; the input
   carries no `action` or `resource`, and `forwarded_upstream_auth` is `false`.
2. For each member, `ide_member_entry` keeps only exposed members whose Surface
   is enabled, whose Variant resolves, and which is an LLM Surface with a
   model.
3. Each remaining member is kept only if the caller's identity passes the
   member Surface's policy for the member's Variant (a deny or an evaluation
   error hides the model), its team gate, and, on a member with no team
   attribution, the `allowed_models` list of the Member the caller's identity
   resolves to (a caller that matches no Member is not filtered). A team gate 403 hides the model;
   a 429 (a spent quota) does not, so the model stays listed and the refusal
   comes at dispatch.
4. Entries are sorted by `order`, then display name.

Model Policies are not evaluated here; a listed model can still be refused at
dispatch.

The response (`IdeModelsResponse`) is an OpenAI model list with an
`agent_stream` extension per entry and a `catalog_version` fingerprint of the
list, so a client can tell when the menu changed:

```json
{
  "object": "list",
  "catalog_version": "8c1f0d6a2b3e4f50",
  "data": [
    {
      "id": "m365",
      "object": "model",
      "created": 1750000000,
      "owned_by": "m365_copilot",
      "agent_stream": {
        "route": "/llm/ide",
        "surface_id": "copilot",
        "display_name": "Microsoft 365 Copilot",
        "order": 0,
        "model": "copilot",
        "provider": "m365_copilot",
        "upstream_auth_id": "oauth:graph-copilot"
      }
    }
  ]
}
```

Generic OpenAI clients read `id` and ignore the extension. `route` is the IDE
Surface's own route: every model is reached by POSTing there with its `id` as
`model`.

## Bootstrap: `.well-known/agent-stream`

```http
GET {route}/.well-known/agent-stream
```

(`/.well-known/agent-stream.json` is accepted too; `is_wellknown_ide_path`.)

| Property | Value |
| --- | --- |
| Authentication | None. Served before source auth and never policy-gated: a client has no credential yet. It contains only public OAuth identifiers. |
| Content type | `application/json` |
| `200` | The Surface is an IDE Surface with `client_auth` configured. |
| `404` `no_bootstrap` | The Surface is not an IDE Surface, or has no `client_auth`. |

`serve_ide_bootstrap` builds the document with
`IdeCatalogConfig::published_bootstrap`, after overlaying every
referenced OAuth Identifier (`resolve_client_auth`, `resolve_upstreams`).
Reference ids are never published.

```json
{
  "auth": {
    "provider": "entra",
    "tenant_id": "00000000-0000-0000-0000-000000000000",
    "client_id": "11111111-1111-1111-1111-111111111111",
    "scopes": ["api://agent-stream/access_as_user"]
  },
  "upstreams": [
    {
      "id": "oauth:graph-copilot",
      "provider": "entra",
      "tenant_id": "00000000-0000-0000-0000-000000000000",
      "client_id": "22222222-2222-2222-2222-222222222222",
      "scopes": ["https://graph.microsoft.com/Sites.Read.All", "https://graph.microsoft.com/Mail.Read"]
    }
  ],
  "models_path": "/v1/models",
  "chat_path": "/v1/chat/completions",
  "personal_key_path": "/v1/personal-key"
}
```

### `auth`: front-door sign-in

The one sign-in that identifies the caller to Agent Stream. The token it yields
is what the IDE Surface's `jwt_bearer` source auth verifies, what policies see
as `input.source_auth.claims`, and what a `forward_caller_token` member
forwards when the model has no upstream slot.

| Field | Type | Notes |
| --- | --- | --- |
| `provider` | string | `entra`, `okta` or `oidc` (from the OAuth Identifier's shape). Inline values default to `entra`. |
| `tenant_id` | string | Entra directory; blank for Okta and OIDC profiles. |
| `client_id` | string | Public client the editor requests the token with. |
| `scopes` | string[] | Scopes to request. |

The front-door scopes must yield a token the IDE Surface's JWT verification
strategy can verify: one issued for your own API, signed by keys in the
strategy's JWKS. A token requested with Microsoft Graph scopes is issued for
Graph and does not verify there; Graph scopes belong on an upstream slot.

### `upstreams`: upstream slots

Additional sign-ins a client acquires so a member can forward the right token
to its provider: needed when the front door and a member's upstream accept
different audiences (Microsoft 365 Copilot needs a Graph token), or members
live in different tenants.

| Field | Type | Notes |
| --- | --- | --- |
| `id` | string | `oauth:{profile_id}`. A model entry names it as `agent_stream.upstream_auth_id`; clients key their token cache on it. |
| `provider`, `tenant_id`, `client_id`, `scopes` | | As in `auth`, from the referenced profile. |

Slots are synthesised, never authored: `synthesized_upstreams` emits one slot
per distinct member `upstream_oauth_identifier_id`, deduplicated when members
share a profile, and `IdeModelEntry::from_member` stamps the same id on each
referencing member's entry. Omitted when no member names an upstream profile.

A slot asks the developer's sign-in for a token to another service, which the
client then sends to the IDE Surface, so the [VS Code extension](#vs-code-extension)
requests it only for a service the developer names in full in
`agentStream.entra.allowedScopePrefixes`, in their own User settings. The
default, `["api://"]`, covers the front-door sign-in only. For the example
slot above each developer sets:

```jsonc
"agentStream.entra.allowedScopePrefixes": ["api://", "https://graph.microsoft.com/"]
```

A slot for an application in another tenant needs `"api://<application id>/"`
in the same list. Until the service is named, a request to that model stops in
the editor with a message that gives the value to set, and is not sent; without
the slot's token the member would be sent the front-door token. Tell developers
before you add a slot, and when a slot's service changes.

### `models_path`, `chat_path`

Paths relative to the Access Point for discovery (`GET`) and dispatch
(`POST`). Both are fixed to `/v1/models` and `/v1/chat/completions`; a client
should still read them from the document.

### `personal_key_path`

The path relative to the Access Point that issues a [personal key](#personal-keys)
(`POST`) and checks one (`GET`), `/v1/personal-key`. Present only while personal keys are
on.

### Client contract

A client such as the [VS Code extension](#vs-code-extension):

1. Fetches `GET {endpoint}/.well-known/agent-stream` with no credential. On
   `404` it falls back to locally configured sign-in and paths.
2. Signs the caller in with `auth`. Local overrides win over the bootstrap.
3. Discovers models at `GET {endpoint}{models_path}` with the front-door token
   as `Authorization: Bearer`, recording each entry's `upstream_auth_id`.
4. For a model with an `upstream_auth_id`, acquires that slot's token, cached
   per slot.
5. Dispatches to `POST {endpoint}{chat_path}` with
   `Authorization: Bearer {front-door token}` and, only for a model with a
   slot, `X-Agent-Stream-Upstream-Authorization: Bearer {slot token}`.

A client that ignores `upstreams` still works for every model without a slot.

When the bootstrap carries `personal_key_path`, the IDE Surface authenticates callers with
[personal keys](#personal-keys) instead. A client then sends the sign-in token only to
`POST {endpoint}{personal_key_path}`, sends the returned `key` in the returned `header` on
discovery and dispatch, and signs in again for a new key before `expires_at`; an expired key
is refused with 401 `source_authentication_failed`. A client reusing a key it kept checks it
with `GET {endpoint}{personal_key_path}`, which also returns the developer's current
projects.

## OAuth Identifiers

An OAuth Identifier ([`src/oauth_identifiers/models.rs`](../src/oauth_identifiers/models.rs))
is a named, stored set of **public** sign-in identifiers; no secret is stored.
`client_id` and `scopes` are common; the authority depends on the shape,
tagged by `provider`:

| `provider` | Fields | Authority |
| --- | --- | --- |
| `entra` | `tenant_id` | `https://login.microsoftonline.com/{tenant_id}` |
| `okta` | `domain`, optional `authorization_server_id` | `https://{domain}/oauth2/{id or "default"}` |
| `oidc` | `issuer` | The issuer URL |

Three places reference a profile by id, so an edit reaches every referrer:

| Referrer | Field | Use |
| --- | --- | --- |
| IDE front-door sign-in | `client_auth.oauth_identifier_id` | Published as the bootstrap's `auth` |
| Member upstream sign-in | `upstream_oauth_identifier_id` | Published as an upstream slot |
| Sandbox sign-in on any Surface | `sandbox_oauth_identifier_id` | Resolved in the browser to an OAuth 2.0 authorization-code + PKCE flow for the dashboard's "Sign in to test"; the server never reads it |

When the profile referenced by `client_auth` does not resolve, its inline values
are published instead. An upstream slot whose profile does not resolve is still
published under its `oauth:{profile_id}` id, with provider `entra` and no tenant,
client id or scopes. The VS Code extension does not send a request for a model
whose slot has no scope: the message asks the developer to have the slot checked.

Routes ([`src/oauth_identifiers/router.rs`](../src/oauth_identifiers/router.rs)),
under `/api/v1`:

| Method and path | Feature |
| --- | --- |
| `GET /api/v1/oauth-identifiers`, `GET /api/v1/oauth-identifiers/{id}` | `oauth_identifiers.view` |
| `POST /api/v1/oauth-identifiers`, `PUT /api/v1/oauth-identifiers/{id}` | `oauth_identifiers.edit` |
| `DELETE /api/v1/oauth-identifiers/{id}` | `oauth_identifiers.delete` |

All three default to administrator. A profile records an `owner_tenant_id`; a
tenant-scoped token reads and changes only its own tenant's profiles, within
its resource scope.

## Management previews

| Route | Returns |
| --- | --- |
| `GET /api/v1/pipes/{pipe_id}/ide-catalog/preview` | Every exposed, enabled LLM member entry, unfiltered (`build_ide_catalog_preview`). A real caller may get a subset. |
| `GET /api/v1/pipes/{pipe_id}/ide-catalog/bootstrap` | `{ published, well_known_path, bootstrap }`, built by the same code as the live endpoint. |

The dashboard's IDE editor Sandbox tab shows both.

## VS Code extension

[`clients/vscode-agent-stream`](../clients/vscode-agent-stream/README.md) (the
**Agent Stream Connector**) registers Agent Stream as a GitHub Copilot Chat
model provider, usable in Ask, Edit, Agent and Plan modes. It holds no provider
key: every request carries the developer's Microsoft Entra token, acquired and
refreshed by VS Code's Microsoft account provider.

- Setting `agentStream.endpoint` to an IDE Surface Access Point is enough: the
  extension reads the bootstrap, signs in, lists `/v1/models` in the picker and
  dispatches to the same Access Point. `agentStream.entra.*`,
  `agentStream.modelsPath` and `agentStream.chatPath` override the bootstrap.
- It requests a sign-in scope the bootstrap publishes only if the scope's
  service is in the developer's `agentStream.entra.allowedScopePrefixes`
  (default `["api://"]`).
- For a model with an `upstream_auth_id` it acquires that slot's token and
  sends it in `X-Agent-Stream-Upstream-Authorization`, once the developer has
  named the slot's service in that setting; see
  [Upstream slots](#upstreams-upstream-slots). A model whose `upstream_auth_id`
  names no slot in the bootstrap, or is not text, is not sent. Before sign-in the
  picker may show the `agentStream.models` fallback list; a request then lists the
  models with the sign-in first, so a published model keeps its slot.
- An answer, streamed or not, that goes silent for longer than
  `agentStream.streamIdleTimeoutSeconds` (default 300) is abandoned, and Stop
  ends it at any time.
- **Agent Stream: Refresh Models** re-fetches the menu; **Agent Stream: Show
  Logs** shows configuration, request URLs and statuses.
- **Agent Stream: Connect Claude Code to this workspace** takes a
  [personal key](#personal-keys) from an IDE Surface that issues them and writes
  it, with the project, into the workspace's Claude Code settings; see
  [Connecting Claude Code](#connecting-claude-code).
- Errors name the endpoint tried and distinguish an unreachable appliance, a
  wrong Access Point and a Surface with no bootstrap.
- The extension supports Entra only and needs v2 access tokens, since the JWT
  verification strategy expects the v2 issuer.

## Known limitations

- **No resilience at the front door.** Circuit breaking, retry and failover run
  only on the member LLM Surface.
- **One client sign-in provider in practice.** The bootstrap publishes Okta and
  OIDC profiles (with a blank `tenant_id`), but the bundled extension signs in
  with Entra only.
- **Fixed paths.** `models_path` and `chat_path` are always `/v1/models` and
  `/v1/chat/completions`.
- **The VS Code extension's chat does not use personal keys.** It sends its sign-in token on
  discovery and dispatch, so it cannot use an IDE Surface with personal keys on; only
  Claude Code, connected through the extension or the helper, uses them.
- **Model Policies apply at dispatch only.** Discovery may list a model a Model
  Policy then refuses.
- **Anthropic pass-through runs no content stage.** Members that need Prompt Guard, a
  Judge, a Jury, a Decider, an Expert Witness, the response cache, server tools or a
  parameter override cannot serve pass-through traffic, so pass-through needs a Catalogue
  of Anthropic members only, and pass-through traffic is never failed over or retried.

## Related

- [M365_COPILOT.md](M365_COPILOT.md): the member that needs an upstream slot.
- [SOURCE_AUTH.md](SOURCE_AUTH.md): `jwt_bearer` and JWT verification
  strategies.
- [POLICY.md](POLICY.md): appliance-wide policies, `ide.policy` and Model
  Policies.
- [PROVIDERS_AND_CREDENTIALS.md](PROVIDERS_AND_CREDENTIALS.md): caller keys and
  identity pass-through.
- [USAGE_LIMITS_AND_ATTRIBUTION.md](USAGE_LIMITS_AND_ATTRIBUTION.md): the team
  gate members run.
- [RBAC.md](RBAC.md): `pipes.*` and `oauth_identifiers.*`.
- [OBSERVABILITY.md](OBSERVABILITY.md): the telemetry mirrored onto the IDE
  Surface.
- [`clients/vscode-agent-stream/README.md`](../clients/vscode-agent-stream/README.md):
  extension setup.
- [ARCHITECTURE.md](../ARCHITECTURE.md#ide-surface-dispatch): where dispatch
  sits in the request path.
