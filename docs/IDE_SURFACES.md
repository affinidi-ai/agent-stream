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
5. **Member lookup.** The request's `model` must equal the `model_id()` of an
   exposed member; the member's Surface must exist and be enabled.
6. **Model Policy**, when the member has `opa_policy_id`, under the
   front-door identity. A policy that is set but not compiled fails closed.
7. **Member LLM Surface pipeline.** The request is re-pointed at the member
   Surface (and its Variant) and continues from the Router and Variant stage
   on: the member's inbound policy, team gate, usage limits, guards, executor
   and recording. The member's source auth is skipped; the identity
   authenticated at the IDE front door is carried in.

```mermaid
flowchart TB
    A[IDE source auth] --> B[Appliance-wide IDE policy]
    B --> C[IDE Surface policy]
    C --> D[IDE rate limit]
    D --> E["Member lookup by model id"]
    E --> F[Model Policy]
    F --> G["Member LLM Surface pipeline,<br/>from the Router and Variant stage"]
```

Before step 7 the `model` field is removed from the body, so the member's own
provider configuration supplies the upstream model. Circuit breaking, retry
and failover belong to the member, not the IDE front door.

`POST {route}/v1/vp-challenge` is the exception: it dispatches nothing. When an
exposed, enabled member has VP evidence enabled, it issues the VP challenge
that member redeems in step 7, after IDE source auth only. An IDE Surface takes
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
| 401 | `caller_credential_required` | The IDE Surface forwards the caller's own Anthropic credential and the request carried none |
| 400 | `project_required` | Project attribution requires a project and the request named none |
| 400 | `project_invalid` | The `X-Agent-Stream-Project` header is not text, or longer than 256 characters |
| 403 | `project_not_permitted` | The project is not one of the caller's Teams, names more than one of them, or is a Team the member Surface does not permit (from the member's team gate) |
| 400 | `project_attribution_unavailable` | A request named a project but the member Surface attributes no usage to Teams |

After dispatch, refusals are the member LLM Surface's own; see
[ARCHITECTURE.md](../ARCHITECTURE.md#front-door-and-gates).

### Credentials on a dispatched request

The IDE front door's credential authenticates the caller only:

- A dispatched request never offers `Authorization` or
  `X-Agent-Stream-Upstream-Authorization` to a member's provider as the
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
metrics, cost, the activity log and a `[PIPE:{ide}]` log line. Failures and
guard rejections are mirrored too. So the IDE Surface's own Monitoring and Logs
show its traffic, and the cost recorded on it equals the member's cost for the
same execution.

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
| `{route}/v1/messages` | The body goes upstream unchanged, apart from `model`, which becomes the member's model. `anthropic-version` and `anthropic-beta` are sent as the caller sent them, in place of the provider's own. The answer, streamed or not, comes back unchanged, metered from Anthropic's own `usage`. |
| `{route}/v1/messages/count_tokens` | Sent to the upstream's `count_tokens` endpoint and answered unchanged. A count costs nothing, so it is not metered or recorded. |

A query string such as `?beta=true` is ignored. OpenAI Chat and Responses requests on the
same IDE Surface are converted as before.

The member's upstream must take the Anthropic Messages format: an `anthropic` provider, or
an OpenAI-compatible provider with `api_schema: "anthropic"`, whose base URL gets the
caller's path.

### What runs

Every gate up to the content stages runs as for any dispatched request: the IDE front door,
then the member's Router and Variant stage, inbound policy, team gate, model allow-list and
Surface usage limits. Before the call the executor checks the circuit breaker, the rate
limit, the platform-key budget and metering, and the shared-credential rules. The answer
is recorded like a streamed call on the member and mirrored onto the IDE Surface: usage,
cost, Governance Records (with the text of the answer), `pipe.executed`, usage alerts and
drift.

The stages that read or rewrite the conversation do not run: prompt references, document
ingestion, the audio and image gates, the context-window guard, the IDE Surface's
`max_reasoning_tokens`, failover, load balancing and retries. A member that configures
Prompt Guard rules, a Judge, a Jury, a Decider, an Expert Witness, the response cache or
server tools, or forwards the caller's token (`forward_caller_token`), cannot take
pass-through. Saving the IDE Surface refuses such a member (base or the Variant it names).
A request that still reaches one, after a later edit or through a Variant or routing rule,
is refused with 400 `passthrough_not_supported`.

### Answers and errors

A refusal from the upstream comes back with its status, body and `retry-after`,
unconverted, and is recorded as a failed request. A refusal of the credentials sent (see
[PROVIDERS_AND_CREDENTIALS.md](PROVIDERS_AND_CREDENTIALS.md#a-refused-caller-key-is-final))
gets a generic Anthropic error in place of the provider's body, which can echo part of a
key. The circuit breaker counts a server error or a 429 as a failure; any other refusal is
the request's own and leaves it as it was. On `/v1/messages`, errors Agent Stream raises
itself, such as a policy denial or a spent quota, use the Anthropic error envelope, as for
any Anthropic Messages request.

### The caller's own credential

By default the member's own stored key is sent upstream and the caller's credentials are
not. With `forward_caller_credential`, each caller's own Anthropic credential is sent in
its place, so the provider meters and bills each caller on their own key or sign-in:

```json
"anthropic_passthrough": { "enabled": true, "forward_caller_credential": true }
```

- The caller's `x-api-key` is sent when it sent one, else its `Authorization`, unchanged
  (`caller_credential` in
  [`src/pipes/anthropic_passthrough.rs`](../src/pipes/anthropic_passthrough.rs)). The
  member's stored key and every other provider credential header are dropped, and
  `anthropic-beta` is forwarded as for any pass-through request, which a sign-in token
  needs.
- The IDE Surface must authenticate its callers on another header, such as mTLS or an API
  key in its own header: `x-api-key` and `Authorization` carry the caller's Anthropic
  credential. Saving refuses forwarding without pass-through, without source auth, or with
  source auth that reads either header.
- Only the member's own upstream is sent the credential. A request a Variant or routing
  rule sends to another upstream is refused with 400 `passthrough_not_supported`, rather
  than sent the stored key; so is one whose front door, after an edit on disk, reads either
  header.
- A request that carries neither header is refused with 401 `caller_credential_required`
  before any provider is called.
- The call is labelled `client`
  ([key sources](PROVIDERS_AND_CREDENTIALS.md#key-sources)): its billed cost is zero, its
  catalog cost is still recorded against the Member and Teams, and Member and Team budgets
  do not refuse it; token caps still apply. An operator secret in the member's
  `upstream_headers` makes the call `platform` again.
- An upstream refusal of the credential gets the generic Anthropic error described above,
  never the provider's body, and is never failed over or counted against the circuit
  breaker. The credential is never logged.

### Clients

A client sets the IDE Surface's Access Point as its Anthropic base URL; for Claude Code that
is `ANTHROPIC_BASE_URL`. Each Catalogue member's model id (its mnemonic) must be the model
id the client sends, including any model it uses for background tasks: a model the
Catalogue does not list is refused with 404 `model_not_found`. The client authenticates to
the IDE Surface's own source auth (see [SOURCE_AUTH.md](SOURCE_AUTH.md)); an `x-api-key`
header is read as `Authorization` on `/v1/messages` and `/v1/messages/count_tokens` (see
[CLIENT_API_DIALECTS.md](CLIENT_API_DIALECTS.md#authentication-header-mapping)).

## Project attribution

A caller's request counts against every Team the caller belongs to, so a Member on two
projects charges both. With `project_attribution` on, a request names the project it is
for in the `X-Agent-Stream-Project` header, and its usage, token caps and budgets count that
one Team only ([`src/teams/project.rs`](../src/teams/project.rs)):

```json
"config": {
  "members": [{ "pipe_id": "claude", "mnemonic": "claude-opus-5-5" }],
  "project_attribution": { "enabled": true, "required": true }
}
```

- The header names one of the caller's own enabled Teams: by its id, else by a name that
  matches exactly one of them, ignoring case. A project that is not one of them, or names
  more than one, is refused with 403 `project_not_permitted`. The refusal never says
  whether a Team the caller is not in exists.
- The member LLM Surface's team gate does the narrowing, so the member must attribute
  usage to Teams (`team_attribution`). Saving the IDE Surface refuses a member, base or the
  Variant it names, that does not. A request that names a project and still reaches such a
  member is refused with 400 `project_attribution_unavailable`, rather than recorded
  without its project.
- The named Team must also pass the member's `allowed_teams`. The Member's own budget,
  token cap and rate limits still apply; Team caps and budgets are checked against the
  named Team alone.
- With `required`, a request that names no project is refused with 400
  `project_required`. Without it, such a request counts against every Team of the caller's,
  as on any Surface.
- The header is read after the IDE front door has authenticated and admitted the caller,
  and is never sent upstream. It works for every client dialect, with or without Anthropic
  pass-through.

Usage then reads per project from the Team views: `GET /v1/teams/{id}/usage`, and the
spend report with `scope=team` (see
[USAGE_LIMITS_AND_ATTRIBUTION.md](USAGE_LIMITS_AND_ATTRIBUTION.md#spend-report)).

A client that sends custom headers can name the project per repository. For Claude Code,
set it in the repository's `.claude/settings.json`:

```json
{ "env": { "ANTHROPIC_CUSTOM_HEADERS": "X-Agent-Stream-Project: payments" } }
```

## Personal keys

With `personal_keys` on, a developer signs in once and the IDE Surface issues them a
managed API key of their own ([`src/pipes/personal_keys.rs`](../src/pipes/personal_keys.rs)).
The key authenticates as the identity their sign-in token named, so their Member, Teams and
project attribution apply without an operator handing keys out. Together with
[the caller's own credential](#the-callers-own-credential), a developer keeps their own
Anthropic sign-in: Claude Code sends it in `Authorization`, which is sent upstream, and the
personal key in its own header, which identifies them to Agent Stream.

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
        "identity_claim": "email",
        "lifetime_days": 30
      }
    }
  }
}
```

| Field | Default | Notes |
| --- | --- | --- |
| `sign_in` | required | The check the sign-in token must pass: a JWT verification strategy and the accepted audiences, as for `jwt_bearer` source auth ([SOURCE_AUTH.md](SOURCE_AUTH.md)). |
| `identity_claim` | `email` | The token claim that names the developer. Entra access tokens carry `email` only as an optional claim; `preferred_username` or `oid` work when Members are identified by them. |
| `lifetime_days` | `30` | Days a key stays valid, 1 to 90. |

Saving refuses personal keys without `client_auth`, which tells clients how to sign in, and
unless the IDE Surface's source auth is `api_key_provider`, reading its key from a header,
with `agent_id` set to the IDE Surface's own id, so a personal key opens no other Surface.

### Issuing a key

```http
POST {route}/v1/personal-key
Authorization: Bearer {sign-in token}
```

```json
{
  "key": "atgs_…",
  "key_id": "atgk_…",
  "header": "X-Agent-Stream-Key",
  "identity": "dana@example.com",
  "expires_at": "2027-01-01T00:00:00Z",
  "projects": ["payments", "search"]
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
- `header` names the header to send it in. `projects` lists the developer's Teams by name
  when [project attribution](#project-attribution) is on.
- Each new key removes the developer's older keys except the newest that is still valid, so
  at most two are valid at once and a session still using the previous key keeps working
  while a client renews.
- The path takes no other credential: it does not run the IDE Surface's source auth, policies
  or rate limit. Who may sign in is decided by the identity provider and the JWT
  verification strategy.
- Refusals: 404 `not_found` (the Surface issues no personal keys), 401 `sign_in_failed` (no
  sign-in token, or one that does not verify), 403 `sign_in_refused` (the token names no one
  in `identity_claim`, or the developer's Member is disabled), 503
  `personal_keys_unavailable`.
- Each key issued, and each refused sign-in, is logged to the `security_audit` target
  (`personal_key_issued`, `personal_key_refused`); the key itself is never logged.

### Identity on requests

A personal key authenticates as the identity it was issued to rather than its key id
([SOURCE_AUTH.md](SOURCE_AUTH.md#api-key)). A member LLM Surface whose
`team_attribution` reads `{ "type": "api_key" }` therefore resolves the Member whose
identifier is that value, for example their email. A key an operator creates keeps
authenticating as its key id.

To stop a developer:

- Disable their Member. No new key is issued to them, and member LLM Surfaces that
  attribute usage to Teams refuse their requests at once with 403.
- Revoke or delete their keys with the IDE Surface's API keys. While their sign-in still
  works they can sign in for another key, so disable the Member or their account at the
  identity provider as well.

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
    "ANTHROPIC_CUSTOM_HEADERS": "X-Agent-Stream-Key: atgs_…\nX-Agent-Stream-Project: payments"
  }
}
```

- Claude Code reads one `ANTHROPIC_CUSTOM_HEADERS` value, and the local file overrides the
  committed `.claude/settings.json`, so the key and the project are written together. The
  project comes from the one the committed file names, else the developer picks from
  `projects`.
- The file is added to the repository's `.git/info/exclude` when git does not already
  ignore it, and written readable by the developer only.
- The Access Point comes only from the developer's own configuration (`agentStream.endpoint`,
  or the helper's `--url`), never from the repository, so a repository cannot send their
  sign-in elsewhere.
- Both reuse a key until it has 7 days left, then issue a new one; the extension renews in
  the background when VS Code can sign in silently.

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

### `models_path`, `chat_path`

Paths relative to the Access Point for discovery (`GET`) and dispatch
(`POST`). Both are fixed to `/v1/models` and `/v1/chat/completions`; a client
should still read them from the document.

### `personal_key_path`

The path relative to the Access Point that issues a [personal key](#personal-keys)
(`POST`), `/v1/personal-key`. Present only while personal keys are on.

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
client id or scopes.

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
- For a model with an `upstream_auth_id` it acquires that slot's token and
  sends it in `X-Agent-Stream-Upstream-Authorization`.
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
- **Model Policies apply at dispatch only.** Discovery may list a model a Model
  Policy then refuses.
- **Anthropic pass-through runs no content stage.** Members that need Prompt Guard, a
  Judge, a Jury, a Decider, an Expert Witness, the response cache or server tools cannot
  serve pass-through traffic, and pass-through traffic is never failed over or retried.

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
