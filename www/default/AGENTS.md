# Frontend Agent Instructions

These instructions apply to work under `www/default/`, the dashboard shipped with Agent
Stream. Paths below are relative to `www/default/`.

## Scope

Use this file when building or editing the React dashboard frontend.

Applies to:

1. `src/pages/**`
2. `src/components/**`
3. `src/context/**`
4. `src/utils/**` when changes are frontend-specific
5. frontend config files in `www/default/`

## Design patterns

For a fast, snippet-first cheat sheet of the reusable UI patterns (tabs, badges,
buttons, empty states, list/table, page shell) and a new-page recipe, see
[`www/default/DESIGN_PATTERNS.md`](./DESIGN_PATTERNS.md).

## Frontend Working Rules

1. Preserve existing dashboard visual language before introducing new UI patterns.
2. Prefer shared dashboard building blocks before creating page-local alternatives.
3. Keep page entry files orchestration-focused; move page-owned logic into sections, hooks, helpers, and local types when needed.
4. If logic is only used by one page folder, keep it inside that page folder unless it becomes genuinely shared.
5. Prefer configuration-driven rendering over duplicated sibling JSX sections.
6. Avoid introducing `any` in new frontend code.
7. Do not add new design systems, component libraries, or styling approaches unless explicitly requested.
8. Every new interactive element ships with a `data-testid`. Page
   roots use `page-<area>`; CTAs use `<area>-<verb>-button`; list items use
   `<area>-card-<id>` / `<area>-row-<id>`. New wizards use `wizard-<name>` plus
   `wizard-step-<name>` and `wizard-next` / `wizard-back` / `wizard-submit`; the existing
   wizards do not set these IDs yet. Tests under `ui-tests/specs/` are the consumer.
9. The Access Token editor has a single collapsed **Advanced resource scoping** card:
   edit the canonical `TENANT:${header}:<kind>:<id-pattern>` and required headers
   directly, require exactly one tenant-header placeholder occurrence, show
   appliance/tenant/invalid inference, and preview the exact canonical target the
   backend matches with a live tester that reports full-value header outcomes. Existing
   values must never be silently rewritten. Broad selectors remain subject to
   trusted-edge enforcement. Agent Stream keeps its own resource-kind vocabulary.
   Bound-user copy distinguishes the PAT subject from its audit creator: the dashboard
   creates a root PAT for the current administrator, while the API may bind it to an
   approved `subject_user_id` and `created_by` keeps the issuer.
10. New Access Tokens use a create-only expiry control: default to **Never expires**;
    disabling it reveals a required local date/time input with future and 3650-day
    bounds, submitted as exact UTC `expires_at`. The native date/time chrome follows the
    active light/dark color scheme. In dark theme, the disabled Never field uses the
    shared muted-slate fill, border, and text at full opacity. Expiry is immutable after
    creation. `/access-tokens/new` presets the create form from query parameters
    (`accessTokenPrefill`) without submitting; its **Copy creation link** button (create
    mode only, `accessTokenPermalinkQuery`) copies that link only while the form is
    valid. Scopes the operator cannot grant show as red pills that block save, and the
    created card keeps the new secret masked behind a **Copy** button.
11. Integration starting content comes from `utils/integrationSamples.ts`, never
    from hard-coded samples in the forms.
    `buildIntegrationSamples` builds, for the selected category, the
    Stream/Webhook JSON payload (**Event Payload Template** / **Payload
    Template**), the Email subject and body, and the Slack message text from the
    backend runtime-variable catalogue (`GET /integrations/runtime-variables`:
    the general variables plus the category's own), so a sample only uses
    variables that category can substitute. A category variable only some of its
    events fill (`EVENT_SPECIFIC_VARIABLES`: `OUTCOME`, filled on `user.deleted`)
    is left out, since the sample serves every event. A Stream/Webhook payload
    sample writes no `timestamp` key: the appliance sets each such delivery's
    top-level `event_id` and `occurred_at`. Email and Slack samples, and the
    content placeholders, show the time as `${OCCURRED_AT}`, never the
    deprecated `${TIMESTAMP}`. Every sample leads with
    `appliance_id: ${APPLIANCE_ID}` (a general variable the backend fills on
    every delivery and never takes from event or caller values: the **Appliance
    ID** set in Settings › System Settings (`appliance_id`,
    `settings-appliance-id-input`), and
    left unfilled while none is set; it is never the appliance DID.
    `GET /integrations/runtime-variables` returns the set value as its
    `example`, and saving settings clears the cached catalogue). The Appliance
    ID is independent of any Kafka topic name;
    `audit` keeps its curated
    full-record JSON payload, and Email/Slack leave out `AUDIT_RECORD` and
    `AUDIT_VP_JWT`. The Add wizard and Edit page apply it through
    `hooks/useIntegrationSamples.ts`: when the category changes, each type's
    content that is empty or still the previous category's sample (compared
    ignoring key order, since stored payloads have sorted keys) is replaced with
    the new sample, and edited content is kept. The Edit page starts only after
    the integration has loaded, so stored content is never replaced on open.
12. The **Governance Audit** integration category (`audit`) is offered in the
    Add and Edit category selects only to users with `audit.view`
    (`selectableCategories` in `utils/auditIntegrations.ts`), for every
    integration type: Email and Slack are allowed and send one message per
    record. Choosing it shows the **Governance Audit** card
    (`components/integrations/AuditIntegrationCard.tsx`,
    `integration-audit-card`) at the top of the right column; for Stream and
    Webhook (`AUDIT_PAYLOAD_TYPES`, the types with a JSON payload) its **Use
    audit record template** action
    (`integration-audit-template-button`) replaces the payload with the audit
    template (routing fields plus `record: ${AUDIT_RECORD}`). The Add wizard
    honours `?category=` and `?type=` once permissions have loaded and never
    overrides a category the user already picked; a requested category the user
    can't choose shows the `integration-category-unavailable` warning instead of
    silently falling back.
13. Integration credentials are never shown again after save, so the forms in
    `components/integration-forms/` never prefill them. A field that must be a
    secret reference (Email SMTP password, Stream SASL password) is a
    `CredentialSecretField` (the shared `SecretSelector` plus a **Create secret**
    link that opens `/secrets/new` in a new tab, so the half-filled form is kept;
    `useSecretOptions` reloads the secrets when the window regains focus; it
    reads them only with `secrets.view`, waiting for permissions to load, and the
    link shows only with `secrets.edit`) bound
    to `<key>_secret_id`. The SMTP password is required on create, and so is the
    SASL password of a Kafka stream with a SASL security protocol; both are
    optional on edit. A Kafka stream offers **Security Protocol**
    (`stream-kafka-security-protocol`: plaintext, ssl, sasl_plaintext, sasl_ssl)
    and, for a SASL protocol, **SASL Mechanism** (`stream-kafka-sasl-mechanism`:
    PLAIN, SCRAM-SHA-256, SCRAM-SHA-512) with the username
    (`stream-sasl-username-input`) and password secret; it saves
    `security_protocol` instead of `auth_type`, and a stream saved with only
    `auth_type` opens as the protocol the server reads from it
    (`sendsSaslCredentials` in `StreamIntegrationForm.tsx` decides for the Edit
    page's save check). Pulsar keeps its Authentication Type select. Kinesis has no credential
    fields: it uses the appliance's AWS credential chain (environment, profile or
    IAM role). Integration URLs (Slack `webhook_url`, Webhook `url`, Stream
    `redis_url`) are accepted only as secret references: each is a
    `UrlCredentialField`, a `CredentialSecretField` bound to `<key>_secret_id`
    with no typed input, required on create and on edit. In edit mode it shows
    the host the server pinned for the saved secret
    (`configuration.pinned_destination[<key>]`, `<testId>-pinned-destination`,
    "Sends to hooks.slack.com:443") and, once a different secret is picked, that
    the new destination is checked on save. An edited integration that loaded
    with neither a reference nor a pinned host for that URL shows
    `<testId>-legacy-hint` ("This integration may still use a URL typed in
    earlier…") until a secret is picked. The "keep saved" hints and relaxed
    `required` for the SMTP password, SASL password and signing secret apply only
    when the field was not loaded as a secret reference: the server keeps an
    inline credential a save leaves out, but not a `<key>_secret_id`, so a
    cleared reference never claims to keep anything. The Edit page is the single
    source of truth: it records the references the integration loaded with
    (`loadedSecretReferences`) and the pinned hosts (`pinnedDestinations`) once
    and passes them to the forms as `loadedReferences` and `pinnedDestinations`,
    so a form remounted by a category change still knows what was saved; the Add
    wizard passes nothing. Its save checks refuse a blank URL secret, a cleared
    SMTP password, SASL password or signing secret that was loaded as a
    reference, and a typed signing secret shorter than 32 characters (the form
    marks it invalid and its help text states the minimum; the generated UUID
    is 36). Cmd/Ctrl+S submits through `requestSubmit()` so browser constraint
    validation runs first. The Webhook signing secret stays inline: it is
    generated only on create; on edit it starts blank and is kept unless
    replaced. Webhook **Secret Headers** rows (`SecretHeaderRows`)
    round-trip `headers_secret_id`; in the headers JSON a saved credential header
    (any name containing auth, cookie, cred, key, pass, secret, session or
    token, in any case) is kept when left out
    and `"Name": null` removes it. Credential pickers take the form's `disabled`
    (`SecretSelector` `locked`, which keeps the selection shown) while saving.
    Integration secret pickers pass `autoSelectSole={false}` so a blank picker
    keeps its meaning. Saves and tests build the configuration with
    `credentialPayload` (`utils/integrationCredentials.ts`), which never sends a
    credential together with its reference, leaves a blank signing secret out,
    and drops the server-recorded `pinned_destination`.
    The integration list and connection-point **Test** buttons send
    `integration_id` with the configuration as loaded. Integration pickers read
    `GET /integrations` only with `integrations.view`
    (`hooks/useIntegrationsAccess.ts`); without it they show
    `IntegrationsAdminOnlyNotice` ("Integrations are managed by
    administrators."; each call site passes its own `data-testid`) and leave
    saved selections untouched: the Surface and IDE Surface **Integrations** tab
    and the connection-point wizard and editor (`integrations-admin-only-notice`),
    usage alerts (`usage-alert-<i>-admin-only`), governance export targets
    (`surface-governance-integrations-admin-only`), and drift alerts
    (`drift-alert-integrations-admin-only`). The connection-point editor shows
    **Test Integrations** (`connection-point-test-integrations-button`) only with
    `integrations.view` and `integrations.edit`. The connection secret appears
    only on the creation wizard's last step (`CompleteStep`), from the create
    response; Connection Point reads never return it, so the editor has no
    secret field.
14. Text from the server or a user (messages, names, log lines) reaches the DOM as
    text: through React, or `textContent` outside it. `utils/toaster.ts` builds its
    toast with DOM APIs for this reason. Where a view must build an HTML string
    (`dangerouslySetInnerHTML`, the log viewers), every interpolated value that is
    not a constant goes through `escapeHtml` (`utils/escapeHtml.ts`).
15. The wording that says what deleting a user does (the delete button title, the confirm
    notice, the success toast, the `DELETED` badge, the "Deleted:" and "Provider account:"
    headings and the label of a kept user's provider account, and the notice on the Edit User
    page) comes from `utils/userDelete.ts`, never inline, so every place that deletes a user
    says the same thing. The wording follows the user's `sign_in_method`: an `oidc` or `saml`
    user gets a title and a confirm notice that say the record is kept disabled and what
    approving it again does, and a `passkey` user gets no OpenID Connect or SAML wording. The
    notice is the `confirmNotice` of `DeleteButton` (the shorter text in the Users table);
    `DeleteButton` keeps its `role="status"` region (test id `delete-confirm-notice`) mounted
    and fills it only while confirming. Success toasts, including the Edit User page toast
    after delete and the Notifications reject toast, follow the `outcome` the delete returns
    (`removed` or `kept`). A kept record is one with `deleted_at`: it shows the `DELETED` badge
    (`users-deleted-badge-<user_id>`, `users-modal-deleted-badge`, `edit-user-deleted-badge`),
    the Users status filter (`users-status-filter`) has a `Deleted` choice, and it has no
    delete button (`users-delete-button-<user_id>`, `users-modal-delete-button`,
    `edit-user-delete-button`). The Edit User page shows the provider account and the deleted
    notice with test ids `edit-user-kept-account` and `edit-user-deleted-notice`, and its save
    (`edit-user-save-button`) sends only the fields the administrator changed (nothing when
    nothing changed, and Save stays disabled until the user has loaded), so a page opened
    before a delete cannot approve the kept record by resending the status it loaded. The
    page encodes the route's user id in every API path and shows the delete button only for
    the user it loaded.

16. **Mediator access step.** A new Connection Point (`CreateGatewayConnectionPointWizardPage`)
    and an Add Gateway via Connection Point link (`AddGatewayViaOOBWizardPage`) are created
    paused (`await_mediator_access: true`), then continued at once
    (`POST /connection-points/{id}/continue`, `POST /gateways/{id}/continue`). A mediator that
    admits the new DIDs goes straight on, and the **Mediator Access** step
    (`components/shared/MediatorAccessStep.tsx`, `wizard-step-mediator-access`) never shows
    and never appears in the step bar. Only a `409` with code `mediator_access_refused`
    (`mediatorAccessRefusal` in `utils/mediatorAccess.ts`, read from `ApiError.code` and
    `ApiError.body`) shows it, with the DIDs to add to the mediator's allow list: **Copy All DIDs
    as a Bundle** (one DID per line), then a copy button per DID, **Continue Later** and
    **Test Connection**, both right-aligned. The automatic first refusal shows no refusal
    message; a refusal after **Test Connection** names the refused DID
    (`mediator-access-refused`). Another failure of the first try shows **Try Again**
    (`first-try-retry-button` on the Connection Point wizard, the Connect step's retry on Add
    Gateway), never the step. Connections shows **Waiting for mediator access** and **Continue**
    for a paused gateway (`awaiting-mediator-access`) or Connection Point
    (`awaiting_mediator_access`); **Continue** opens the wizard with `?resume=<id>`, which
    shows the step at once with the same DIDs and does not call Continue first. A resume that
    cannot continue (load failure, already continued, or expired invitation) shows
    `ResumeUnavailableCard` with **Back to Connections**. An expired paused Connection Point
    shows `EXPIRED` and no **Continue**; a paused gateway row does not open its details page
    and a paused gateway's **Gateway Enabled** stays locked. DIDs and mediator names reach the
    DOM as text only, and the copy buttons copy text only.

    **Adding a mediator** (`AddMediatorWizardPage`) uses the same step for one DID, the
    mediator's own did:peer (`our_did`, role `mediator`, labelled "Agent Stream's DID
    for this mediator", `MEDIATOR_DID_LABELS`). The wizard creates the mediator, then calls
    `POST /mediators/{id}/check-access` (`checkMediatorAccess` in `utils/mediatorAccess.ts`).
    Admitted goes straight to Complete, and **Mediator Access** never shows and never
    appears in the step bar. Only a `409 mediator_access_refused` shows it, without a
    refusal message the first time and naming the DID after **Test Connection**. Any other
    failure of the first try shows `wizard-step-first-try-failed` ("Mediator Saved, Not
    Checked Yet") with **Try Again** and **Continue Later**, never the step. The Resolve
    step no longer signs in: `POST /mediators/check-auth` only finds the endpoint, so it
    says "Endpoint Found!" or "No Usable Endpoint!". Mediators shows **Waiting for mediator
    access** (`mediators-awaiting-access-<id>`) and **Continue** (`mediators-continue-button-<id>`,
    which opens `/mediators/wizard?resume=<id>` at the step with the same DID and checks only
    on **Test Connection**) for a mediator with `awaiting_mediator_access`. Re-checking a
    mediator, on its details row and in `MediatorDetailsModal`, shows the waiting state for a
    refusal and "Authentication Check Failed!" for anything else, never "Authentication
    Incompatible"; a trust ping answered `waiting_for_mediator_access` shows a warning
    notice, not an error. The re-check needs `mediators.edit`, so it does not run without it.
17. **DID method field.** Both wizards use `components/shared/DidMethodField.tsx` and
    `utils/didMethods.ts`. `useDidMethodSupport` reads
    `GET /connection-points/did-methods` once (10 second cap); until it answers no method is
    set and **Next** stays disabled, and a failed request falls back to Web. The default is the
    `recommended` method. With a mediator on another machine (`endpoint_is_loopback` false) on a loopback DID
    domain, Web and WebVH are disabled, the reason is shown next to **DID Method**
    (`aria-describedby`), and a picked Web or WebVH switches to Peer. On a private domain a
    softer hint shows while Web or WebVH is selected. With `did_web_unresolvable`, Web is
    disabled. Add Gateway asks for the invitation link first (`enter-link`, `enter-details`, then
    Mediator Access, Connect, Complete), so the details step knows the inviter's mediator:
    `isLoopbackMediatorUrl` and `isLocalMediatorUrl` read the link's host (the backend's `is_loopback_url` and `is_local_url` tiers, no DNS): the first decides the blocking, the second the softer private-domain hint;
    the host is shown as "Inviter's mediator", and `DidMethodField` disables Web and WebVH
    for one on another machine on a loopback domain, with the same reason as the Create Connection
    Point wizard. A pick that is blocked is kept but Peer is used, and `connect-via-oob` is
    sent when leaving the details step. Back from the details step returns to the link; a
    changed link re-evaluates the method.

## Surface builder

The canvas is the source of truth for every element below. Each block is written on save
by a `*FromCanvas` helper and the node is synthesised on load by
`reconcilePipeCanvasGuards`, both in `src/pages/EditPipePage/pipeMappingHelpers.ts`. Every
block can also be edited through the Config JSON view.

To add an LLM Surface element: write its `NodeDefinition` in
`src/components/builder/elements/pipe/definitions.ts` and add it to
`pipeAnchorDefinitions`, which `src/components/builder/elements/index.ts` registers; give
it a `ConfigPanel` (plus a `FullscreenPanel` when it needs a full-page editor); then map it
in `pipeMappingHelpers.ts` with a `*FromCanvas` helper for save and a branch in
`reconcilePipeCanvasGuards` for load. IDE Surface elements follow the same shape with
`ideAnchorDefinitions` in `elements/ide/definitions.ts`, mapped by `nodesFromIde` and the
`readIde*` readers in `elements/ide/ideNodesFromConfig.ts`.

### IDE Catalogue dispatch settings

The Catalogue panel (`IdeCatalogPanel` in `elements/ide/panels.tsx`) holds the IDE
Surface's dispatch settings below its member list. **Anthropic pass-through**
(`ide-catalog-anthropic-passthrough-toggle`) is stored on the `ide-catalog` node as
`anthropic_passthrough`, seeded by `nodesFromIde` from
`pipe_type.config.anthropic_passthrough.enabled`, and saved by `readIdeDispatch` in
`composeIdePayload` as `anthropic_passthrough: { enabled: true }`, left out while off.
Its help text names what keeps a member from taking pass-through, as
`anthropic_passthrough::unsupported_reason` refuses it, and says every member must be an
Anthropic LLM Surface that takes it.
Below it, **Use each caller's own Anthropic credential**
(`ide-catalog-forward-caller-credential-toggle`, node field `forward_caller_credential`) is
disabled until pass-through is on and is saved only with it, as
`anthropic_passthrough.forward_caller_credential: true`; turning pass-through off clears it
(one `updateFields` call). While it is on, a warning
(`ide-catalog-forward-caller-credential-warning`) says each caller's credential goes to the
host its member calls, which anyone who can edit the member can repoint.
**Project attribution** (`ide-catalog-project-attribution-toggle`, node field
`project_attribution`) and, below it, **Require every request to name a project**
(`ide-catalog-project-required-toggle`, node field `project_required`, disabled until
project attribution is on) save as `project_attribution: { enabled: true, required? }`,
left out while off; turning project attribution off clears the required switch (one
`updateFields` call). The help text names **Surface use contributes to team quotas** as the
setting every member needs, and the required switch's help says a request without the header
gets 400 `project_required`, so clients that cannot send custom headers, the Agent Stream
VS Code extension among them, cannot use the Surface. While project attribution is on, a
warning (`ide-catalog-project-attribution-warning`) says a request is charged to and checked
against the named Team only, while the Member's own budget and caps still apply.

### IDE Access Point personal keys

The Access Point panel (`IdeSourcePanel` in `elements/ide/panels.tsx`) holds **Personal
keys** (`ide-source-personal-keys-toggle`) below the OAuth metadata picker, stored on the
`ide-source` node as `personal_keys`. While it is on, the panel shows the sign-in token's
JWT verification strategy (`ide-source-personal-keys-strategy`, node field
`personal_keys_strategy_id`), its accepted audiences as comma- or space-separated text
(`ide-source-personal-keys-audiences`, `personal_keys_audiences`), the claim that names the
developer (`ide-source-personal-keys-claim`, `personal_keys_identity_claim`, default
`email`, with a hint, `ide-source-personal-keys-claim-hint`, that `email` needs a sign-in
marking the address verified and that Entra ID needs `oid`), an optional scope the sign-in
must grant (`ide-source-personal-keys-scope`, `personal_keys_required_scope`, with a hint,
`ide-source-personal-keys-scope-hint`, that Entra lists it without the `api://` prefix) and
the days a key stays valid (`ide-source-personal-keys-lifetime`,
`personal_keys_lifetime_days`, default 30, at most 90). `nodesFromIde` seeds them from
`pipe_type.config.personal_keys`, and `readIdePersonalKeys` saves them in
`composeIdePayload` as `personal_keys: { enabled: true, sign_in: {
jwt_verification_strategy_id, audiences }, identity_claim, lifetime_days, required_scope }`,
left out while off; a blank scope is left out. The stored `sign_in` fields the panel does not show (`token_header`, `token_scheme`)
ride on the node as `personal_keys_sign_in` and are saved unchanged. `ideSourceDefinition.validate` blocks the save while personal keys are on without
published OAuth metadata, a strategy, an audience, a claim, or a lifetime from 1 to 90 days,
or with a scope that is not one name of up to 256 visible characters.

The two API key views (the Secrets page's API Keys tab and `ApiKeyDetailPage`) take a
key's state and actions from `utils/apiKeyStatus.ts`: `apiKeyStateBadge` shows **Active**,
**Expired** (active but past `expires_at`) or **Revoked** (`api-key-status-<key_id>`,
`api-key-detail-status`); `isPersonalApiKey` (issuer method `ide_sign_in`) adds a
**Personal** badge (`api-key-personal-badge-<key_id>`) or the detail page's notice
(`api-key-detail-personal-notice`); and `canRotateApiKey` hides Rotate
(`api-key-rotate-<key_id>`, `api-key-detail-rotate`) on a personal key, which the backend
refuses to rotate. The Secrets tab has an **Expires** column (`api-key-expires-<key_id>`)
and the detail page an **Expires** row (`api-key-detail-expires`), "Never" when unset. Its
search matches the shown state and **Personal**.

### Caller Context

**Caller Context** (`pipe-caller-auth` and `ide-caller-auth`) is the source-authentication
element shared by LLM and IDE Surfaces. Both use the panels in
`src/components/builder/elements/caller-auth/` (`CallerAuthPanel`, `CallerAuthFullscreen`)
and the wire mapping in `caller-auth/sourceAuthMapping.ts`; `callerAuthIncompleteReason`
decides when the node is incomplete (no method, or a missing JWT strategy, audience, API
key secret, or mTLS certificate). The LLM Surface saves it via `sourceAuthFromCanvas`; the
IDE Surface reads it with `readIdeSourceAuth`. **API Key (provider)** (`api_key_provider`)
names the Surface's own id as its `agent_id`, so both editors fix a new Surface's id before
mapping it (`buildPipePayload` mints it once for the payload and the Caller Context) and the
first save is never stored without caller authentication. `buildPipePayload` copies the base
Surface's `source_auth` into every Variant's `overrides` (and removes it when the base has
none), so the saved config shows the caller authentication each Variant enforces; the
appliance also gives a Variant with none the Surface's own. The panel's read-only **Agent
ID** (`caller-auth-agent-id`) reads the `/llm/:pipeId` or `/ide/:pipeId` route param and
says the id is assigned on save until then.

The new-Surface starter picker (`EditPipePage/PipeStarterPicker.tsx`) is shared by both
editors; `surfaceKind` (`llm` by default, `ide` from the IDE editor) names the Surface in its
heading and dialog label.

### Judge and Juror confidence

The Judge (`JudgeTab.tsx`) and each Juror (`JurorEditor.tsx`) have an optional
**Target Confidence** slider. It only asks the model for a confidence score; the
confidence never overrides the decision, and a rejection always stands. Copy must not
suggest that low-confidence rejections become approvals.

### LLM-bound elements: Inputs and Tools

Inputs (**Audio File**, **Audio Stream**, **Image File**, **Document File**) and Tools
(**Web Search**, **Web Fetch**) are LLM-bound palette elements: their definitions carry
`llmTool: true`, so a dragged element binds only to the LLM node's top landing area (the
`pointInLlmLanding` zone, shown as the `surface-tool-landing` strip and an LLM highlight
during drag), becomes a child of the LLM (`parentId: 'pipe-upstream'`), and lays out in one
evenly spaced row above it, Inputs then Tools, centred on the LLM
(`llmToolSlotPosition(ordinal, count)`, `LLM_TOOL_ROW_Y`). This mirrors the Decider
candidate row below the LLM.

- Each element is free-draggable: Auto Layout or a drop seeds it at its slot, then it keeps
  its own `fx`/`fy`. A move persists via `onNodeMove` and survives reload because
  `reconcilePipeCanvasGuards` only synthesises an element that is not already on the
  canvas.
- The LLM-to-tool connector is an orthogonal bus (`llm-tool-bus`): a trunk up from the
  LLM, a horizontal bus, and one vertical drop per element that ends just below its label
  (`TOOL_LABEL_CLEARANCE`). The trunk rises about three-quarters of a witness length
  (`WITNESS_RISE * 0.75`) so the bus clears the Jury-to-LLM redrive arc; `LLM_TOOL_ROW_Y`
  is 200 to leave room. Its links are flagged `llmToolEdge` and skipped by the
  straight-line renderer. It mirrors the IDE `ide-member-bus`.
- Auto Layout (`computePipeAutoLayout`, `PIPE_TOOL_ROW_Y = LLM_TOOL_ROW_Y`) reserves that
  row and places Expert Witnesses below the spine.
- The gated drop lives in `SurfaceCanvas` (dragover/drop); `useSurfaceBuilder.handleDrop`
  creates the node.

Input definitions are `pipeAudioInputDefinition`, `pipeAudioStreamDefinition`,
`pipeImageInputDefinition`, and `pipeDocumentInputDefinition` in
`src/components/builder/elements/pipe/definitions.ts`, with panels in
`InputModalityPanels.tsx`. Each panel's accepted-format checklist is backend-driven: the
backend publishes its supported modalities on `GET /pipes/config` as `input_modalities`,
threaded through `usePipeConfigData` into `PipePanelData.inputModalities`. They save via
`audioInputFromCanvas`, `realtimeFromCanvas`, `imageInputFromCanvas`, and
`documentInputFromCanvas`. Document ingestion is configured on the **Document File**
element.

**Audio Stream** is realtime voice, distinct from the file-based **Audio File**. Its
sidebar has an enable switch and a Configure button; the full-page editor
(`AudioStreamFullscreenPanel.tsx`) holds the max-session-seconds and optional voice
controls, **Voice safety** (enforcement mode and refusal), filler clips whose pickers come
from the published `audio_streams` catalogue, and **Minimum gap after filler**
(`realtime.audio_streams.filler_guard_band_ms`). It shows a config-time capability warning
when the selected model is not realtime-capable, mirroring the backend gate. An enabled
standard Judge on a realtime voice Surface is marked invalid (marching ants and a
save-blocking **Show me** toast).

**Web Search** and **Web Fetch** use the `pipe-web-search` / `pipe-web-fetch` definitions,
with panels that have an engine dropdown and a `SecretSelector`. They save via
`serverToolsFromCanvas`.

### Router

The **Router** (`pipe-router`, `pipeRouterDefinition`) is an edge-bound Inputs-palette
element that snaps onto the inbound edge, first after the Access Point, mirroring the
backend order. It has a sidebar summary (`RouterPanel`) and a full-page rule editor
(`RouterFullscreenPanel`, reusing `RoutingRulesControls`, with the **Attachment type** match
kind and a greyed **Text → base** option). `routing_rules` stays a base form field, shared
with variant-catalogue sync; the node carries only the enable flag and saves via
`routerEnabledFromCanvas`. The form's `routing_enabled` follows the live canvas's Router
through the `readRouter` node seam in `usePipeBuilder`: a Router added, deleted, toggled
or restored by undo sets it to the Router's enable flag, or `false` without one, so the
Config JSON view never shows a stale flag; a load, reseed or Variant switch re-baselines
the seam and leaves the form unmodified. A dropped Router starts enabled, so dropping one,
or undoing its delete, blocks save until it has rules or is toggled off, as the panel toggle
does. Variants never override `routing_rules`, so a Variant canvas
saved without the Router gets the base canvas's Router node on load
(`snapshotFromWireVariant`), including a canvas with no `nodes` array. The Router is
shared: switching Variants or saving copies the active canvas's Router state to every
snapshot, base included (`withRouterFrom`, using `withRouterEnabledFrom`), since save reads
it from the base canvas. A Router added on the active canvas is copied to snapshots without
one, spliced first after the Access Point as an edge drop places it (`withRouterSpliced`:
the first node of the request chain to the LLM is re-linked to it; without that chain it is
appended, dropping a parent the snapshot lacks), and its enable flag to those with one. A Router the active canvas had in its stored
snapshot and no longer has was deleted: it is removed from every snapshot, its children
re-linked to its parent as a canvas delete does. A snapshot that never had the Router is not
read as a deletion. `buildPipePayload` saves `routing_enabled: false` when the canvas has a
node list but no Router. A base canvas without a node list (a Surface created through the
API) takes the Router from the active canvas, and the form value applies only when neither
has a node list. A Variant switch to a canvas without a spine (no node list, or one without
an Access Point, such as `nodes: []` holding at most a Router a propagation appended
detached) splices the live Router into the spine the reseed builds (`withLiveRouterSeeded`),
so switching to such a canvas puts the Router after the Access Point and saving keeps
routing on. A Config JSON apply (`mergeImportedPipeConfig`) starts from the live
canvas (`getCanvasBlob`), so a Surface with no saved canvas still has a node list; a pasted
canvas replaces it only when it differs from the one the Config view shows, and a wire-shaped
paste without one gets only the nodes its own config needs, as load builds them, so a block
the paste leaves out does not survive from the live canvas; it starts from the `nodesFromPipe`
spine, so a Router added or kept there is spliced into the request chain. An apply that changes
`routing_enabled` or `routing_rules` adds, toggles or removes the Router to match, as load
would: present while routing is on or has rules, spliced as an edge drop places it. An apply
that leaves both unchanged keeps the live canvas's Router, so one deleted on the canvas stays
deleted. On load the base canvas's Router flag is set to the saved `routing_enabled`
(`mapPipeToFormData`), so a flag saved off for lack of rules or set through the API is what
the canvas, the Config JSON view and the next save show. A Variant canvas's own Router flag is set to the base's, so a stale stored
flag cannot reach the base and change routing on save. Per-Variant modality and realtime settings round-trip through
the Variant canvas snapshot and `buildPipeVariantOverrides`
(`src/components/builder/pipe-variants/pipeVariantMapping.ts`).

### Drift Harness

The **Drift Harness** (`pipe-drift-harness`, `src/components/builder/elements/drift-harness/`)
is an LLM-bound element in the same row as Inputs and Tools. The node carries only an
enable flag; the full `drift` block stays a base form field and is the single source of
truth for enable (a freshly dropped node persists). It saves via `buildDriftFromCanvas`.
The sidebar shows an enable switch and a Configure button; the full-page editor
(`DriftHarnessFullscreenPanel`) covers enable, sampling rate, the **Warn** and **Drift**
thresholds (explained in the UI as relative-change-from-baseline levels: Warn is amber,
Drift is red), **Block saves on regression**, **Replay evaluation** (an embeddings model
picked from catalogue dropdowns by `EmbeddingsTargetEditor` with a `filter_tag`-filtered
secret, never a typed URL; an auto-run schedule; a max-sessions cap; a per-run cost
ceiling), and **Drift alerts** (`DriftAlertControls`: the `llm_drift`-category
integrations to notify and the re-alert cadence). The page header shows a **Drift** badge
while monitoring is enabled.

### Governance recording

The Surface properties panel has a **Governance recording** feature row that opens the
Surface Configuration full-page editor: enable, which interactions are recorded, which keep
bodies, streaming capture, local retention, and export targets (OpenTelemetry and/or
selected integrations). The page header shows a **Governance** indicator while recording
is enabled. `GovernanceRecordingControls` in `SurfacePanel.tsx` renders both choices as
three-way selects (`surface-governance-record-outcomes`: every interaction, blocked only,
blocked and failed; `surface-governance-capture-bodies`: every recorded interaction,
blocked only, never) and saves exactly the values the backend writes (`true`, `"blocked"`,
`false`; `all`, `blocked`, `blocked_and_failed`).

## LLM configuration tab

`src/pages/EditPipePage/tabs/LLMConfigTab.tsx` holds:

- The **Upstream Headers** card. `upstream_headers` round-trips via `mapPipeToFormData` /
  `buildUpstreamHeaders` in `pipeMappingHelpers.ts`, which drops a half-filled row rather
  than failing the save. Target `headers` ride inside the target objects, which the editor
  carries through a save unchanged. Each Variant carries its own list: `upstream_headers`
  is a `PIPE_VARIANT_FIELDS` snapshot field, so the card edits the active Variant's list, a
  new Variant starts as a copy of the one it was created from, and the list round-trips
  through `buildPipeVariantOverrides` / `snapshotFromWireVariant`
  (`src/components/builder/pipe-variants/`), which mirror the backend's resolve semantics.
- The **Context Window Management** card. `context_management` round-trips via
  `buildContextManagement` / `mapContextManagement` on `PipeFormData`.

`upstream_pricing` round-trips through the form unedited. The Models page (`/llm-providers`)
and its sidebar entry need `llm_catalog.edit`.

An `llm_catalog_update` notification shows the backend's title and message. When
`metadata.link` is a dashboard path (`isDashboardPath`; the backend sends `/llm` when an
install affects Surfaces using a deprecated model), its modal appends a plain **Go to LLM
Surfaces** link (`notification-model-list-link`) to that path inline, right after the message
text; otherwise there is no link. When `metadata.outcome` is `available` (manual mode), holders
of `llm_catalog.edit` also see a notice (`notification-model-list-install-notice`) with an
**Install it** link (`notification-models-page-link`) to `/llm-providers?tab=built-in`; the
notification itself installs nothing.

The Built-In card shows holders of `llm_catalog.edit`, while `GET /llm-providers/refresh`
answers `available: true`:

- in its header, the installed model list and when it was last checked, as a relative time
  (`llm-catalog-version`). The page reloads the status every `STATUS_POLL_MS` (60 s) while it
  is open, except while it follows an automatic install, so a list found pending later shows
  **Update available** without a reload, and a list installed elsewhere (the daily check in
  automatic mode, another editor) reloads the providers and drops the page's last-install
  review. That includes the first list on an appliance that had none installed, and a change
  back to none;
- above the table, the **Automatically apply model list** strip (`UpdateModeStrip.tsx`,
  `llm-update-mode`): one description for both modes (`llm-update-mode-description`,
  `UPDATE_MODE_DESCRIPTION`) and inline **Manual** / **Automatic** radios (`form-check-inline`, as on
  the Edit User page; `llm-update-mode-manual`, `llm-update-mode-automatic`) that send
  `PUT /llm-providers/refresh/mode` with `update_mode` and show the status it answers. An
  error shows in the card body (`llm-update-mode-error`) and keeps the mode. A switch from
  manual to automatic with a `pending` publication shows `llm-auto-install-msg` ("Installing
  model list {version}…") and polls the status (`AUTO_INSTALL_POLLS` × `AUTO_INSTALL_POLL_MS`)
  until that publication is no longer pending, then reloads the providers; if it is still
  pending after the last poll, `llm-auto-install-held` says it is not installed yet;
- in its header, in manual mode with a `pending` publication only (`showUpdateButton`), a
  primary **Update available · {version}** button (`llm-update-available-button`, download
  icon). It opens the review drawer (`llm-update-drawer`,
  `ModelListReviewDrawer.tsx`, a react-bootstrap `Offcanvas` from the right,
  `min(720px, 100vw)` wide) built from `GET /llm-providers/refresh/review`. The review loads
  each time the drawer opens, so reopening it shows current Surfaces and retries a failed
  review. It is cleared whenever the drawer closes or `pending.version_id` changes; a review whose `version_id` is not the
  pending one is dropped, shows `STALE_REVIEW_TEXT` and reloads the status, so Install stays
  disabled until the matching review arrives:
  - Four summary tiles: new models for your providers (`llm-update-count`), new providers
    (`llm-update-new-provider-count`), models being removed (`llm-update-removed-count`) and
    Surfaces affected (`llm-update-affected-count`).
  - New models per switched-on provider (`llm-update-provider-row-<enum>`, chips styled in
    `ModelListReviewDrawer.css`, first `CHIP_LIMIT` (12) then **and N more**
    (`llm-update-provider-toggle-<enum>`)), new models of switched-off providers folded in
    `llm-update-not-used`, and new providers, which arrive disabled and list their models as
    the same chips. A chip's tag is **New**, or **New · Deprecated** / **New · Retired** for a
    model the list adds already in that state (`isModelRetired`).
  - **Being removed** (`llm-update-removed`, rows `llm-update-removed-row-<provider>-<model>`,
    first `REMOVED_LIMIT` (5) then **Show all N** (`llm-update-removed-toggle`)). A model the
    list omits (`omitted: true`) is tagged **Not in list** and says installing the list
    removes it from the catalog; it counts in the tile and its Surfaces appear below.
  - **Affected Surfaces** (`llm-update-affected`), grouped by provider and model
    (`llm-update-affected-group-<provider>-<model>`, `groupByRemovedModel` with `byProvider`,
    so the same model ID at two providers makes two groups, each naming its provider), each
    Surface with **Open** (`llm-update-affected-open-<id>`) to the `config_url` of its
    reference for that provider and model plus `view=canvas`, or
    `llm-update-affected-none` ("No Surface you can view uses these models."). The backend
    lists only Surfaces the caller may view, and none without `pipes.view`: the drawer
    (`surfacesVisible`) then shows `llm-update-affected-unavailable` and a dash in the
    affected tile instead.
  - The header's close button is `llm-update-drawer-close-button`.
  - The footer shows `INSTALL_NOTE`, **Not now** (`llm-update-not-now-button`) and **Install
    model list {version}** (`llm-refresh-update`), which calls `POST /llm-providers/refresh`
    with the reviewed `version_id`, `publication_sequence` and `sha256`, without a confirm
    dialog, and skips the retirement guard. The backend answers `409` when the source now
    serves another list or other content under that `version_id`, after recording what the
    source serves now as the pending list. `INSTALL_NOTE` points
    local prices to a Surface's declared price or cost tracking override and your own
    providers to the Custom tab. An install error stays
    in the drawer (`llm-install-error`) and reloads the status, then the review, so other
    content republished under the same `version_id` is reviewed before the next install; on success the drawer closes,
    `refreshMessage` shows in the card (`llm-refresh-msg`, dismissed with
    `llm-refresh-dismiss-button`), and the providers and status reload. The message names
    the new providers the install skipped for matching a custom provider (`skipped`) and
    those it left out because their base URL failed the public-address check (`refused`).
- after an install, **What changed** (`llm-update-changes-button`) reopens the drawer for the
  installed list, with **Done** (`llm-update-done-button`).

Automatic mode shows no **Update available** button: the appliance installs by itself. Types
and helpers (`RefreshStatus`, `UpdateReview`, `showUpdateButton`, `catalogVersionText`) live in
`src/pages/LlmProvidersPage/updateReview.ts`; the install note, result message and error
parsing (`apiErrorText`) in `src/pages/LlmProvidersPage/refreshMessage.ts`.

The provider page (`/llm-providers/:enumValue`, `EditLlmProviderPage`) is read-only, except
for a provider a model list install added that no one has enabled yet (`added_by_refresh`
and not `enabled`). It then shows a warning (`edit-llm-provider-approval`) with **Enable
provider and models** (`edit-llm-provider-approve-button`). That button sends
`PUT /llm-providers/{enum_value}` with the stored provider, `enabled: true` and every model
switched on, then shows the saved provider. An error stays in the warning
(`edit-llm-provider-approve-error`). The helpers `awaitsApproval` and `approvedProvider` are in
`src/pages/EditLlmProviderPage/helpers.ts`.

Every model picker goes through `src/utils/modelVisibility.ts`: `selectableModels` hides
disabled and `retired` models except the current selection, `firstEnabledModelValue` and
`isModelSelectable` never default to a retired model, and option text comes from
`modelOptionLabel` ("Name (deprecated, retires on YYYY-MM-DD)", "Name (retired)"). A model
counts as retired from its `retires_at` on, even while its status is still `deprecated`
(`isModelRetired`), matching the backend.

Retirement notices come from `GET /v1/pipes-model-lifecycle` through
`src/utils/modelLifecycle.ts`:

- The LLM Surfaces list shows a warning strip (`surfaces-model-removal-strip`,
  `removalStripText` over `groupByRemovedModel`): one model names it and its removal date,
  several give the count and the earliest date, with **Show models and Surfaces**
  (`surfaces-model-removal-toggle`) listing each model, its date and Surfaces. Each affected
  row shows **Needs attention · {date}** as plain text, not a button
  (`pipes-model-lifecycle-badge-<id>`, tooltip from `lifecycleSummary`); clicking the row opens
  the Surface editor, where the canvas popover points to the LLM. The model pill turns amber (`pipes-model-pill-warn-<id>`) when the Surface's main model is the
  one being removed. The list suggests no replacement.
- The LLM Surface editor (`hooks/useModelLifecycle.ts`) shows a dashed amber ring around
  each affected canvas node, with the badge text as its tooltip (`modelLifecycleBadges` in
  `PipePanelData`, drawn by `SurfaceCanvas` from `nodeBadges` as
  `node-lifecycle-badge-<nodeId>`, for the active Variant: its own references plus the base
  references it inherits, decided by `variantKeepsBase` from the Variant's saved overrides as
  the backend resolves them; `lifecycleVariant` matches the saved Variant by id, and treats an
  unsaved Variant as the complete snapshot with its own upstream that saving writes). It has no header badge and no notice above the canvas, and never
  suggests or switches to a replacement model.
- When the LLM node's model is being removed, the canvas shows a popover above it
  (`node-attention-popover-pipe-upstream`, from `modelLifecycleAttention` /
  `removalAttentionText`): "Model being removed", "This LLM uses **{model}**, which will be
  removed on {date}. After that, this Surface stops working. Open the LLM to choose another
  model.", a close button (`node-attention-popover-close-button`, hides it for that model
  until the page reloads) and **Open LLM** (`node-attention-popover-open-button`), which
  selects the node and opens its panel. The popover is hidden while the node is selected.
  When the reference removed earliest is a failover or load-balancing target
  (`NodeLifecycleModel.backup`), it reads "This LLM uses **{model}**, a failover or
  load-balancing target, which will be removed on {date}. From then on, every request to this
  Surface fails. Open the LLM to replace it in failover or load balancing." (past: "Every
  request to this Surface fails."), since a retired target refuses every request to the
  Surface.
- The LLM panel (`PipeUpstreamPanel`) shows `pipe-upstream-model-removal` from
  `modelLifecycleModels` / `removalPanelText`: "{model} will be removed on {date}" and
  "Choose another model in Model below, then save.", "**{model}** selected. Save the Surface
  to apply it.", or "**{model}** is also being removed. Choose another model."; for a backup
  target, "Replace it in failover or load balancing, then save."; the Model
  select (`pipe-upstream-model-select`) gets an amber border while a deprecated or retired
  model is picked. After a save, `usePipeSave` hands the refetched lifecycle usage to
  `useModelLifecycle.apply`, so the ring, popover and warning clear once the Surface no
  longer uses the model.
- After a successful save, `usePipeSave` shows a `warning` toast from
  `saveLifecycleWarning` when the saved Surface still uses a deprecated or retired model.
- A `model_lifecycle` notification (`isModelLifecycleNotification`) shows **Open
  configuration** (`notification-model-lifecycle-link`) in its modal, linking to
  `metadata.config_url` only when `lifecycleNoticeLink` finds a rooted dashboard path.
- `?model_ref=<JSON Pointer>` opens the editor at that configuration once the builder is
  seeded: `modelRefTarget` maps the pointer to a Variant index and a node id
  (`pipe-upstream`, `pipe-router`, `pipe-judge`, `pipe-jury`, `pipe-juror-<i>`,
  `pipe-decider`, `pipe-candidate-<i>`, `pipe-prompt-guard-request`, or `__surface__` for
  the cache embedder). `modelRefDestination` turns the Variant index into the saved
  Variant's id and opens nothing for a Variant deleted before saving. The page switches to
  that Variant first, then opens the node's full-page editor. The dashboard
has no rollback button.

## Monitoring pages

- **Audit views**: the Audit Log page (`src/pages/AuditPage/`) and the Credential Delegation
  Audit Log (`CredentialAuditTab.tsx`) show `UnreadableAuditRowsNotice`
  (`components/shared/`, `audit-unreadable-rows` and `credential-audit-unreadable-rows`), a
  `role="status"` warning with the page's `unreadable_rows`, only when the server reports
  rows it could not read.
- **Usage and budget figures** (`src/components/usage/`): `SeriesPoint.cost` is catalog
  spend and `SeriesPoint.billed_cost` the part billed to the account; `sumWindow` returns
  both (`WindowTotals.cost`, `WindowTotals.billed`). Member and Team budgets count billed
  cost only, so a USD `CapUsageBar` captions its figure "billed" with the
  `BILLED_SPEND_HINT` tooltip. Budget and token bars show the figures the budget is
  enforced on: billed cost and tokens in a Member's current budget period (the calendar
  month, or from its `budget_period_anchor` when set) and a Team's UTC calendar month. The
  Team and Member Caps & Limits tabs read them from `/teams/{id}/usage` and
  `/members/{id}/usage` (the Team tab falls back to billed telemetry without a report);
  the Teams and Members lists read `/teams/usage` and `/members/usage` through
  `useBudgetUsage` and sort their Budget and Tokens columns by them. When that read fails,
  `useBudgetUsage` reports `failed`, the list shows `BudgetUsageUnavailableNotice`
  (`role="status"`, `teams-budget-usage-unavailable` / `members-budget-usage-unavailable`),
  and each `CapUsageBar` gets `used={null}`, which shows a dash against the cap instead of
  a zero bar. The row types of these reports live in `components/usage/usageReports.ts`. A
  Team's Usage tab reads each member row and member chart line from `teamMemberKey`
  (`team:{teamId}:member:{memberId}`), that Member's usage within the Team, which holds
  only usage recorded after the `double_counted_before` marker.
  `useUsageHistory` reads `double_counted_before` (unix seconds) from `/telemetry/history`
  once per page load, `null` on a fresh install or on error. While the selected window
  starts before it, `UsageHistoryNotice` (`role="status"`) says usage before then may count
  calls made through an IDE Surface twice, on the Dashboard
  (`dashboard-usage-history-notice`), a Member's Usage tab (`member-usage-history-notice`)
  and a Team's Usage tab (`team-usage-history-notice`), where it adds that per-member
  figures start then. `UsageSummary` shows Spend (`usage-summary-spend`) with the billed amount beneath it (`usage-summary-billed`,
  same tooltip) and a Billed column per row. Client totals summed over `pipe_stats` (the
  Dashboard cache hit rate, the Tasks page totals) leave out IDE Surfaces through
  `withoutIdeSurfaces` (`utils/ideSurfaceStats.ts`), since their stats repeat calls their
  Catalogue members hold; per-Surface rows and charts keep them. `isIdeSurface` is the one
  test for an IDE Surface, and `usePipeList` / `useIdeSurfaceIds` read `/pipes`; both are
  `null` until loaded and on error, and `withoutIdeSurfaces` then returns `null`, so the
  Dashboard hides its cache cards and the Tasks page shows a dash for its totals rather
  than a figure that counts IDE Surface calls twice.
- **Governance Records** (`src/pages/GovernanceRecordsPage/`, route `/governance`, sidebar
  under Monitoring, gated by `governance.view`): pick a recorded Surface by name, scan its
  signed records (cards show Surface name, description, id, and interaction time), inspect
  a record's identity, chain, stages, prompt, completion, and credential, and verify the
  Surface's hash chain.
- **LLM Drift** (`src/pages/LLMDriftPage/`, route `/drift`, sidebar under Monitoring, gated
  by `drift.view`): one chart per dimension from `GET /v1/drift/series`, each with its
  baseline as a dashed reference line and a status badge, an overall status badge, a
  **Set baseline** action, and an **Indicative surface data** panel with captured sessions,
  a run-evaluation button, and the run history. Drift graphs appear only on this page; the
  main dashboard reads `/telemetry/series` and `/dashboard/ops-series`, never the drift
  store.

## Validation

After frontend edits, prefer these checks when relevant:

1. `npm run lint`
2. `npm run lint:fix`
3. `npm run format`
4. `npm run typecheck`
5. `npm test -- --watchAll=false` (or `make npm-test`)

When only page architecture is touched, prioritize lint and format first.

## Source Of Truth

Consult these files before inventing new patterns:

1. `src/dashboard.css`
2. `src/pages/AuthenticatedApp.tsx`
3. `src/components/shared/SearchInput.tsx`
4. `src/context/AppContext.tsx`
5. `src/context/PermissionsContext.tsx`

If these instructions and live code disagree, follow the live code and update this file afterward.
