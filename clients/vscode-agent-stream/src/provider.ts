import * as vscode from 'vscode';

import { EntraConfig, acquireToken, allowedScopePrefixes, resolveEntraConfig, upstreamScopePrefixes } from './auth';
import {
  DiscoveredModel,
  EndpointUnreachableError,
  IdeBootstrap,
  SurfaceNotFoundError,
  accessPoint,
  allowLocalEndpoints,
  chatUrl as catalogChatUrl,
  fetchBootstrap,
  fetchCatalog,
} from './catalog';
import { OpenAITool, streamChatCompletion, toOpenAIMessages } from './chat';
import { log, logError, timed } from './log';
import {
  IncompleteCatalogError,
  UNREADABLE_SLOT,
  dispatchEntry,
  entryFromSignedInList,
  listBeforeDispatch,
  referencedSlot,
  requirePublishedOrCompleteList,
  requiredUpstreamSignIn,
  resolveSentModel,
  upstreamSignIn,
} from './remote_values';
import { chatRequestBody } from './request_body';
import { streamIdleLimitMs } from './stream_limits';
import { bootstrapSignIn } from './signin_approval';

interface ModelConfig {
  id: string;
  name?: string;
  /** OpenAI `model` string sent to the surface. Defaults to `id`. */
  model?: string;
  /** Surface variant alias to address (`{endpoint}$alias/...`). Optional. */
  alias?: string;
  /** Per-model endpoint override. Defaults to `agentStream.endpoint`. */
  endpoint?: string;
  maxInputTokens?: number;
  maxOutputTokens?: number;
}

const DEFAULT_MAX_INPUT_TOKENS = 128000;
const DEFAULT_MAX_OUTPUT_TOKENS = 8192;

/**
 * Models discovered from the IDE Surface Access Point on the last successful
 * `provideLanguageModelChatInformation`, keyed by client-facing model id. Used
 * by `provideLanguageModelChatResponse` to dispatch a dynamically-discovered
 * model (one with no matching static `agentStream.models` entry).
 * `signedIn` is true only for a list the surface gave with the person's sign-in:
 * only such a list can say that the surface does not publish a model.
 */
let discoveredSnapshot: {
  base: string;
  signedIn: boolean;
  /** False when the catalogue was cut at `MAX_CATALOG_MODELS`: a model missing from it may still be published. */
  complete: boolean;
  modelsById: ReadonlyMap<string, DiscoveredModel>;
} | null = null;

/**
 * The IDE Surface bootstrap document from the last discovery, cached so a chat
 * request can reuse the surface's central sign-in identifiers and dispatch path
 * without a second round trip. `null` means the surface published no bootstrap
 * (the extension then relies on manual `agentStream.*` settings).
 */
let lastBootstrap: IdeBootstrap | null = null;

/**
 * The Access Point base URL the cached `lastBootstrap` was fetched from. Used to
 * cache the result **including a negative (`null`) outcome**: when the surface
 * publishes no bootstrap (a 404), we must not re-fetch on every message. A cache
 * entry is valid only while the base URL is unchanged, so editing
 * `agentStream.endpoint` transparently forces a refresh.
 */
let bootstrapBase: string | null = null;

/** Fetch the surface bootstrap, caching the result (including `null`) per base URL. */
async function loadBootstrap(base: string): Promise<IdeBootstrap | null> {
  lastBootstrap = await timed('Bootstrap fetch', () => fetchBootstrap(base));
  bootstrapBase = base;
  return lastBootstrap;
}

/**
 * Return the cached bootstrap for `base`, fetching only when it has not been
 * fetched for this exact base URL yet. This caches a negative (`null`) result so
 * a surface with no bootstrap document does not incur a fresh 404 round trip on
 * every chat message.
 */
async function cachedBootstrap(base: string): Promise<IdeBootstrap | null> {
  return bootstrapBase === base ? lastBootstrap : loadBootstrap(base);
}

/** Map the bootstrap `base` published to the auth override consumed by `resolveEntraConfig`. */
export function bootstrapAuth(base: string, bootstrap: IdeBootstrap | null) {
  return bootstrap
    ? {
        accessPoint: base,
        tenantId: bootstrap.auth.tenant_id,
        clientId: bootstrap.auth.client_id,
        scopes: bootstrap.auth.scopes,
      }
    : undefined;
}

/**
 * Normalise a single OAuth scope string. Tolerates scopes pasted in JSON-array
 * style (wrapping quotes and/or a trailing comma, e.g.
 * `"https://graph.microsoft.com/Sites.Read.All",`) — those literal characters
 * make MSAL request the wrong resource and mint a token for the wrong audience,
 * which Microsoft Graph rejects with "Invalid audience". Strip surrounding
 * whitespace, a leading/trailing comma, and one layer of wrapping quotes.
 */
function sanitizeScope(raw: string): string {
  let s = raw.trim().replace(/^,+/, '').replace(/,+$/, '').trim();
  if (s.length >= 2 && ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'")))) {
    s = s.slice(1, -1).trim();
  }
  return s;
}

/** Replace the discovery cache atomically and scope it to the Access Point that produced it. */
function updateDiscoveredSnapshot(
  base: string,
  discovered: DiscoveredModel[] & { readonly complete?: boolean },
  signedIn: boolean,
): void {
  discoveredSnapshot = {
    base,
    signedIn,
    complete: discovered.complete !== false,
    modelsById: new Map(discovered.map((model) => [model.id, model])),
  };
}

function listedSignedIn(base: string): boolean {
  return discoveredSnapshot?.base === base && discoveredSnapshot.signedIn;
}

function discoveredModelFor(base: string, modelId: string): DiscoveredModel | undefined {
  return discoveredSnapshot?.base === base ? discoveredSnapshot.modelsById.get(modelId) : undefined;
}

/**
 * Resolve the Entra config for a model's **upstream** sign-in slot, if any.
 *
 * When a discovered model's catalogue entry names an `upstream_auth_id`, the
 * client must forward a *distinct* token (acquired from that slot's
 * tenant/client/scopes) to the surface so it can authenticate to the member's
 * upstream provider (e.g. Microsoft 365 Copilot's Graph API) with a different
 * identity than the front-door token. Returns `undefined` when the model needs
 * no separate upstream token. A slot the bootstrap does not carry stops the
 * request (see `referencedSlot`).
 *
 * That token is for another service and goes to the surface, so it is requested
 * only for a service the person named in `agentStream.entra.allowedScopePrefixes`.
 * When the slot asks only for services they have not named, or publishes no scope
 * at all, this throws a message saying what to set or that no setting can help,
 * and the request is not sent: without the slot's token the surface would send
 * the front-door token to the member's upstream in its place.
 *
 * Every identifier of a slot comes from the bootstrap, so the token is acquired only
 * after the person also approved them for `base` (see `acquireToken`).
 */
function upstreamConfigForSlot(
  base: string,
  bootstrap: IdeBootstrap | null,
  modelId: string,
  slotId: string | typeof UNREADABLE_SLOT | undefined,
): EntraConfig | undefined {
  const slot = referencedSlot(bootstrap?.upstreams, slotId, modelId);
  if (!slot) {
    return undefined;
  }
  const normalizedSlotId = slot.id;
  const published = (Array.isArray(slot.scopes) ? slot.scopes : []).map((s) => (typeof s === 'string' ? sanitizeScope(s) : s));
  const { request, refused } = upstreamSignIn({ ...slot, scopes: published }, upstreamScopePrefixes());
  if (refused.length > 0) {
    log(
      `Upstream slot "${normalizedSlotId}": ${refused.length} scope(s) the surface published were not requested, because ` +
        `their service is not named in "agentStream.entra.allowedScopePrefixes": ${refused.join(', ')}.`,
    );
  }
  const target = requiredUpstreamSignIn(request, refused, modelId, allowedScopePrefixes());
  return { ...target, approval: bootstrapSignIn(base, `upstream:${normalizedSlotId}`, target) };
}

/**
 * Resolve the effective Entra sign-in config exactly as model discovery does:
 * fetch the surface's public bootstrap (central tenant/client/scopes) and layer
 * any manual `agentStream.entra.*` overrides on top. The explicit "Sign in"
 * command uses this so it configures itself from the Access Point URL alone,
 * matching the provider path — otherwise it would only see the (usually empty)
 * manual settings and fail with "no scopes available".
 *
 * When the bootstrap publishes no scopes **and** no manual scopes are set, this
 * throws a URL-aware error naming the configured Access Point so the user can
 * either fix the URL or set manual scopes — instead of the generic downstream
 * "No sign-in scopes available" popup that hides which URL was probed.
 */
export async function resolveSignInConfig(): Promise<EntraConfig> {
  const base = accessPoint();
  const bootstrap = await loadBootstrap(base);
  const config = resolveEntraConfig(bootstrapAuth(base, bootstrap));
  if (config.scopes.length === 0) {
    throw new Error(
      `The Agent Stream Access Point at ${base} did not publish a sign-in bootstrap ` +
        'and no scopes are configured. Check "agentStream.endpoint" points to your IDE Surface, ' +
        'or set "agentStream.entra.scopes" (e.g. "api://<api-app-id>/access_as_user") manually.',
    );
  }
  return config;
}

function configuredModels(): ModelConfig[] {
  const cfg = vscode.workspace.getConfiguration('agentStream');
  const models = cfg.inspect<ModelConfig[]>('models')?.globalValue ?? [];
  return models.filter((m) => m && typeof m.id === 'string' && m.id.trim().length > 0);
}

function readModels(): ModelConfig[] {
  const valid = configuredModels();
  return valid.length > 0 ? valid : [{ id: 'gpt-4o', name: 'Agent Stream (SSO)' }];
}

/**
 * List the required settings that are still unset. Only the Access Point URL is
 * mandatory: the sign-in identifiers (tenant/client/scopes) are pulled from the
 * surface's public bootstrap document, so a client needs only
 * `agentStream.endpoint`. Manual `agentStream.entra.*` settings remain optional
 * per-user overrides.
 */
function missingConfig(model?: ModelConfig): string[] {
  const missing: string[] = [];
  const endpoint = (model?.endpoint ?? accessPoint()).trim();
  if (!endpoint) {
    missing.push('agentStream.endpoint');
  }
  return missing;
}

/**
 * Resolve the chat-completions URL for a statically-configured model. Uses the
 * model's `endpoint` override or the global `agentStream.endpoint`, addresses
 * the surface variant `alias` when set (`{route}$alias/...`), then appends
 * `chatPath`.
 */
function staticBaseUrl(model: ModelConfig): string {
  const base = (model.endpoint ?? accessPoint()).trim().replace(/\/+$/, '');
  if (!base) {
    throw new Error('Set "agentStream.endpoint" to your Agent Stream surface URL.');
  }
  const alias = model.alias?.trim();
  return alias ? `${base}$${alias}` : base;
}

function staticChatUrl(model: ModelConfig): string {
  return catalogChatUrl(staticBaseUrl(model));
}

/** Translate VS Code chat tools into OpenAI function-tool definitions. */
function toOpenAITools(tools: readonly vscode.LanguageModelChatTool[] | undefined): OpenAITool[] {
  return (tools ?? []).map((tool) => ({
    type: 'function',
    function: {
      name: tool.name,
      description: tool.description,
      parameters: tool.inputSchema ?? { type: 'object', properties: {} },
    },
  }));
}

/** Map the VS Code tool mode to an OpenAI `tool_choice`. */
function toToolChoice(mode: vscode.LanguageModelChatToolMode | undefined): 'auto' | 'required' {
  return mode === vscode.LanguageModelChatToolMode.Required ? 'required' : 'auto';
}

/** Build the picker entry for a statically-configured fallback model. */
function staticInfo(
  model: ModelConfig,
  detail: string | undefined,
): vscode.LanguageModelChatInformation {
  return {
    id: model.id,
    name: model.name ?? model.id,
    family: 'agent-stream',
    version: '1.0.0',
    maxInputTokens: model.maxInputTokens ?? DEFAULT_MAX_INPUT_TOKENS,
    maxOutputTokens: model.maxOutputTokens ?? DEFAULT_MAX_OUTPUT_TOKENS,
    capabilities: { toolCalling: true, imageInput: false },
    detail,
  };
}

/**
 * A VS Code language-model provider backed by an Agent Stream LLM surface.
 *
 * Each request acquires the user's Entra ID access token and forwards the chat
 * to the surface over the OpenAI-compatible streaming API, including tool
 * definitions and prior tool results so Copilot's Ask, Edit, Agent, and Plan
 * modes all work. Agent Stream then validates the JWT, enforces OPA/team
 * policy, meters the spend against the resolved Member/Team, and proxies to the
 * upstream model.
 */
export function createProvider(
  onDidChangeLanguageModelChatInformation: vscode.Event<void>,
): vscode.LanguageModelChatProvider {
  return {
    onDidChangeLanguageModelChatInformation,
    async provideLanguageModelChatInformation(options, _token) {
      let detail: string | undefined;
      const missing = missingConfig();
      if (missing.length > 0) {
        detail = `⚠ Not configured — set ${missing.join(' and ')}`;
        log(`Model list: missing configuration (${missing.join(', ')}).`);
        return readModels().map((model) => staticInfo(model, detail));
      }

      // Pull the surface's public bootstrap first: it supplies the central
      // sign-in identifiers (tenant/client/scopes) and discovery/dispatch paths,
      // so the client configures itself from the Access Point URL alone. Manual
      // `agentStream.*` settings still win as per-user overrides. A network-
      // level failure surfaces as a distinct "unreachable" error so the user
      // sees the actual problem (endpoint down) rather than the misleading
      // downstream symptom "No sign-in scopes available".
      const base = accessPoint();
      let bootstrap: IdeBootstrap | null;
      try {
        bootstrap = await loadBootstrap(base);
      } catch (error) {
        if (error instanceof EndpointUnreachableError) {
          detail = `⚠ Could not connect to Agent Stream instance at ${base}`;
          logError('Model list: endpoint unreachable', error);
          return readModels().map((model) => staticInfo(model, detail));
        }
        throw error;
      }
      const entra = resolveEntraConfig(bootstrapAuth(base, bootstrap));

      let session: Awaited<ReturnType<typeof acquireToken>> | undefined;
      try {
        session = await timed('Entra token acquisition', () =>
          acquireToken(!options.silent, entra),
        );
        detail = session
          ? `Signed in as ${session.account.label}`
          : 'Not signed in — run "Agent Stream: Sign in with Microsoft Entra ID"';
      } catch (error) {
        // Surface stays listed; sign-in happens on first request.
        logError('Model list: sign-in probe failed', error);
      }

      // Dynamic discovery from the IDE Surface Access Point is the primary
      // source; the static `agentStream.models` list is only a fallback when
      // the Access Point is unreachable or returns no usable catalogue.
      try {
        const discovered = await timed('Model discovery', () =>
          fetchCatalog(base, session?.accessToken, bootstrap?.models_path),
        );
        if (discovered.length > 0) {
          updateDiscoveredSnapshot(base, discovered, Boolean(session?.accessToken));
          return discovered.map((model) => ({
            id: model.id,
            name: model.name,
            family: 'agent-stream',
            version: '1.0.0',
            maxInputTokens: model.maxInputTokens,
            maxOutputTokens: model.maxOutputTokens,
            capabilities: { toolCalling: model.toolCalling, imageInput: model.imageInput },
            detail: model.detail ? `${detail ?? ''}${detail ? ' · ' : ''}${model.detail}` : detail,
          }));
        }
        updateDiscoveredSnapshot(base, [], Boolean(session?.accessToken));
        log('Discovery returned an empty catalogue; falling back to static models.');
      } catch (error) {
        updateDiscoveredSnapshot(base, [], false);
        logError('Discovery failed; falling back to static models', error);
        if (error instanceof EndpointUnreachableError) {
          detail = `⚠ Could not connect to Agent Stream instance at ${error.url}`;
        } else if (error instanceof SurfaceNotFoundError) {
          detail = `⚠ Agent Stream Access Point not found at ${error.url} — check "agentStream.endpoint"`;
        } else {
          const reason = error instanceof Error ? error.message : String(error);
          detail = detail ? `${detail} · discovery unavailable` : `⚠ Discovery unavailable — ${reason}`;
        }
      }
      return readModels().map((model) => staticInfo(model, detail));
    },

    async provideLanguageModelChatResponse(model, messages, options, progress, token) {
      // A model in the list the IDE Surface Access Point published is dispatched
      // to the Access Point's chat URL with the model id in the body (the
      // universal, per-model-string routing path), with its upstream sign-in.
      // A static entry is used only for a model the surface did not publish.
      const requestAccessPoint = accessPoint();
      const fallbacks = configuredModels();
      let entry = dispatchEntry(model.id, discoveredModelFor(requestAccessPoint, model.id), fallbacks);
      // A model missing from a catalogue that was not read in full may be published, with a
      // second sign-in, so its static entry is not used in its place. A static entry is also
      // checked by the model it sends, which can differ from its id.
      const listComplete = discoveredSnapshot?.base === requestAccessPoint ? discoveredSnapshot.complete : true;
      requirePublishedOrCompleteList(model.id, entry.published, listComplete);
      entry = resolveSentModel(entry, (id) => discoveredModelFor(requestAccessPoint, id), listComplete);

      const missing = missingConfig(entry.fallback ?? { id: model.id });
      if (missing.length > 0) {
        const message =
          `Agent Stream is not configured: set ${missing.join(' and ')}. ` +
          'If you already edited settings.json, ensure it is in an open workspace-root ".vscode" folder or in your User settings.';
        logError(message);
        throw new Error(message);
      }

      // Reuse the discovery-time bootstrap (or fetch it) so sign-in and dispatch
      // use the surface's central identifiers/paths without extra manual config.
      const bootstrap = await cachedBootstrap(requestAccessPoint);
      const entra = resolveEntraConfig(bootstrapAuth(requestAccessPoint, bootstrap));

      const session = await timed('Entra token acquisition', () => acquireToken(true, entra));
      if (!session) {
        throw new Error('Sign in with Microsoft Entra ID to use the Agent Stream model.');
      }

      // If the first model-list pass ran before sign-in, discovery fails with
      // 403 and VS Code offers the static models instead (`agentStream.models`,
      // or `gpt-4o`). Once the interactive request has a token, list the models
      // again before using one: a published model is then sent as published,
      // with its upstream sign-in, even when a static entry has its id; a static
      // id the surface does not publish uses its own entry or, without one, the
      // catalogue default instead of sending the stale fallback id.
      if (bootstrap && listBeforeDispatch(entry, listedSignedIn(requestAccessPoint))) {
        try {
          const discovered = await timed('Authenticated model discovery', () =>
            fetchCatalog(requestAccessPoint, session.accessToken, bootstrap.models_path),
          );
          updateDiscoveredSnapshot(requestAccessPoint, discovered, true);
          entry = entryFromSignedInList(model.id, discovered, fallbacks, discovered.complete);
          if (entry.published && entry.published.id !== model.id) {
            log(
              `Selected fallback model '${model.id}' is not in the IDE catalogue; ` +
                `dispatching to '${entry.published.id}' from authenticated discovery.`,
            );
          }
        } catch (error) {
          if (error instanceof IncompleteCatalogError) {
            logError('Authenticated discovery', error);
            throw error;
          }
          logError('Authenticated discovery failed', error);
          if (!entry.fallback) {
            throw new Error(
              'Agent Stream model discovery failed after sign-in; refresh models and try again. ' +
                (error instanceof Error ? error.message : String(error)),
            );
          }
          // The static list is for when discovery is unavailable, which it is now.
          log(`Discovery is unavailable; sending '${model.id}' with its "agentStream.models" entry.`);
        }
      }
      const staticConfig = entry.fallback;
      const dynamicModel = entry.published;
      const resolvedModelId = dynamicModel?.id ?? model.id;
      const config: ModelConfig = staticConfig ?? { id: model.id };
      if (!staticConfig && !dynamicModel && bootstrap) {
        throw new Error('The IDE Surface did not publish any models for this signed-in caller.');
      }
      const dynamic = !staticConfig && Boolean(dynamicModel);

      // When the selected model names an upstream sign-in slot, acquire that
      // slot's distinct token (a different tenant/client/scopes than the front
      // door) and forward it separately so the surface can authenticate to the
      // member's upstream provider (e.g. Copilot Graph) as the caller without
      // the front-door token being reused upstream.
      let upstreamAccessToken: string | undefined;
      const upstreamConfig = dynamic
        ? upstreamConfigForSlot(requestAccessPoint, bootstrap, resolvedModelId, dynamicModel?.upstreamAuthId)
        : undefined;
      if (upstreamConfig) {
        const upstreamSession = await timed('Upstream token acquisition', () =>
          acquireToken(true, upstreamConfig),
        );
        if (!upstreamSession) {
          throw new Error(
            `Sign in to the upstream provider for model "${model.id}" to use it ` +
              '(the model requires a separate upstream credential).',
          );
        }
        upstreamAccessToken = upstreamSession.accessToken;
      }

      const tools = toOpenAITools(options.tools);
      // The caller's options cannot replace the model, the messages or the stream (see request_body).
      const body = chatRequestBody(
        options.modelOptions,
        dynamic ? resolvedModelId : (config.model ?? config.id),
        toOpenAIMessages(messages),
      );
      if (tools.length > 0) {
        body.tools = tools;
        body.tool_choice = toToolChoice(options.toolMode);
      }

      const expectedBaseUrl = dynamic ? requestAccessPoint : staticBaseUrl(config);
      const url = dynamic ? catalogChatUrl(expectedBaseUrl, bootstrap?.chat_path) : staticChatUrl(config);
      log(
        `Request → ${url} (model=${String(body.model)}, tools=${tools.length}, ` +
          `source=${dynamic ? 'discovered' : 'static'}).`,
      );

      let textLength = 0;
      let toolCalls = 0;
      const requestStart = Date.now();
      const controller = new AbortController();
      const cancellation = token.onCancellationRequested(() => controller.abort());
      try {
        await streamChatCompletion({
          url,
          expectedBaseUrl,
          allowLocalDevelopment: allowLocalEndpoints(),
          idleLimitMs: streamIdleLimitMs(
            vscode.workspace.getConfiguration('agentStream').inspect<number>('streamIdleTimeoutSeconds')?.globalValue,
          ),
          accessToken: session.accessToken,
          upstreamAccessToken,
          body,
          callbacks: {
            onText: (text) => {
              textLength += text.length;
              progress.report(new vscode.LanguageModelTextPart(text));
            },
            onToolCall: (call) => {
              toolCalls += 1;
              progress.report(
                new vscode.LanguageModelToolCallPart(call.callId, call.name, call.input),
              );
            },
          },
          abortSignal: controller.signal,
        });
        log(
          `Response complete (${textLength} chars, ${toolCalls} tool calls) in ` +
            `${Date.now() - requestStart}ms.`,
        );
        if (textLength === 0 && toolCalls === 0) {
          log('WARNING: Agent Stream returned an empty completion (no text, no tool calls).');
        }
      } catch (error) {
        if (controller.signal.aborted) {
          log('Request cancelled by the user.');
        } else {
          logError('Request failed', error);
        }
        throw error;
      } finally {
        cancellation.dispose();
      }
    },

    async provideTokenCount(_model, text) {
      const value = typeof text === 'string' ? text : JSON.stringify(text);
      // Rough heuristic (~4 chars/token); Agent Stream reports authoritative usage.
      return Math.ceil(value.length / 4);
    },
  };
}
