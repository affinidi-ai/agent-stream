// Values a surface publishes about itself (in its bootstrap document and model list) and the
// tool calls in its answers, checked before use.
//
// The surface is the party being configured against, not a trusted author. Nothing it publishes
// is taken to have the right type, and nothing it publishes may steer the sign-in beyond naming
// its own scopes. This module has no dependency on the editor, so its tests run anywhere.

import type { IdeBootstrap, IdeUpstreamAuth } from './catalog';
import { resolveToolCallId } from './tool_call_id';

/** Most scopes a published list may hold. A longer list is refused whole, never cut short. */
const MAX_REMOTE_SCOPES = 100;
const MAX_SCOPE_LENGTH = 300;
/** Most upstream slots read: one per model at most, and a catalogue is read for 500 models. */
const MAX_UPSTREAM_SLOTS = 500;

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);
const textOf = (value: unknown, max = 500): string => (typeof value === 'string' ? value.slice(0, max) : '');

/**
 * Scopes a surface published, made safe to pass to the sign-in: text only, trimmed, bounded,
 * and never one of the sign-in's own modifiers. `VSCODE_TENANT:` and `VSCODE_CLIENT_ID:` choose
 * the tenant and the application; a surface must not be able to add them through its scope list,
 * least of all beside values the person pinned in their own settings. A list with more than
 * `MAX_REMOTE_SCOPES` usable scopes gives none: a sign-in with part of the list would leave out
 * scopes the surface needs, with nothing to say which.
 */
export function remoteScopes(value: unknown): string[] {
  if (!Array.isArray(value)) {
    return [];
  }
  const scopes = value
    .filter((s): s is string => typeof s === 'string')
    .map((s) => s.trim())
    .filter((s) => s.length > 0 && s.length <= MAX_SCOPE_LENGTH && !/^VSCODE_[A-Z_]+:/i.test(s) && !/\s/.test(s));
  return scopes.length <= MAX_REMOTE_SCOPES ? scopes : [];
}

/** An identifier a surface published (tenant or client id): text without spaces or a colon, or nothing. */
export function remoteIdentifier(value: unknown): string | undefined {
  const text = typeof value === 'string' ? value.trim() : '';
  return text.length > 0 && text.length <= 200 && /^[A-Za-z0-9._-]+$/.test(text) ? text : undefined;
}

/**
 * A bootstrap document with every field checked. A surface is the party being configured
 * against, not a trusted author: a field of the wrong type is dropped, sign-in identifiers must
 * look like identifiers, and scopes go through `remoteScopes`. Null when there is no usable
 * `auth` block. `personal_key_path` is kept as text; it is checked as a path on this surface
 * where it is used.
 */
export function normaliseBootstrap(payload: unknown): IdeBootstrap | null {
  if (!isRecord(payload) || !isRecord(payload.auth)) {
    return null;
  }
  const upstreams: IdeUpstreamAuth[] = [];
  for (const slot of Array.isArray(payload.upstreams) ? payload.upstreams.slice(0, MAX_UPSTREAM_SLOTS) : []) {
    const id = isRecord(slot) ? textOf(slot.id, 100).trim() : '';
    if (!isRecord(slot) || !id) {
      continue;
    }
    upstreams.push({
      id,
      provider: textOf(slot.provider, 50),
      tenant_id: remoteIdentifier(slot.tenant_id) ?? '',
      client_id: remoteIdentifier(slot.client_id) ?? '',
      scopes: remoteScopes(slot.scopes),
    });
  }
  return {
    auth: {
      provider: textOf(payload.auth.provider, 50),
      tenant_id: remoteIdentifier(payload.auth.tenant_id) ?? '',
      client_id: remoteIdentifier(payload.auth.client_id) ?? '',
      scopes: remoteScopes(payload.auth.scopes),
    },
    upstreams,
    models_path: textOf(payload.models_path),
    chat_path: textOf(payload.chat_path),
    personal_key_path: textOf(payload.personal_key_path).trim() || undefined,
  };
}

/** The service every Agent Stream surface signs in to: an application's own identifier. */
export const DEFAULT_ALLOWED_SCOPE_PREFIXES: readonly string[] = ['api://'];

/**
 * The list of services a surface may ask the sign-in for, made safe to compare against. A
 * prefix is `api://`, `api://<application id>/` or `https://<host>/`: it must name a whole
 * host or application and end with "/", so that `https://graph.microsoft.com/` cannot also
 * allow `https://graph.microsoft.com.example/`. Anything else in the setting is ignored.
 */
export function scopePrefixes(configured: unknown): string[] {
  const list = Array.isArray(configured) ? configured : DEFAULT_ALLOWED_SCOPE_PREFIXES;
  return list
    .filter((p): p is string => typeof p === 'string')
    .map((p) => p.trim().toLowerCase())
    .filter((p) => p === 'api://' || /^api:\/\/[a-z0-9._-]+\/$/.test(p) || /^https:\/\/[a-z0-9.-]+\.[a-z]{2,}\/$/.test(p));
}

/**
 * Splits scopes a surface published into the ones whose service is on the list and the rest.
 * The surface names its own scopes; it does not get to name another service's. A token is
 * asked for only for a listed service, and the others are reported, never requested.
 */
export function byAllowedService(scopes: readonly string[], prefixes: readonly string[]): { allowed: string[]; refused: string[] } {
  const allowed: string[] = [];
  const refused: string[] = [];
  for (const scope of scopes) {
    (prefixes.some((p) => scope.toLowerCase().startsWith(p)) ? allowed : refused).push(scope);
  }
  return { allowed, refused };
}

/**
 * The services a person named in their own list, for a model's second sign-in (an upstream
 * slot). That token is for another service and goes to the surface, so it is asked for only for
 * a service named in full: `api://<application id>/` or `https://<host>/`. The default list, and
 * a bare `api://`, cover the surface's own sign-in, not every application a surface might name.
 * Nothing is named until the person sets the list.
 */
export function namedScopePrefixes(configured: unknown): string[] {
  return Array.isArray(configured) ? scopePrefixes(configured).filter((p) => p !== 'api://') : [];
}

/** The service a scope belongs to, written as a prefix a person can name: `api://<application id>/` or `https://<host>/`. */
export function serviceOf(scope: string): string | undefined {
  const match = /^(api:\/\/[A-Za-z0-9._-]+\/|https:\/\/[A-Za-z0-9.-]+\.[A-Za-z]{2,}\/)/.exec(scope);
  return match ? match[1].toLowerCase() : undefined;
}

/** A sign-in, as the editor's Microsoft sign-in takes it. */
export interface SignInRequest {
  tenantId?: string;
  clientId?: string;
  scopes: string[];
}

/**
 * A model's second sign-in, from the upstream slot the surface published: the scopes whose
 * service the person named, with the slot's tenant and application checked like every other
 * value from the surface. No request when no scope is left. The rest are returned to be reported.
 */
export function upstreamSignIn(
  slot: { tenant_id?: unknown; client_id?: unknown; scopes?: unknown },
  named: readonly string[],
): { request?: SignInRequest; refused: string[] } {
  const { allowed, refused } = byAllowedService(remoteScopes(slot.scopes), named);
  const request =
    allowed.length > 0 ? { tenantId: remoteIdentifier(slot.tenant_id), clientId: remoteIdentifier(slot.client_id), scopes: allowed } : undefined;
  return { request, refused };
}

/**
 * The second sign-in a model that names an upstream slot cannot go without. A slot with no scope
 * for a service the person named, including a slot the surface publishes with no scope at all, is
 * not signed in to, and the model's request is not sent: without the slot's token the surface
 * would forward the sign-in token itself in its place. The message says what to set, or that no
 * setting can help.
 */
export function requiredUpstreamSignIn(
  request: SignInRequest | undefined,
  refused: readonly string[],
  model: string,
  current: readonly string[],
): SignInRequest {
  if (!request) {
    throw new Error(upstreamNotListed(model, refused, current));
  }
  return request;
}

/**
 * The entry a request for a model goes out with. A model in the list the surface published is
 * sent as published, with its second sign-in. The person's fallback list (`agentStream.models`)
 * is for a model the surface did not publish: the editor shows that list only when discovery
 * gives no models, so a fallback entry that shares a published model's id never takes its place.
 */
export function dispatchEntry<P, F extends { id: string }>(
  model: string,
  published: P | undefined,
  fallbacks: readonly F[],
): { published?: P; fallback?: F } {
  return published !== undefined ? { published } : { fallback: fallbacks.find((entry) => entry.id === model) };
}

/**
 * Whether a request must list the surface's models with the person's sign-in before it is sent.
 * A model the surface published is known. Otherwise the list may come from before sign-in: that
 * list fails, the editor then offers the fallback list, and a fallback entry can share the id of
 * a model the surface publishes with a second sign-in. So a fallback entry is used only after a
 * signed-in list leaves its id out. An id with no fallback entry is listed again, as before.
 */
export function listBeforeDispatch(entry: { published?: unknown; fallback?: unknown }, listedSignedIn: boolean): boolean {
  return entry.published === undefined && (entry.fallback === undefined || !listedSignedIn);
}

/**
 * The entry a request goes out with, from the list the surface gave with the person's sign-in:
 * the published model of that id, else the person's fallback entry of that id, else the surface's
 * first model, for a fallback id the editor offered before sign-in. A fallback entry is checked
 * by the model it sends (see `resolveSentModel`).
 */
export function entryFromSignedInList<P extends { id: string }, F extends { id: string; model?: string }>(
  model: string,
  listed: readonly P[],
  fallbacks: readonly F[],
  complete = true,
): { published?: P; fallback?: F } {
  const found = listed.find((candidate) => candidate.id === model);
  requirePublishedOrCompleteList(model, found, complete);
  const entry = resolveSentModel(
    dispatchEntry(model, found, fallbacks),
    (id) => listed.find((candidate) => candidate.id === id),
    complete,
  );
  return entry.published !== undefined || entry.fallback !== undefined || listed.length === 0 ? entry : { published: listed[0] };
}

/**
 * The entry a fallback is sent as. A fallback entry sends its `model` value, or its id, and that
 * value can name a model the surface publishes with a second sign-in. That model is sent as
 * published, with its sign-in, as for a fallback entry that shares a published model's id:
 * otherwise the surface would forward the sign-in token itself in place of the slot's. A value
 * missing from a list that was not read in full is not sent, as it may be published past the cut.
 */
export function resolveSentModel<P, F extends { id: string; model?: string }>(
  entry: { published?: P; fallback?: F },
  lookup: (id: string) => P | undefined,
  complete: boolean,
): { published?: P; fallback?: F } {
  if (entry.published !== undefined || entry.fallback === undefined) {
    return entry;
  }
  const sent = entry.fallback.model ?? entry.fallback.id;
  const published = lookup(sent);
  requirePublishedOrCompleteList(sent, published, complete);
  return published !== undefined ? { published } : entry;
}

/**
 * The input of a tool call, from the arguments text a model returned: a JSON object, or no
 * arguments at all, which is an empty input. Anything else (text that is not JSON, a list, a bare
 * value, or arguments that are not text, null included) gives no input, and the call must not
 * reach the editor: an empty input in its place would run the tool on its defaults instead of
 * what was asked.
 */
export function toolArguments(raw: unknown): Record<string, unknown> | undefined {
  if (raw === undefined || (typeof raw === 'string' && raw.trim() === '')) {
    return {};
  }
  if (typeof raw !== 'string') {
    return undefined;
  }
  try {
    const value: unknown = JSON.parse(raw);
    return isRecord(value) ? value : undefined;
  } catch {
    return undefined;
  }
}

/**
 * An answer's tool calls, ready for the editor. A call without a name is skipped. A call whose
 * arguments are not a JSON object refuses them all, before any is handed over: the editor would
 * otherwise run that tool with an empty input, and the other calls without it. The tool's name is
 * text from the surface, so it is carried apart from the message, for the log to hold back.
 */
export function checkedToolCalls(
  calls: readonly { id: unknown; name: string; args: unknown }[],
): { callId: string; name: string; input: Record<string, unknown> }[] {
  const checked: { callId: string; name: string; input: Record<string, unknown> }[] = [];
  for (const call of calls) {
    if (!call.name) {
      continue;
    }
    const input = toolArguments(call.args);
    if (!input) {
      throw new SurfaceTextError('The model asked for a tool with arguments that are not a JSON object, so no tool was called', call.name.slice(0, 100));
    }
    checked.push({ callId: resolveToolCallId(call.id), name: call.name, input });
  }
  return checked;
}

/** Longest upstream slot reference read. A longer one is not cut short, which could make it name another slot. */
const MAX_SLOT_REFERENCE_LENGTH = 100;

/** A model's upstream slot reference that is present but cannot be read. It never matches a slot. */
export const UNREADABLE_SLOT: unique symbol = Symbol('unreadable upstream slot reference');

/** Most models read from one catalogue. A longer catalogue is cut, and the list is then incomplete. */
export const MAX_CATALOG_MODELS = 500;

/**
 * The entries of a catalogue the connector can read, at most `MAX_CATALOG_MODELS`. The list is
 * complete only when no entry was left out: an entry dropped because it cannot be read, an id
 * that is too long for example, may be a published model with a second sign-in, so its absence
 * from the list proves nothing. That holds when no entry is left at all.
 */
export function catalogEntries<E>(
  data: readonly unknown[],
  readable: (entry: unknown) => entry is E,
): { entries: E[]; complete: boolean } {
  const entries = data.filter(readable);
  return {
    entries: entries.slice(0, MAX_CATALOG_MODELS),
    complete: entries.length === data.length && entries.length <= MAX_CATALOG_MODELS,
  };
}

/**
 * A model is missing from a catalogue that was not read in full: it was cut at
 * `MAX_CATALOG_MODELS`, or an entry could not be read. The model may still be published, with a
 * second sign-in, so the connector cannot tell how to send it and does not send it.
 */
export class IncompleteCatalogError extends Error {
  constructor(model: string) {
    super(
      `The connector could not read the IDE Surface's whole model list (more than ${MAX_CATALOG_MODELS} models, or an ` +
        `entry it cannot read), so it cannot tell how to send '${model}'. The request was not sent. Ask the surface's ` +
        'administrator to check the published models.',
    );
    this.name = 'IncompleteCatalogError';
  }
}

/** Throws `IncompleteCatalogError` when `model` is not in a list that was not read in full, as it may be published. */
export function requirePublishedOrCompleteList(model: string, published: unknown, complete: boolean): void {
  if (published === undefined && !complete) {
    throw new IncompleteCatalogError(model);
  }
}

/**
 * The upstream slot a catalogue entry names, from its `agent_stream` block. No block names no
 * slot. A block that is present but not an object cannot be read, so neither can its slot, and
 * the model is not sent: reading it as "no slot" would drop the second sign-in it may ask for.
 */
export function blockSlotReference(block: unknown): string | typeof UNREADABLE_SLOT | undefined {
  if (block === undefined || block === null) {
    return undefined;
  }
  return isRecord(block) ? slotReference(block.upstream_auth_id) : UNREADABLE_SLOT;
}

/**
 * The upstream slot a published model names, from its `upstream_auth_id`. Absent, or null as a
 * serializer may write "none", names no slot. Text names the slot. Anything else (a number, an
 * object, empty text, text too long to be a slot id) cannot be read, and the model is not sent:
 * reading it as "no slot" would send the model without the second sign-in it asks for.
 */
export function slotReference(value: unknown): string | typeof UNREADABLE_SLOT | undefined {
  if (value === undefined || value === null) {
    return undefined;
  }
  const id = typeof value === 'string' ? value.trim() : '';
  return id.length > 0 && id.length <= MAX_SLOT_REFERENCE_LENGTH ? id : UNREADABLE_SLOT;
}

/**
 * The upstream slot a model names, from the slots the surface's bootstrap carries. Undefined
 * when the model names none. A model that names a slot the bootstrap does not carry, or whose
 * reference cannot be read, is not sent: without that slot's token the surface would forward
 * the sign-in token itself in its place, which is what naming a slot is meant to prevent.
 */
export function referencedSlot<T extends { id: string }>(
  slots: readonly T[] | undefined,
  slotId: string | typeof UNREADABLE_SLOT | undefined,
  model: string,
): T | undefined {
  if (slotId === UNREADABLE_SLOT) {
    throw new Error(
      `Model "${model}" names its second sign-in in a form the connector cannot read, so the request was not sent. ` +
        "Refresh the model list. If it happens again, ask the surface's administrator to check the model's upstream sign-in.",
    );
  }
  const id = slotId?.trim();
  if (!id) {
    return undefined;
  }
  const slot = (slots ?? []).find((s) => s.id === id);
  if (!slot) {
    throw new Error(
      `Model "${model}" needs the second sign-in "${id}", which the surface's sign-in document does not describe, so the request was not sent. ` +
        "Refresh the model list. If it happens again, ask the surface's administrator to check the model's upstream sign-in.",
    );
  }
  return slot;
}

/**
 * What the person is told when a model needs a second sign-in for a service they have not
 * named: the service, and the whole setting to put in their User settings, which keeps the
 * entries they have now. The model's request is not sent without that token.
 */
export function upstreamNotListed(model: string, refused: readonly string[], current: readonly string[]): string {
  const missing = Array.from(new Set(refused.map(serviceOf).filter((s): s is string => s !== undefined)));
  const start = `Model "${model}" needs a second Microsoft sign-in for another service, which is requested only for a service you name in "agentStream.entra.allowedScopePrefixes".`;
  if (missing.length === 0) {
    return `${start} The surface published no scope that names its service, so no setting can allow it. Ask the surface's administrator to check the model's upstream sign-in.`;
  }
  const setting = Array.from(new Set([...current, ...missing]))
    .map((p) => JSON.stringify(p))
    .join(', ');
  return `${start} To allow ${missing.join(' and ')}, set it in your User settings: "agentStream.entra.allowedScopePrefixes": [${setting}].`;
}

/**
 * An error that carries text the surface sent: the body of an error response, or an answer
 * that could not be read. The person sees the text in the chat. The log gets it only when the
 * detailed log is switched on, because that text is the one place a surface, or a service
 * behind it, can put a credential into the log, and redaction by pattern cannot know every
 * form a credential takes.
 */
export class SurfaceTextError extends Error {
  readonly summary: string;
  readonly surfaceText: string;

  constructor(summary: string, surfaceText: string) {
    super(surfaceText ? `${summary}: ${surfaceText}` : summary);
    this.name = 'SurfaceTextError';
    this.summary = summary;
    this.surfaceText = surfaceText;
  }
}

/** What the log says in place of text from the surface. */
export function withheld(surfaceText: string): string {
  return `${surfaceText.length} character(s) from the surface not logged; switch on "agentStream.diagnostics.detailedLog" to log them`;
}

/** The detail of an error as the log may hold it. */
export function errorForLog(error: unknown, detailed: boolean): string {
  if (error instanceof SurfaceTextError && !detailed) {
    return error.surfaceText ? `${error.summary} (${withheld(error.surfaceText)})` : error.summary;
  }
  if (error instanceof Error) {
    return error.stack ?? error.message;
  }
  return error !== undefined ? String(error) : '';
}

/** The message of an error, without its stack, as the log may hold it. */
export function messageForLog(error: unknown, detailed: boolean): string {
  if (error instanceof SurfaceTextError && !detailed) {
    return errorForLog(error, false);
  }
  return error instanceof Error ? error.message : String(error);
}

/**
 * A document from the surface, read as JSON. When the text is not JSON, the parser's message
 * quotes part of it, and the text can hold a credential (a proxy's answer, say), so that message
 * is carried as text from the surface: the person sees it, the log only with the detailed log on.
 */
export function surfaceJson(text: string, summary: string): unknown {
  try {
    return JSON.parse(text);
  } catch (error) {
    throw new SurfaceTextError(summary, error instanceof Error ? error.message : '');
  }
}
