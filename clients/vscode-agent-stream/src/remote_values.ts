// Values a surface publishes about itself (in its bootstrap document), checked before use.
//
// The surface is the party being configured against, not a trusted author. Nothing it publishes
// is taken to have the right type, and nothing it publishes may steer the sign-in beyond naming
// its own scopes. This module has no dependency on the editor, so its tests run anywhere.

import type { IdeBootstrap, IdeUpstreamAuth } from './catalog';

const MAX_REMOTE_SCOPES = 20;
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
 * least of all beside values the person pinned in their own settings.
 */
export function remoteScopes(value: unknown): string[] {
  if (!Array.isArray(value)) {
    return [];
  }
  return value
    .filter((s): s is string => typeof s === 'string')
    .map((s) => s.trim())
    .filter((s) => s.length > 0 && s.length <= MAX_SCOPE_LENGTH && !/^VSCODE_[A-Z_]+:/i.test(s) && !/\s/.test(s))
    .slice(0, MAX_REMOTE_SCOPES);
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
 * The upstream slot a model names, from the slots the surface's bootstrap carries. Undefined
 * when the model names none. A model that names a slot the bootstrap does not carry is not
 * sent: without that slot's token the surface would forward the sign-in token itself in its
 * place, which is what naming a slot is meant to prevent.
 */
export function referencedSlot<T extends { id: string }>(slots: readonly T[] | undefined, slotId: string | undefined, model: string): T | undefined {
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
