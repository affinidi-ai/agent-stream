// Values a surface publishes about itself (in its bootstrap document), checked before use.
//
// The surface is the party being configured against, not a trusted author. Nothing it publishes
// is taken to have the right type, and nothing it publishes may steer the sign-in beyond naming
// its own scopes. This module has no dependency on the editor, so its tests run anywhere.

const MAX_REMOTE_SCOPES = 20;
const MAX_SCOPE_LENGTH = 300;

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
