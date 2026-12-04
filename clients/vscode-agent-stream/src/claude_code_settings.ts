/**
 * Pure helpers for connecting Claude Code to an IDE Surface: validating the
 * personal key the gateway issues, deciding when to renew it, choosing the
 * project, and merging both into a folder's `.claude/settings.local.json`.
 */

export const PROJECT_HEADER = 'X-Agent-Stream-Project';
export const RENEW_WITHIN_MS = 7 * 24 * 60 * 60 * 1000;
export const MAX_PROJECT_LENGTH = 256;

const CUSTOM_HEADERS_VAR = 'ANTHROPIC_CUSTOM_HEADERS';
const BASE_URL_VAR = 'ANTHROPIC_BASE_URL';
const MAX_KEY_LENGTH = 4096;
const HEADER_NAME = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;
const KEY_VALUE = /^[\x21-\x7e]+$/;
const PROJECT_NAME = /^[\x20-\x7e]+$/;
const RFC3339 = /^\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}:\d{2}(\.\d+)?([Zz]|[+-]\d{2}:\d{2})$/;

/** A personal key as the gateway issues it and as it is cached. */
export interface PersonalKey {
  key: string;
  key_id: string;
  header: string;
  identity: string;
  expires_at: string;
  projects: string[];
}

export type ProjectChoice =
  | { kind: 'chosen'; project: string; listed: boolean }
  | { kind: 'none' }
  | { kind: 'ask'; options: string[] };

export interface LocalSettingsInput {
  baseUrl: string;
  keyHeader: string;
  key: string;
  project?: string;
}

type JsonObject = Record<string, unknown>;

function isObject(value: unknown): value is JsonObject {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export function isHeaderName(name: string): boolean {
  return HEADER_NAME.test(name);
}

/** A project name the gateway reads: visible ASCII text, at most 256 characters, trimmed. */
export function normalizeProjectName(raw: string): string | undefined {
  const trimmed = raw.trim();
  return trimmed.length > 0 && trimmed.length <= MAX_PROJECT_LENGTH && PROJECT_NAME.test(trimmed)
    ? trimmed
    : undefined;
}

export function parseExpiry(value: string): number | undefined {
  if (!RFC3339.test(value)) {
    return undefined;
  }
  const millis = Date.parse(value.replace(' ', 'T'));
  return Number.isFinite(millis) ? millis : undefined;
}

/**
 * Validate a personal-key document, from the gateway or from the cache. The key
 * and header travel in a newline-separated header list, so anything that could
 * break a line is refused.
 */
export function parsePersonalKey(payload: unknown): PersonalKey {
  if (!isObject(payload)) {
    throw new Error('The personal key response is not a JSON object.');
  }
  const { key, key_id: keyId, header, identity, expires_at: expiresAt, projects } = payload;
  if (typeof key !== 'string' || key.length > MAX_KEY_LENGTH || !KEY_VALUE.test(key)) {
    throw new Error('The personal key response carries no usable key.');
  }
  if (typeof header !== 'string' || !isHeaderName(header)) {
    throw new Error('The personal key response names no valid request header.');
  }
  if (header.toLowerCase() === PROJECT_HEADER.toLowerCase()) {
    throw new Error(`The personal key response names ${PROJECT_HEADER} as its header.`);
  }
  if (typeof expiresAt !== 'string' || parseExpiry(expiresAt) === undefined) {
    throw new Error('The personal key response carries no valid expiry.');
  }
  const names = Array.isArray(projects)
    ? projects
        .filter((p): p is string => typeof p === 'string')
        .map(normalizeProjectName)
        .filter((p): p is string => p !== undefined)
    : [];
  return {
    key,
    key_id: typeof keyId === 'string' ? keyId : '',
    header,
    identity: typeof identity === 'string' ? identity : '',
    expires_at: expiresAt,
    projects: names,
  };
}

/** True when the key expires within the renewal window, or its expiry cannot be read. */
export function needsRenewal(expiresAt: string, now: number = Date.now(), windowMs: number = RENEW_WITHIN_MS): boolean {
  const expiry = parseExpiry(expiresAt);
  return expiry === undefined || expiry - now <= windowMs;
}

export function hasExpired(expiresAt: string, now: number = Date.now()): boolean {
  const expiry = parseExpiry(expiresAt);
  return expiry === undefined || expiry <= now;
}

export function headerLines(value: unknown): string[] {
  if (typeof value !== 'string') {
    return [];
  }
  return value
    .split('\n')
    .map((line) => line.replace(/\r$/, ''))
    .filter((line) => line.trim().length > 0);
}

function lineName(line: string): string | undefined {
  const colon = line.indexOf(':');
  return colon > 0 ? line.slice(0, colon).trim().toLowerCase() : undefined;
}

function lineValue(line: string): string {
  return line.slice(line.indexOf(':') + 1).trim();
}

/**
 * Build the `ANTHROPIC_CUSTOM_HEADERS` value: the committed header lines without
 * any personal-key or project line, then the key line and, when given, the
 * project line.
 */
export function mergeCustomHeaders(committed: unknown, keyHeader: string, key: string, project?: string): string {
  const replaced = new Set([keyHeader.toLowerCase(), PROJECT_HEADER.toLowerCase()]);
  const kept = headerLines(committed).filter((line) => {
    const name = lineName(line);
    return name === undefined || !replaced.has(name);
  });
  kept.push(`${keyHeader}: ${key}`);
  if (project) {
    kept.push(`${PROJECT_HEADER}: ${project}`);
  }
  return kept.join('\n');
}

function settingsEnv(settings: unknown): JsonObject | undefined {
  return isObject(settings) && isObject(settings.env) ? settings.env : undefined;
}

/** The value of one header in a settings document's `ANTHROPIC_CUSTOM_HEADERS`. */
export function customHeaderValue(settings: unknown, name: string): string | undefined {
  const wanted = name.toLowerCase();
  const line = headerLines(settingsEnv(settings)?.[CUSTOM_HEADERS_VAR]).find((l) => lineName(l) === wanted);
  const value = line === undefined ? '' : lineValue(line);
  return value.length > 0 ? value : undefined;
}

export function projectFromSettings(settings: unknown): string | undefined {
  return customHeaderValue(settings, PROJECT_HEADER);
}

export function baseUrlFromSettings(settings: unknown): string | undefined {
  const value = settingsEnv(settings)?.[BASE_URL_VAR];
  return typeof value === 'string' && value.trim().length > 0 ? value.trim() : undefined;
}

export function sameBaseUrl(a: string, b: string): boolean {
  return a.trim().replace(/\/+$/, '') === b.trim().replace(/\/+$/, '');
}

export function isProjectListed(project: string, projects: readonly string[]): boolean {
  const wanted = project.toLowerCase();
  return projects.some((p) => p.toLowerCase() === wanted);
}

/**
 * Pick the project: an explicit choice, else the one the committed settings
 * declare, else the caller's only project. With several projects and nothing
 * chosen the caller must be asked; with none, no project is sent.
 */
export function chooseProject(
  explicit: string | undefined,
  declared: string | undefined,
  projects: readonly string[],
): ProjectChoice {
  const chosen = explicit ?? declared;
  if (chosen !== undefined) {
    const project = normalizeProjectName(chosen);
    if (project === undefined) {
      throw new Error(`A project name must be visible ASCII text of at most ${MAX_PROJECT_LENGTH} characters.`);
    }
    return { kind: 'chosen', project, listed: projects.length === 0 || isProjectListed(project, projects) };
  }
  if (projects.length === 1) {
    return { kind: 'chosen', project: projects[0], listed: true };
  }
  return projects.length === 0 ? { kind: 'none' } : { kind: 'ask', options: [...projects] };
}

export function parseSettingsText(text: string, label: string): JsonObject {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch (error) {
    throw new Error(`${label} is not valid JSON (${error instanceof Error ? error.message : String(error)}).`);
  }
  if (!isObject(parsed)) {
    throw new Error(`${label} does not hold a JSON object.`);
  }
  return parsed;
}

/**
 * Merge the gateway settings into an existing `settings.local.json` document,
 * keeping every other key and environment variable. The header lines start from
 * the committed `settings.json`, because Claude Code reads only one
 * `ANTHROPIC_CUSTOM_HEADERS` value and the local file overrides it.
 */
export function mergeLocalSettings(local: unknown, committed: unknown, input: LocalSettingsInput): JsonObject {
  const base: JsonObject = isObject(local) ? { ...local } : {};
  if (base.env !== undefined && !isObject(base.env)) {
    throw new Error('The "env" entry in .claude/settings.local.json is not a JSON object.');
  }
  const env: JsonObject = { ...(base.env as JsonObject | undefined) };
  env[BASE_URL_VAR] = input.baseUrl;
  env[CUSTOM_HEADERS_VAR] = mergeCustomHeaders(
    settingsEnv(committed)?.[CUSTOM_HEADERS_VAR],
    input.keyHeader,
    input.key,
    input.project,
  );
  base.env = env;
  return base;
}
