/**
 * Pure helpers for connecting Claude Code to an IDE Surface: validating the
 * personal key Agent Stream issues, deciding when to renew it, choosing the
 * project, and merging both into a folder's `.claude/settings.local.json`.
 */

export const PROJECT_HEADER = 'X-Agent-Stream-Project';
export const RENEW_WITHIN_MS = 7 * 24 * 60 * 60 * 1000;
const MAX_MESSAGE_LENGTH = 500;
export const MAX_NAME_LENGTH = 256;

const CUSTOM_HEADERS_VAR = 'ANTHROPIC_CUSTOM_HEADERS';
const BASE_URL_VAR = 'ANTHROPIC_BASE_URL';
const MAX_KEY_LENGTH = 4096;
const HEADER_NAME = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;
const VISIBLE_ASCII = /^[\x21-\x7e]+$/;
const RESERVED_KEY_HEADERS = new Set(['authorization', 'x-api-key']);
const RFC3339 = /^\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}:\d{2}(\.\d+)?([Zz]|[+-]\d{2}:\d{2})$/;
const CONTROL_CHARACTERS = /[\p{Cc}‎‏‪-‮⁦-⁩]+/gu;
const LINK_BRACKETS = /[[\]]/g;
const NO_TEAM =
  'You are in no Team on this IDE Surface, and it requires every request to name a project. ' +
  'Ask your Agent Stream administrator to add you to one.';

/** A Team a request may name as its project; requests carry its `id`, people see its `name`. */
export interface PersonalKeyProject {
  id: string;
  name: string;
}

/** A personal key as Agent Stream issues it and as it is cached. */
export interface PersonalKey {
  key: string;
  key_id: string;
  header: string;
  identity: string;
  expires_at: string;
  issued_at: string;
  /** `null` when the IDE Surface does not attribute usage to projects. */
  projects: PersonalKeyProject[] | null;
  project_required: boolean;
}

export type ProjectChoice =
  | { kind: 'chosen'; project: PersonalKeyProject }
  | { kind: 'none' }
  | { kind: 'ask'; options: PersonalKeyProject[] };

export type ProjectMatch =
  | { kind: 'found'; project: PersonalKeyProject }
  | { kind: 'missing' }
  | { kind: 'ambiguous' };

/** A project value read from a settings file, with the file it came from. */
export interface ProjectCandidate {
  value: string;
  source: string;
}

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

/**
 * Text from Agent Stream or from a repository, made safe to show: control
 * characters become spaces, square brackets are removed so a notification
 * cannot render a link, and the result is capped at `max` characters.
 */
export function displayable(text: string, max: number = MAX_MESSAGE_LENGTH): string {
  const cleaned = text.replace(CONTROL_CHARACTERS, ' ').replace(LINK_BRACKETS, '').trim();
  const characters = Array.from(cleaned);
  return characters.length > max ? characters.slice(0, max).join('') : cleaned;
}

function parseTimestamp(value: string): number | undefined {
  if (!RFC3339.test(value)) {
    return undefined;
  }
  const millis = Date.parse(value.replace(' ', 'T'));
  return Number.isFinite(millis) ? millis : undefined;
}

function isProjectId(id: string): boolean {
  return id.length <= MAX_NAME_LENGTH && VISIBLE_ASCII.test(id);
}

function parseProjects(value: unknown): PersonalKeyProject[] | null {
  if (!Array.isArray(value)) {
    return null;
  }
  return value.flatMap((entry: unknown) => {
    if (!isObject(entry) || typeof entry.id !== 'string' || typeof entry.name !== 'string' || !isProjectId(entry.id)) {
      return [];
    }
    return [{ id: entry.id, name: entry.name.trim() || entry.id }];
  });
}

/**
 * Validate a personal-key document. The key and header travel in a
 * newline-separated header list, so anything that could break a line is
 * refused, as is a header Claude Code sets itself.
 */
function parseKey(payload: unknown, issuedAt: unknown): PersonalKey {
  if (!isObject(payload)) {
    throw new Error('The personal key response is not a JSON object.');
  }
  const { key, key_id: keyId, header, identity, expires_at: expiresAt, projects, project_required: required } = payload;
  if (typeof key !== 'string' || key.length > MAX_KEY_LENGTH || !VISIBLE_ASCII.test(key)) {
    throw new Error('The personal key response carries no usable key.');
  }
  if (typeof header !== 'string' || !isHeaderName(header)) {
    throw new Error('The personal key response names no valid request header.');
  }
  if (header.toLowerCase() === PROJECT_HEADER.toLowerCase()) {
    throw new Error(`The personal key response names ${PROJECT_HEADER} as its header.`);
  }
  if (RESERVED_KEY_HEADERS.has(header.toLowerCase())) {
    throw new Error(
      `This IDE Surface sends its key in ${header}, which Claude Code sets itself; ask your Agent Stream ` +
        'administrator to read keys from another header, such as X-Agent-Stream-Key.',
    );
  }
  if (typeof expiresAt !== 'string' || parseTimestamp(expiresAt) === undefined) {
    throw new Error('The personal key response carries no valid expiry.');
  }
  if (typeof issuedAt !== 'string' || parseTimestamp(issuedAt) === undefined) {
    throw new Error('The personal key carries no valid issue time.');
  }
  return {
    key,
    key_id: typeof keyId === 'string' ? keyId : '',
    header,
    identity: typeof identity === 'string' ? identity : '',
    expires_at: expiresAt,
    issued_at: issuedAt,
    projects: parseProjects(projects),
    project_required: required === true,
  };
}

/** What Agent Stream says about a key it still accepts: the projects its developer may name now. */
export type PersonalKeyStatus = Pick<PersonalKey, 'projects' | 'project_required'>;

/** Validate Agent Stream's answer to a key check. */
export function parseKeyStatus(payload: unknown): PersonalKeyStatus {
  if (!isObject(payload)) {
    throw new Error('The personal key check response is not a JSON object.');
  }
  return { projects: parseProjects(payload.projects), project_required: payload.project_required === true };
}

/** Validate Agent Stream's response, stamping it with the client's issue time. */
export function parseIssuedKey(payload: unknown, issuedAt: Date = new Date()): PersonalKey {
  return parseKey(payload, issuedAt.toISOString());
}

/** Validate a cached key; a record without an issue time is refused, so a new key is issued. */
export function parseCachedKey(payload: unknown): PersonalKey {
  return parseKey(payload, isObject(payload) ? payload.issued_at : undefined);
}

/**
 * True when the key has expired, its expiry cannot be read, or the time left
 * is at most seven days or half the key's lifetime, whichever is shorter.
 */
export function needsRenewal(
  key: { expires_at: string; issued_at?: string },
  now: number = Date.now(),
): boolean {
  const expiry = parseTimestamp(key.expires_at);
  if (expiry === undefined || expiry <= now) {
    return true;
  }
  const issued = key.issued_at === undefined ? undefined : parseTimestamp(key.issued_at);
  const window = issued === undefined ? RENEW_WITHIN_MS : Math.min(RENEW_WITHIN_MS, (expiry - issued) / 2);
  return expiry - now <= window;
}

export function hasExpired(expiresAt: string, now: number = Date.now()): boolean {
  const expiry = parseTimestamp(expiresAt);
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
 * Build the `ANTHROPIC_CUSTOM_HEADERS` value: the committed header lines
 * without any personal-key or project line, then the developer's own local
 * lines for headers the committed file does not set, then the key line and,
 * when given, the project line.
 */
export function mergeCustomHeaders(
  committed: unknown,
  local: unknown,
  keyHeader: string,
  key: string,
  project?: string,
): string {
  const replaced = new Set([keyHeader.toLowerCase(), PROJECT_HEADER.toLowerCase()]);
  const committedLines = headerLines(committed);
  const committedNames = new Set(committedLines.map(lineName));
  const kept = committedLines.filter((line) => {
    const name = lineName(line);
    return name === undefined || !replaced.has(name);
  });
  const own = headerLines(local).filter((line) => {
    const name = lineName(line);
    return name !== undefined && !replaced.has(name) && !committedNames.has(name);
  });
  const lines = [...kept, ...own, `${keyHeader}: ${key}`];
  if (project) {
    lines.push(`${PROJECT_HEADER}: ${project}`);
  }
  return lines.join('\n');
}

function settingsEnv(settings: unknown): JsonObject | undefined {
  return isObject(settings) && isObject(settings.env) ? settings.env : undefined;
}

/** A copy of the `env` object of `.claude/settings.local.json`; refuses an `env` that is not an object. */
export function localEnv(local: unknown): JsonObject {
  const env = isObject(local) ? local.env : undefined;
  if (env === undefined) {
    return {};
  }
  if (!isObject(env)) {
    throw new Error('The "env" entry in .claude/settings.local.json is not a JSON object.');
  }
  return { ...env };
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

/** Find a project by its exact id, else by a name that only one project has, ignoring case. */
export function resolveProject(candidate: string, projects: readonly PersonalKeyProject[]): ProjectMatch {
  const exact = projects.find((project) => project.id === candidate);
  if (exact) {
    return { kind: 'found', project: exact };
  }
  const wanted = candidate.trim().toLowerCase();
  const named = projects.filter((project) => project.name.trim().toLowerCase() === wanted);
  if (named.length === 1) {
    return { kind: 'found', project: named[0] };
  }
  return named.length === 0 ? { kind: 'missing' } : { kind: 'ambiguous' };
}

/**
 * Pick the project: the first of `candidates`, in order, that is one of the
 * developer's projects, else the only project, else ask. A named project that
 * is not one of theirs is passed over with a warning, so a repository can only
 * pick among the developer's own projects. With no projects, none is sent,
 * unless the IDE Surface requires one.
 */
export function chooseProject(
  candidates: readonly ProjectCandidate[],
  projects: readonly PersonalKeyProject[] | null,
  required: boolean,
): { choice: ProjectChoice; warning?: string } {
  if (projects === null) {
    return { choice: { kind: 'none' } };
  }
  const warnings: string[] = [];
  const warned = (choice: ProjectChoice) => (warnings.length > 0 ? { choice, warning: warnings.join(' ') } : { choice });
  for (const candidate of candidates) {
    const match = resolveProject(candidate.value, projects);
    if (match.kind === 'found') {
      return warned({ kind: 'chosen', project: match.project });
    }
    const named = displayable(candidate.value, MAX_NAME_LENGTH);
    warnings.push(
      match.kind === 'ambiguous'
        ? `${candidate.source} names project ${named}, which names more than one of your projects; use its id.`
        : `${candidate.source} names project ${named}, which is not one of your projects.`,
    );
  }
  if (projects.length === 1) {
    return warned({ kind: 'chosen', project: projects[0] });
  }
  if (projects.length > 1) {
    return warned({ kind: 'ask', options: [...projects] });
  }
  if (required) {
    throw new Error(NO_TEAM);
  }
  return warned({ kind: 'none' });
}

export function parseSettingsText(text: string, label: string): JsonObject {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch (error) {
    throw new Error(`${label} is not valid JSON (${displayable(error instanceof Error ? error.message : String(error))}).`);
  }
  if (!isObject(parsed)) {
    throw new Error(`${label} does not hold a JSON object.`);
  }
  return parsed;
}

/**
 * Merge Agent Stream's settings into an existing `settings.local.json`
 * document, keeping every other key and environment variable. The header lines
 * start from the committed `settings.json`, because Claude Code reads only one
 * `ANTHROPIC_CUSTOM_HEADERS` value and the local file overrides it.
 */
export function mergeLocalSettings(local: unknown, committed: unknown, input: LocalSettingsInput): JsonObject {
  const env = localEnv(local);
  const base: JsonObject = isObject(local) ? { ...local } : {};
  env[BASE_URL_VAR] = input.baseUrl;
  env[CUSTOM_HEADERS_VAR] = mergeCustomHeaders(
    settingsEnv(committed)?.[CUSTOM_HEADERS_VAR],
    env[CUSTOM_HEADERS_VAR],
    input.keyHeader,
    input.key,
    input.project,
  );
  base.env = env;
  return base;
}
