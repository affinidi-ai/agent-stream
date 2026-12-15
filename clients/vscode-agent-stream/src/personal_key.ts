import { PersonalKey, PersonalKeyStatus, displayable, parseIssuedKey, parseKeyStatus } from './claude_code_settings';
import { SurfaceTextError } from './remote_values';
import { EndpointSecurityOptions, resolveEndpointUrl, secureFetch } from './security';

const ISSUE_TIMEOUT_MS = 30000;
const CHECK_TIMEOUT_MS = 10000;
const MAX_BODY_BYTES = 1024 * 1024;
const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]', '::1']);

/**
 * A refusal from Agent Stream's personal-key endpoint. The person sees the surface's own message
 * when it sent one, else `summary`. Like any text from the surface, that message reaches the log
 * only when the detailed log is switched on.
 */
export class PersonalKeyError extends SurfaceTextError {
  readonly status: number;
  constructor(status: number, summary: string, surfaceText = '') {
    super(summary, surfaceText);
    this.message = surfaceText || summary;
    this.name = 'PersonalKeyError';
    this.status = status;
  }
}

/** Personal keys travel only over HTTPS, apart from loopback hosts used for local testing. */
export function assertHttpsOrLoopback(endpoint: URL): void {
  if (endpoint.protocol === 'https:') {
    return;
  }
  if (endpoint.protocol === 'http:' && LOOPBACK_HOSTS.has(endpoint.hostname.toLowerCase())) {
    return;
  }
  throw new Error('Personal keys are issued only over HTTPS (plain HTTP is allowed for localhost only).');
}

/**
 * Read a response body as text, refusing more than 1 MiB and giving up at
 * `deadline` (epoch milliseconds), when the body stream is cancelled.
 */
export async function readBodyText(response: Response, deadline: number): Promise<string> {
  const reader = response.body?.getReader();
  if (!reader) {
    return '';
  }
  const chunks: Uint8Array[] = [];
  let size = 0;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const expired = new Promise<never>((_, reject) => {
    timer = setTimeout(
      () => reject(new Error('Agent Stream did not finish its response in time.')),
      Math.max(0, deadline - Date.now()),
    );
  });
  try {
    for (;;) {
      const { done, value } = await Promise.race([reader.read(), expired]);
      if (done) {
        break;
      }
      size += value.byteLength;
      if (size > MAX_BODY_BYTES) {
        throw new Error('The response from Agent Stream is larger than 1 MiB.');
      }
      chunks.push(value);
    }
  } catch (error) {
    void reader.cancel().catch(() => undefined);
    throw error;
  } finally {
    clearTimeout(timer);
  }
  return new TextDecoder().decode(Buffer.concat(chunks));
}

async function errorMessage(response: Response, deadline: number): Promise<string> {
  try {
    const body = JSON.parse(await readBodyText(response, deadline)) as { error?: { message?: unknown } } | null;
    return typeof body?.error?.message === 'string' ? displayable(body.error.message) : '';
  } catch {
    return '';
  }
}

async function refusal(response: Response, deadline: number): Promise<PersonalKeyError> {
  return new PersonalKeyError(
    response.status,
    `Agent Stream refused to issue a personal key (HTTP ${response.status}).`,
    await errorMessage(response, deadline),
  );
}

/**
 * Ask the IDE Surface for a personal key with the caller's Entra access token.
 * The request stays on the configured endpoint and redirects are not followed.
 */
export async function issuePersonalKey(
  endpoint: URL,
  personalKeyPath: string,
  accessToken: string,
  securityOptions: EndpointSecurityOptions,
): Promise<PersonalKey> {
  assertHttpsOrLoopback(endpoint);
  const url = resolveEndpointUrl(endpoint, personalKeyPath, 'personal_key_path');
  const deadline = Date.now() + ISSUE_TIMEOUT_MS;
  const response = await secureFetch(
    url,
    {
      method: 'POST',
      headers: {
        Accept: 'application/json',
        Authorization: `Bearer ${accessToken}`,
        'Content-Type': 'application/json',
      },
      body: '{}',
    },
    ISSUE_TIMEOUT_MS,
    undefined,
    securityOptions,
  );
  if (response.type === 'opaqueredirect' || (response.status >= 300 && response.status < 400)) {
    throw new PersonalKeyError(response.status, 'Agent Stream answered with a redirect; it was not followed.');
  }
  if (response.status !== 200) {
    throw await refusal(response, deadline);
  }
  const text = await readBodyText(response, deadline);
  let payload: unknown;
  try {
    payload = JSON.parse(text);
  } catch {
    throw new PersonalKeyError(response.status, 'The personal key response is not valid JSON.');
  }
  return parseIssuedKey(payload);
}

/**
 * Ask the IDE Surface whether it still accepts `key`, and which projects its
 * developer may name now. Resolves to `undefined` when it answers 401, as it
 * does for a key that was revoked, replaced or has expired. Throws a
 * `PersonalKeyError` with Agent Stream's message when it answers 403, and an
 * `Error` for any other answer or when it cannot be reached.
 */
export async function checkPersonalKey(
  endpoint: URL,
  personalKeyPath: string,
  key: PersonalKey,
  securityOptions: EndpointSecurityOptions,
): Promise<PersonalKeyStatus | undefined> {
  assertHttpsOrLoopback(endpoint);
  const url = resolveEndpointUrl(endpoint, personalKeyPath, 'personal_key_path');
  const deadline = Date.now() + CHECK_TIMEOUT_MS;
  const response = await secureFetch(
    url,
    { method: 'GET', headers: { Accept: 'application/json', [key.header]: key.key } },
    CHECK_TIMEOUT_MS,
    undefined,
    securityOptions,
  );
  if (response.status === 401) {
    await response.body?.cancel().catch(() => undefined);
    return undefined;
  }
  if (response.status === 403) {
    throw new PersonalKeyError(403, 'Agent Stream refused the personal key (HTTP 403).', await errorMessage(response, deadline));
  }
  if (response.status !== 200) {
    await response.body?.cancel().catch(() => undefined);
    throw new Error(`Agent Stream could not check the personal key (HTTP ${response.status}).`);
  }
  let payload: unknown;
  try {
    payload = JSON.parse(await readBodyText(response, deadline));
  } catch (error) {
    if (error instanceof SyntaxError) {
      throw new Error('The personal key check response is not valid JSON.');
    }
    throw error;
  }
  return parseKeyStatus(payload);
}
