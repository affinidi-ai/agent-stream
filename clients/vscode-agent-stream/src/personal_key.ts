import { PersonalKey, displayable, parseIssuedKey } from './claude_code_settings';
import { EndpointSecurityOptions, resolveEndpointUrl, secureFetch } from './security';

const ISSUE_TIMEOUT_MS = 30000;
const CHECK_TIMEOUT_MS = 10000;
const MAX_BODY_BYTES = 1024 * 1024;
const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]', '::1']);

/** A refusal from Agent Stream's personal-key endpoint, carrying its own message. */
export class PersonalKeyError extends Error {
  readonly status: number;
  constructor(status: number, message: string) {
    super(message);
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
  const message = await errorMessage(response, deadline);
  return new PersonalKeyError(
    response.status,
    message || `Agent Stream refused to issue a personal key (HTTP ${response.status}).`,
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
 * Whether Agent Stream still accepts a cached key: false only when a model
 * list request carrying it is answered 401. Throws when the request fails.
 */
export async function keyAccepted(
  endpoint: URL,
  modelsPath: string,
  key: PersonalKey,
  securityOptions: EndpointSecurityOptions,
): Promise<boolean> {
  assertHttpsOrLoopback(endpoint);
  const url = resolveEndpointUrl(endpoint, modelsPath, 'models_path');
  const response = await secureFetch(
    url,
    { method: 'GET', headers: { Accept: 'application/json', [key.header]: key.key } },
    CHECK_TIMEOUT_MS,
    undefined,
    securityOptions,
  );
  await response.body?.cancel().catch(() => undefined);
  return response.status !== 401;
}
