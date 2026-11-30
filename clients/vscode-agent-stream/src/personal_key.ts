import { PersonalKey, parsePersonalKey } from './claude_code_settings';
import { EndpointSecurityOptions, resolveEndpointUrl, secureFetch } from './security';

const ISSUE_TIMEOUT_MS = 30000;
const MAX_ERROR_MESSAGE_LENGTH = 500;
const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]', '::1']);

/** A refusal from the gateway's personal-key endpoint, carrying its own message. */
export class PersonalKeyError extends Error {
  readonly status: number;
  readonly code?: string;
  constructor(status: number, message: string, code?: string) {
    super(message);
    this.name = 'PersonalKeyError';
    this.status = status;
    this.code = code;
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

function printable(text: string): string {
  return text.replace(/[\u0000-\u001f\u007f]+/g, ' ').trim().slice(0, MAX_ERROR_MESSAGE_LENGTH);
}

async function errorBody(response: Response): Promise<{ message?: unknown; code?: unknown }> {
  try {
    const body = (await response.json()) as { error?: { message?: unknown; code?: unknown } } | null;
    return body?.error ?? {};
  } catch {
    return {};
  }
}

async function refusal(response: Response): Promise<PersonalKeyError> {
  const { message, code } = await errorBody(response);
  const text = typeof message === 'string' ? printable(message) : '';
  return new PersonalKeyError(
    response.status,
    text || `The gateway refused to issue a personal key (HTTP ${response.status}).`,
    typeof code === 'string' ? printable(code) : undefined,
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
    throw new PersonalKeyError(response.status, 'The gateway answered with a redirect; it was not followed.');
  }
  if (response.status !== 200) {
    throw await refusal(response);
  }
  let payload: unknown;
  try {
    payload = await response.json();
  } catch {
    throw new PersonalKeyError(response.status, 'The personal key response is not valid JSON.');
  }
  return parsePersonalKey(payload);
}
