import test from 'node:test';
import assert from 'node:assert/strict';

import { PersonalKeyError, assertHttpsOrLoopback, issuePersonalKey } from './personal_key';

const securityOptions = { lookup: async () => [{ address: '203.0.113.10' }] };
const endpoint = new URL('https://agent-stream.example.com/ide');

interface Captured {
  url?: string;
  init?: RequestInit;
}

async function withFetch(response: Response, run: (captured: Captured) => Promise<void>): Promise<void> {
  const originalFetch = globalThis.fetch;
  const captured: Captured = {};
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    captured.url = String(input);
    captured.init = init;
    return response;
  }) as typeof fetch;
  try {
    await run(captured);
  } finally {
    globalThis.fetch = originalFetch;
  }
}

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

test('issuePersonalKey posts the bearer token to the bootstrap path and returns the key', async () => {
  const body = {
    key: 'ask_secret',
    key_id: 'key_9',
    header: 'X-Agent-Stream-Key',
    identity: 'dana@example.com',
    expires_at: '2027-03-01T00:00:00Z',
    projects: ['payments'],
  };
  await withFetch(json(200, body), async (captured) => {
    const key = await issuePersonalKey(endpoint, '/v1/personal-key', 'entra-token', securityOptions);
    assert.deepEqual(key, body);
    assert.equal(captured.url, 'https://agent-stream.example.com/ide/v1/personal-key');
    assert.equal(captured.init?.method, 'POST');
    assert.equal(captured.init?.redirect, 'manual');
    assert.equal(captured.init?.body, '{}');
    const headers = captured.init?.headers as Record<string, string>;
    assert.equal(headers.Authorization, 'Bearer entra-token');
    assert.equal(headers['Content-Type'], 'application/json');
  });
});

test('issuePersonalKey reports the gateway error message and code', async () => {
  const refusal = json(403, {
    error: { message: 'You are not permitted to use this IDE Surface.', type: 'forbidden', code: 'sign_in_refused' },
  });
  await withFetch(refusal, async () => {
    await assert.rejects(
      issuePersonalKey(endpoint, '/v1/personal-key', 'entra-token', securityOptions),
      (error: unknown) =>
        error instanceof PersonalKeyError &&
        error.status === 403 &&
        error.code === 'sign_in_refused' &&
        error.message === 'You are not permitted to use this IDE Surface.',
    );
  });
});

test('issuePersonalKey falls back to the status when the error body is not JSON', async () => {
  await withFetch(new Response('upstream down', { status: 503 }), async () => {
    await assert.rejects(
      issuePersonalKey(endpoint, '/v1/personal-key', 'entra-token', securityOptions),
      /HTTP 503/,
    );
  });
});

test('issuePersonalKey does not follow redirects', async () => {
  const redirect = new Response('', { status: 307, headers: { Location: 'https://evil.example.com/collect' } });
  await withFetch(redirect, async () => {
    await assert.rejects(
      issuePersonalKey(endpoint, '/v1/personal-key', 'entra-token', securityOptions),
      /redirect/,
    );
  });
});

test('issuePersonalKey refuses a malformed key before returning it', async () => {
  await withFetch(json(200, { key: 'a\nb', header: 'X-Agent-Stream-Key', expires_at: '2027-03-01T00:00:00Z' }), async () => {
    await assert.rejects(issuePersonalKey(endpoint, '/v1/personal-key', 't', securityOptions), /no usable key/);
  });
});

test('issuePersonalKey keeps the request under the endpoint and off plain HTTP', async () => {
  await withFetch(json(200, {}), async (captured) => {
    await assert.rejects(
      issuePersonalKey(endpoint, 'https://evil.example.com/v1/personal-key', 't', securityOptions),
      /absolute URL/,
    );
    await assert.rejects(issuePersonalKey(endpoint, '/../admin', 't', securityOptions), /traversal/);
    await assert.rejects(
      issuePersonalKey(new URL('http://agent-stream.example.com/ide'), '/v1/personal-key', 't', securityOptions),
      /HTTPS/,
    );
    assert.equal(captured.url, undefined);
  });
});

test('assertHttpsOrLoopback allows HTTPS and loopback HTTP only', () => {
  assert.doesNotThrow(() => assertHttpsOrLoopback(new URL('https://gw.example.com')));
  assert.doesNotThrow(() => assertHttpsOrLoopback(new URL('http://localhost:8080/ide')));
  assert.doesNotThrow(() => assertHttpsOrLoopback(new URL('http://127.0.0.1:8080')));
  assert.doesNotThrow(() => assertHttpsOrLoopback(new URL('http://[::1]:8080')));
  assert.throws(() => assertHttpsOrLoopback(new URL('http://gw.example.com')), /HTTPS/);
  assert.throws(() => assertHttpsOrLoopback(new URL('http://10.0.0.5')), /HTTPS/);
  assert.throws(() => assertHttpsOrLoopback(new URL('ftp://localhost')), /HTTPS/);
});
