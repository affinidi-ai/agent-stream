import test from 'node:test';
import assert from 'node:assert/strict';

import { parseIssuedKey } from './claude_code_settings';
import { PersonalKeyError, assertHttpsOrLoopback, checkPersonalKey, issuePersonalKey, readBodyText } from './personal_key';
import { errorForLog } from './remote_values';

const securityOptions = { lookup: async () => [{ address: '203.0.113.10' }] };
const endpoint = new URL('https://agent-stream.example.com/ide');

const body = {
  key: 'assec_8fJk2LmN0pQrStUvWxYz',
  key_id: 'askey_01HZX3Y4Z5',
  header: 'X-Agent-Stream-Key',
  identity: 'dana@example.com',
  expires_at: '2027-03-01T00:00:00Z',
  projects: [{ id: '7d0c5a52-3b8e-4d7a-9f1e-2c6b8a4e1f01', name: 'Payments' }],
  project_required: true,
};

interface Captured {
  url?: string;
  init?: RequestInit;
}

async function withFetch(
  respond: Response | (() => Promise<Response>),
  run: (captured: Captured) => Promise<void>,
): Promise<void> {
  const originalFetch = globalThis.fetch;
  const captured: Captured = {};
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    captured.url = String(input);
    captured.init = init;
    return typeof respond === 'function' ? respond() : respond;
  }) as typeof fetch;
  try {
    await run(captured);
  } finally {
    globalThis.fetch = originalFetch;
  }
}

function json(status: number, payload: unknown): Response {
  return new Response(JSON.stringify(payload), { status, headers: { 'Content-Type': 'application/json' } });
}

function stalledBody(onCancel: () => void): ReadableStream<Uint8Array> {
  return new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(new TextEncoder().encode('{"key":'));
    },
    cancel() {
      onCancel();
    },
  });
}

test('issuePersonalKey posts the bearer token to the bootstrap path and returns the key', async () => {
  await withFetch(json(200, body), async (captured) => {
    const before = Date.now();
    const key = await issuePersonalKey(endpoint, '/v1/personal-key', 'entra-token', securityOptions);
    const issuedAt = Date.parse(key.issued_at);
    assert.ok(issuedAt >= before && issuedAt <= Date.now());
    assert.deepEqual(key, parseIssuedKey(body, new Date(issuedAt)));
    assert.equal(key.projects?.[0].id, '7d0c5a52-3b8e-4d7a-9f1e-2c6b8a4e1f01');
    assert.equal(key.project_required, true);
    assert.equal(captured.url, 'https://agent-stream.example.com/ide/v1/personal-key');
    assert.equal(captured.init?.method, 'POST');
    assert.equal(captured.init?.redirect, 'manual');
    assert.equal(captured.init?.body, '{}');
    const headers = captured.init?.headers as Record<string, string>;
    assert.equal(headers.Authorization, 'Bearer entra-token');
    assert.equal(headers['Content-Type'], 'application/json');
  });
});

test('issuePersonalKey reports the server error message with its status', async () => {
  const refusal = json(403, {
    error: { message: 'You are not permitted to use this IDE Surface.', type: 'forbidden', code: 'sign_in_refused' },
  });
  await withFetch(refusal, async () => {
    await assert.rejects(
      issuePersonalKey(endpoint, '/v1/personal-key', 'entra-token', securityOptions),
      (error: unknown) =>
        error instanceof PersonalKeyError &&
        error.status === 403 &&
        error.message === 'You are not permitted to use this IDE Surface.',
    );
  });
});

test('issuePersonalKey strips control characters and link brackets from the server message', async () => {
  const refusal = json(401, {
    error: { message: 'Sign-in failed.\n[Fix it](command:workbench.action.terminal.new)', type: 'unauthorized', code: 'x' },
  });
  await withFetch(refusal, async () => {
    await assert.rejects(
      issuePersonalKey(endpoint, '/v1/personal-key', 'entra-token', securityOptions),
      (error: unknown) =>
        error instanceof PersonalKeyError &&
        error.status === 401 &&
        error.message === 'Sign-in failed. Fix it(command:workbench.action.terminal.new)',
    );
  });
});

test('issuePersonalKey falls back to the status when the error body is not JSON', async () => {
  await withFetch(new Response('upstream down', { status: 503 }), async () => {
    await assert.rejects(
      issuePersonalKey(endpoint, '/v1/personal-key', 'entra-token', securityOptions),
      (error: unknown) =>
        error instanceof PersonalKeyError &&
        error.status === 503 &&
        error.message === 'Agent Stream refused to issue a personal key (HTTP 503).',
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

test('issuePersonalKey refuses a response body over 1 MiB', async () => {
  const huge = new Response(`{"padding":"${'a'.repeat(1024 * 1024)}"}`, { status: 200 });
  await withFetch(huge, async () => {
    await assert.rejects(issuePersonalKey(endpoint, '/v1/personal-key', 't', securityOptions), /larger than 1 MiB/);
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

test('readBodyText returns a body within the limit', async () => {
  assert.equal(await readBodyText(new Response('{"ok":true}'), Date.now() + 1000), '{"ok":true}');
  assert.equal(await readBodyText(new Response(null, { status: 204 }), Date.now() + 1000), '');
});

test('readBodyText gives up at the deadline and cancels the body stream', async () => {
  let cancelled = false;
  const response = new Response(stalledBody(() => (cancelled = true)));
  await assert.rejects(readBodyText(response, Date.now() + 50), /did not finish its response in time/);
  assert.equal(cancelled, true);
});

test('readBodyText refuses more than 1 MiB and cancels the body stream', async () => {
  let cancelled = false;
  const chunk = new Uint8Array(512 * 1024);
  const stream = new ReadableStream<Uint8Array>({
    pull(controller) {
      controller.enqueue(chunk);
    },
    cancel() {
      cancelled = true;
    },
  });
  await assert.rejects(readBodyText(new Response(stream), Date.now() + 5000), /larger than 1 MiB/);
  assert.equal(cancelled, true);
});

test('checkPersonalKey sends the key in its header to the personal key path and returns the current projects', async () => {
  const key = parseIssuedKey(body);
  const status = { identity: 'dana@example.com', projects: [{ id: 'b3f1c2d4', name: 'Search' }], project_required: false };
  await withFetch(json(200, status), async (captured) => {
    assert.deepEqual(await checkPersonalKey(endpoint, '/v1/personal-key', key, securityOptions), {
      projects: [{ id: 'b3f1c2d4', name: 'Search' }],
      project_required: false,
    });
    assert.equal(captured.url, 'https://agent-stream.example.com/ide/v1/personal-key');
    assert.equal(captured.init?.method, 'GET');
    assert.equal(captured.init?.redirect, 'manual');
    const headers = captured.init?.headers as Record<string, string>;
    assert.equal(headers['X-Agent-Stream-Key'], 'assec_8fJk2LmN0pQrStUvWxYz');
    assert.equal(headers.Authorization, undefined);
  });
});

test('checkPersonalKey reads 401 as a key that is no longer accepted', async () => {
  const key = parseIssuedKey(body);
  await withFetch(json(401, { error: { code: 'key_not_accepted' } }), async () => {
    assert.equal(await checkPersonalKey(endpoint, '/v1/personal-key', key, securityOptions), undefined);
  });
});

test('checkPersonalKey passes on a 403 with its message and fails on any other answer', async () => {
  const key = parseIssuedKey(body);
  await withFetch(json(403, { error: { message: 'Your access is disabled [here](command:x)' } }), async () => {
    await assert.rejects(
      checkPersonalKey(endpoint, '/v1/personal-key', key, securityOptions),
      (error: unknown) =>
        error instanceof PersonalKeyError && error.status === 403 && error.message === 'Your access is disabled here(command:x)',
    );
  });
  for (const status of [404, 429, 500, 503]) {
    await withFetch(json(status, {}), async () => {
      await assert.rejects(
        checkPersonalKey(endpoint, '/v1/personal-key', key, securityOptions),
        (error: unknown) => !(error instanceof PersonalKeyError) && error instanceof Error && error.message.includes(`HTTP ${status}`),
      );
    });
  }
  await withFetch(new Response('', { status: 302, headers: { Location: 'https://evil.example.com' } }), async () => {
    await assert.rejects(checkPersonalKey(endpoint, '/v1/personal-key', key, securityOptions), /HTTP 302/);
  });
  await withFetch(new Response('not json', { status: 200 }), async () => {
    await assert.rejects(checkPersonalKey(endpoint, '/v1/personal-key', key, securityOptions), /not valid JSON/);
  });
});

test('checkPersonalKey throws on a network error and refuses to leave the endpoint', async () => {
  const key = parseIssuedKey(body);
  await withFetch(() => Promise.reject(new TypeError('fetch failed')), async () => {
    await assert.rejects(checkPersonalKey(endpoint, '/v1/personal-key', key, securityOptions), /fetch failed/);
  });
  await withFetch(json(200, {}), async (captured) => {
    await assert.rejects(
      checkPersonalKey(endpoint, 'https://evil.example.com/v1/personal-key', key, securityOptions),
      /absolute URL/,
    );
    await assert.rejects(
      checkPersonalKey(new URL('http://agent-stream.example.com/ide'), '/v1/personal-key', key, securityOptions),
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

test('a personal-key refusal shows the surface message and logs it only when the detailed log is on', async () => {
  const text = 'Refused for credential q9ZtW4vXk2LmP7sR';
  const key = parseIssuedKey(body);
  const refusals = [
    () => issuePersonalKey(endpoint, '/v1/personal-key', 'entra-token', securityOptions),
    () => checkPersonalKey(endpoint, '/v1/personal-key', key, securityOptions),
  ];
  for (const call of refusals) {
    await withFetch(json(403, { error: { message: text } }), async () => {
      await assert.rejects(call(), (error: unknown) => {
        assert.ok(error instanceof PersonalKeyError);
        // The person still sees the surface's own message.
        assert.equal(error.message, text);
        const quiet = errorForLog(error, false);
        assert.ok(!quiet.includes('q9ZtW4vXk2LmP7sR'), quiet);
        assert.match(quiet, /HTTP 403.*character\(s\) from the surface not logged/);
        assert.ok(errorForLog(error, true).includes(text));
        return true;
      });
    });
  }
  // Without a message from the surface, the summary is both what is shown and what is logged.
  await withFetch(new Response('upstream down', { status: 503 }), async () => {
    await assert.rejects(issuePersonalKey(endpoint, '/v1/personal-key', 'entra-token', securityOptions), (error: unknown) => {
      assert.ok(error instanceof PersonalKeyError);
      assert.equal(errorForLog(error, false), 'Agent Stream refused to issue a personal key (HTTP 503).');
      return true;
    });
  });
});
