import test from 'node:test';
import assert from 'node:assert/strict';

import { readBodyStart, readBodyText } from './bounded_body';
import { sanitizeLogMessage } from './log_sanitizer';
import {
  SurfaceTextError,
  byAllowedService,
  checkedToolCalls,
  errorForLog,
  messageForLog,
  normaliseBootstrap,
  remoteIdentifier,
  remoteScopes,
  scopePrefixes,
  surfaceJson,
  toolArguments,
  withheld,
} from './remote_values';
import { validateEndpointBase } from './security';
import { resolveToolCallId } from './tool_call_id';
import { chatRequestBody } from './request_body';

const noDns = { lookup: async () => { throw new Error('no name lookup in this test'); } };
const refused = /Unsafe Agent Stream endpoint/;

test('an IPv6 address that stands for an IPv4 one is checked as that IPv4 address', async () => {
  for (const url of [
    'https://[::ffff:169.254.169.254]/', 'https://[::ffff:a9fe:a9fe]/', 'https://[::ffff:127.0.0.1]/ide', 'https://[::ffff:10.0.0.5]/',
    'https://[0:0:0:0:0:ffff:7f00:1]/', 'https://[::127.0.0.1]/', 'https://[64:ff9b::7f00:1]/', 'https://[64:ff9b::a9fe:a9fe]/', 'https://[2002:7f00:1::]/',
  ]) {
    await assert.rejects(validateEndpointBase(url, noDns), refused, url);
  }
  // Cloud metadata stays refused with local development switched on, in every form.
  for (const url of ['http://[::ffff:169.254.169.254]/', 'http://[::ffff:100.100.100.200]/', 'http://168.63.129.16/', 'http://[64:ff9b::a9fe:a9fe]/']) {
    await assert.rejects(validateEndpointBase(url, { ...noDns, allowLocalDevelopment: true }), refused, url);
  }
  // The same forms as a name-lookup answer.
  for (const address of ['::ffff:7f00:1', '0:0:0:0:0:ffff:a9fe:a9fe', '64:ff9b::a9fe:a9fe', '::ffff:127.0.0.1', 'fe80::1%eth0', 'not-an-address']) {
    await assert.rejects(validateEndpointBase('https://surface.example/', { lookup: async () => [{ address }] }), refused, address);
  }
});

test('shared, benchmarking, multicast and reserved address space is not a public surface', async () => {
  for (const url of ['https://100.64.0.1/', 'https://192.0.0.8/', 'https://198.18.0.1/', 'https://224.0.0.1/', 'https://240.0.0.1/', 'https://255.255.255.255/', 'https://[fec0::1]/', 'https://[ff02::1]/']) {
    await assert.rejects(validateEndpointBase(url, noDns), refused, url);
  }
  for (const url of ['https://93.184.216.34/ide', 'https://[2606:2800:220:1:248:1893:25c8:1946]/', 'https://203.0.113.9/']) {
    assert.ok(await validateEndpointBase(url, noDns), url);
  }
});

test('scopes a surface publishes are text only, bounded, and never a sign-in modifier', () => {
  assert.deepEqual(
    remoteScopes(['api://app/access_as_user', ' https://graph.microsoft.com/.default ', 'VSCODE_TENANT:attacker', ' vscode_client_id:attacker', 'VSCODE_ANYTHING:x', 5, null, { toString: 1 }, '', 'two words', 'x'.repeat(301)]),
    ['api://app/access_as_user', 'https://graph.microsoft.com/.default'],
  );
  for (const value of [undefined, null, 'api://app/x', 7, {}, { length: 1, 0: 'api://app/x' }]) {
    assert.deepEqual(remoteScopes(value), []);
  }
  assert.equal(remoteIdentifier(' 11111111-2222-3333-4444-555555555555 '), '11111111-2222-3333-4444-555555555555');
  assert.equal(remoteIdentifier('contoso.onmicrosoft.com'), 'contoso.onmicrosoft.com');
  for (const value of [5, null, undefined, {}, '', 'a b', 'tenant VSCODE_CLIENT_ID:x', 'a:b', 'x'.repeat(201)]) {
    assert.equal(remoteIdentifier(value), undefined);
  }
});

test('a tool call id is always text', () => {
  assert.equal(resolveToolCallId('call_1'), 'call_1');
  for (const value of [undefined, null, '', 0, 7, {}, [], { toString: 1 }, true]) {
    assert.match(resolveToolCallId(value), /^call_[0-9a-f-]{36}$/);
  }
});

test('the log redaction covers the common ways a credential is written', () => {
  const S = 'S3cretValue9Zq7Xw2Lm4';
  for (const line of [
    `grant_type=x&access_token=${S}&scope=y`, `{"accessToken":"${S}"}`, `{"refreshToken":"${S}"}`, `clientSecret=${S}`, `client_assertion=${S}`,
    `Authorization: Token ${S}`, `Authorization: Bearer ${S}`, `Bearer%20${S}`, `sig=${S}`, `signature: ${S}`,
    `{"error":{"body":"{\\"access_token\\":\\"${S}\\"}"}}`, `https://login.example/cb#access_token=${S}&state=1`,
    `https://surface.example/x?access_token=${S}`, `https://u:${S}@surface.example/x`, `password%3D${S}`, `X-Api-Key: ${S}`,
  ]) {
    assert.equal(sanitizeLogMessage(line).includes(S), false, line);
  }
  // Ordinary text is left as it is.
  assert.equal(sanitizeLogMessage('Discovery returned 3 model(s); max_tokens=4096, tokens used 12'), 'Discovery returned 3 model(s); max_tokens=4096, tokens used 12');
});

test('a very long or crafted message cannot make the redaction slow, and is cut before it is examined', () => {
  const started = Date.now();
  for (const text of ['eyJ-'.repeat(1_000_000), 'eyJ'.repeat(1_000_000), `Authorization:${' '.repeat(2_000_000)}x`, `token=${'a'.repeat(3_000_000)}`, `https://a/?${'&'.repeat(2_000_000)}`]) {
    const out = sanitizeLogMessage(text);
    assert.ok(out.length < 9000, 'cut to a bounded length');
    assert.match(out, /more characters not logged\]$/);
  }
  assert.ok(Date.now() - started < 2000, 'quick');
});

test('a surface gets a token only for a service on the allowed list', () => {
  const published = remoteScopes(['api://agent-stream-app/access_as_user', 'https://graph.microsoft.com/Mail.ReadWrite', 'https://management.azure.com/.default', 'https://vault.azure.net/.default', 'offline_access']);
  // By default: an application's own identifier, nothing else.
  assert.deepEqual(byAllowedService(published, scopePrefixes(undefined)), {
    allowed: ['api://agent-stream-app/access_as_user'],
    refused: ['https://graph.microsoft.com/Mail.ReadWrite', 'https://management.azure.com/.default', 'https://vault.azure.net/.default', 'offline_access'],
  });
  // A service the person listed is allowed too, and only that one.
  assert.deepEqual(byAllowedService(published, scopePrefixes(['api://', 'https://graph.microsoft.com/'])).allowed, ['api://agent-stream-app/access_as_user', 'https://graph.microsoft.com/Mail.ReadWrite']);
  // Limited to one application.
  assert.deepEqual(byAllowedService(['api://agent-stream-app/x', 'api://another-app/x'], scopePrefixes(['API://Agent-Stream-App/'])).allowed, ['api://agent-stream-app/x']);
  // A look-alike host is not the listed host.
  assert.deepEqual(byAllowedService(['https://graph.microsoft.com.example/x', 'https://graph.microsoft.comx/y'], scopePrefixes(['https://graph.microsoft.com/'])).allowed, []);
});

test('a prefix in the setting must name a whole host or application; anything looser is ignored', () => {
  assert.deepEqual(scopePrefixes(['api://', ' HTTPS://Graph.Microsoft.com/ ', 'api://app-1/']), ['api://', 'https://graph.microsoft.com/', 'api://app-1/']);
  for (const loose of ['', 'h', 'https://', 'https://graph.microsoft.com', 'https://graph', 'http://graph.microsoft.com/', 'api:', 'api://app', '*', 5, null, {}]) {
    assert.deepEqual(scopePrefixes([loose]), [], JSON.stringify(loose));
  }
  // A setting that is not a list falls back to the default, never to "everything".
  for (const odd of [undefined, null, 'api://', {}, 7]) {
    assert.deepEqual(scopePrefixes(odd), ['api://']);
  }
  assert.deepEqual(scopePrefixes([]), []); // an empty list means: no token for anything a surface publishes
});

test('a published scope list is used whole or not at all', () => {
  // A scope after the twentieth is still requested: a sign-in with part of the list leaves out scopes the surface needs.
  const thirty = Array.from({ length: 30 }, (_v, i) => `api://app/s${i}`);
  assert.deepEqual(remoteScopes(thirty), thirty);
  const auth = { provider: 'entra', tenant_id: 'tenant-1', client_id: 'client-1', scopes: [...thirty, 'api://app/personal_key.issue'] };
  assert.deepEqual(normaliseBootstrap({ auth })?.auth.scopes.at(-1), 'api://app/personal_key.issue');
  const hundred = Array.from({ length: 100 }, (_v, i) => `api://app/s${i}`);
  assert.deepEqual(remoteScopes(hundred), hundred);
  // A longer list gives no scope, rather than its first part.
  assert.deepEqual(remoteScopes([...hundred, 'api://app/personal_key.issue']), []);
  // Values that are dropped do not count toward the bound.
  assert.deepEqual(remoteScopes([...hundred, 'VSCODE_TENANT:x', 7, '']), hundred);
});

test('tool arguments that are not a JSON object give no input, never an empty one', () => {
  assert.deepEqual(toolArguments('{"path":"src/a.ts","line":3}'), { path: 'src/a.ts', line: 3 });
  // No arguments at all is a call with an empty input.
  for (const none of [undefined, '', '  ']) {
    assert.deepEqual(toolArguments(none), {}, String(none));
  }
  for (const bad of ['{"path":', 'not json', '[1,2]', '"text"', '7', 'null', 'true', null, 7, { path: 'x' }, ['x']]) {
    assert.equal(toolArguments(bad), undefined, JSON.stringify(bad));
  }
});

test('an answer with a malformed tool call hands no tool call to the editor', () => {
  const good = { id: 'call_1', name: 'read_file', args: '{"path":"a.ts"}' };
  assert.deepEqual(checkedToolCalls([good, { id: 'call_2', name: 'list', args: '' }, { id: 'x', name: '', args: 'junk' }]), [
    { callId: 'call_1', name: 'read_file', input: { path: 'a.ts' } },
    { callId: 'call_2', name: 'list', input: {} },
  ]);
  for (const args of ['{"path":', '[]', 7]) {
    assert.throws(
      () => checkedToolCalls([good, { id: 'call_2', name: 'run_in_terminal', args }]),
      (error: unknown) =>
        error instanceof SurfaceTextError &&
        error.surfaceText === 'run_in_terminal' &&
        /not a JSON object, so no tool was called/.test(error.message),
      JSON.stringify(args),
    );
  }
});

test('text from the surface reaches the log only when the detailed log is on', () => {
  const body = '{"error":"upstream said no","echo":{"authorization":"Bearer abc.def.ghi","note":"pw is hunter2"}}';
  const error = new SurfaceTextError('Agent Stream request failed (HTTP 502)', body);
  // The person still sees the whole message in the chat.
  assert.equal(error.message, `Agent Stream request failed (HTTP 502): ${body}`);
  assert.ok(error instanceof Error);

  const quiet = errorForLog(error, false);
  assert.equal(quiet, `Agent Stream request failed (HTTP 502) (${body.length} character(s) from the surface not logged; switch on "agentStream.diagnostics.detailedLog" to log them)`);
  for (const piece of ['Bearer', 'abc.def.ghi', 'hunter2', 'upstream said no']) {
    assert.ok(!quiet.includes(piece), piece);
  }
  assert.ok(errorForLog(error, true).includes(body));
  assert.equal(withheld(''), '0 character(s) from the surface not logged; switch on "agentStream.diagnostics.detailedLog" to log them');

  // With no text there is nothing to hold back; other errors are logged as before.
  assert.equal(errorForLog(new SurfaceTextError('Discovery failed: 403 Forbidden', ''), false), 'Discovery failed: 403 Forbidden');
  assert.ok(errorForLog(new Error('connect ECONNREFUSED'), false).includes('connect ECONNREFUSED'));
  assert.equal(errorForLog('plain', false), 'plain');
  assert.equal(errorForLog(undefined, false), '');
});

test('a discovery document that is not JSON reaches the log only when the detailed log is on', () => {
  // The parser's message quotes the start of the text, and a proxy's answer can start with a credential.
  for (const text of ['opaqueCredential0123456789 and more', '{"note": opaqueCredential0123456789}', 'x'.repeat(5000)]) {
    let caught: unknown;
    assert.throws(() => {
      try {
        surfaceJson(text, 'The IDE Surface sent a document that is not JSON');
      } catch (error) {
        caught = error;
        throw error;
      }
    });
    for (const quiet of [errorForLog(caught, false), messageForLog(caught, false)]) {
      assert.ok(quiet.startsWith('The IDE Surface sent a document that is not JSON ('), quiet);
      assert.ok(!quiet.includes('opaqueCre') && !quiet.includes('xxxxxx'), quiet);
    }
    // The person sees the parser's message, and so does the detailed log.
    assert.match((caught as Error).message, /^The IDE Surface sent a document that is not JSON: /);
    assert.equal(messageForLog(caught, true), (caught as Error).message);
  }
  assert.deepEqual(surfaceJson('{"data":[]}', 'unused'), { data: [] });
  // Other errors are logged by their message.
  assert.equal(messageForLog(new Error('the document is larger than the connector accepts'), false), 'the document is larger than the connector accepts');
  assert.equal(messageForLog('plain', false), 'plain');
});

test('a response body is counted as it arrives; reading stops at the limit', async () => {
  const piece = new Uint8Array(64 * 1024).fill(0x61);
  const endless = () => {
    const seen = { pulled: 0, cancelled: false };
    const body = new ReadableStream<Uint8Array>({
      pull(controller) { seen.pulled += 1; controller.enqueue(piece); },
      cancel() { seen.cancelled = true; },
    }, { highWaterMark: 0 });
    return { seen, response: new Response(body) };
  };

  // A body with no end is refused after the limit, not held until memory runs out.
  const whole = endless();
  await assert.rejects(readBodyText(whole.response, 1024 * 1024, 'too large for this test'), /too large for this test/);
  assert.ok(whole.seen.pulled <= 18, `pieces read: ${whole.seen.pulled}`);
  assert.equal(whole.seen.cancelled, true);

  // The start of an error body: the first bytes only, and the transfer is ended.
  const start = endless();
  assert.equal(await readBodyStart(start.response, 100), 'a'.repeat(100));
  assert.ok(start.seen.pulled <= 2);
  assert.equal(start.seen.cancelled, true);

  // An ordinary body comes back whole, including a character that falls across two pieces.
  const euro = new TextEncoder().encode('price: \u20ac5');
  const split = new Response(new ReadableStream<Uint8Array>({
    start(controller) { controller.enqueue(euro.subarray(0, 8)); controller.enqueue(euro.subarray(8)); controller.close(); },
  }));
  assert.equal(await readBodyText(split, 1024, 'too large'), 'price: \u20ac5');
  assert.equal(await readBodyText(new Response('{"ok":true}'), 1024, 'too large'), '{"ok":true}');
  assert.equal(await readBodyText(new Response('x'.repeat(1024)), 1024, 'too large'), 'x'.repeat(1024)); // exactly at the limit
  await assert.rejects(readBodyText(new Response('x'.repeat(1025)), 1024, 'too large'), /too large/);
  assert.equal(await readBodyText(new Response(null, { status: 204 }), 1024, 'too large'), '');
});

test('a web address that cannot be read as one is logged without its user part and query', () => {
  // A made-up sign-in, joined here so that no address with a name and a secret is written out in this file.
  const signIn = ['deploy', 's3cr3t-pass'].join(':');
  for (const [written, logged] of [
    [`https://${signIn}@gateway.example:99999/ide`, 'https://[redacted]@gateway.example:99999/ide'],
    ['https://gateway.example:99999/cb?code=AUTHCODE123&state=x', 'https://gateway.example:99999/cb?[redacted]'],
    ['https://first.last@corp.example:TOKENVALUE@gateway.example:99999/a/b#frag=TOKEN2', 'https://[redacted]@gateway.example:99999/a/b?[redacted]'],
    ['http://[::1/v1/models?sig=SIGVALUE', 'http://[::1/v1/models?[redacted]'],
  ] as const) {
    assert.throws(() => new URL(written)); // the case under test: not readable as an address
    const line = sanitizeLogMessage(`Discovery unreachable at ${written} (fetch failed)`);
    assert.equal(line, `Discovery unreachable at ${logged} (fetch failed)`);
    for (const secret of ['s3cr3t-pass', 'AUTHCODE123', 'TOKENVALUE', 'TOKEN2', 'SIGVALUE']) {
      assert.ok(!line.includes(secret), secret);
    }
  }
  // An address that can be read is handled as before.
  assert.equal(sanitizeLogMessage('GET https://gateway.example/ide?page=2'), 'GET https://gateway.example/ide?page=2');
});

test('options from the caller of the model cannot replace the model, the messages or the stream', () => {
  const messages = [{ role: 'user', content: 'hello' }];
  const options = JSON.parse(
    '{"temperature":0.2,"max_tokens":64,"model":"other-model","messages":[],"stream":false,' +
      '"tools":[],"tool_choice":"none","_capturingTokenCorrelationId":"x","__proto__":{"polluted":true}}',
  ) as Record<string, unknown>;
  const body = chatRequestBody(options, 'resolved-model', messages);
  assert.equal(body.model, 'resolved-model');
  assert.equal(body.messages, messages);
  assert.equal(body.stream, true);
  assert.equal(body.temperature, 0.2, 'a real sampling option still passes through');
  assert.equal(body.max_tokens, 64);
  for (const dropped of ['tools', 'tool_choice', '_capturingTokenCorrelationId']) {
    assert.equal(Object.prototype.hasOwnProperty.call(body, dropped), false, dropped);
  }
  assert.equal(({} as Record<string, unknown>).polluted, undefined, 'no prototype pollution');
  assert.equal(Object.getPrototypeOf(body), Object.prototype);
});
