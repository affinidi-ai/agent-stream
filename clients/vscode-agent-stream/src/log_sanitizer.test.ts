import test from 'node:test';
import assert from 'node:assert/strict';

import { sanitizeLogMessage } from './log_sanitizer';

const jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.signature';

test('sanitizeLogMessage redacts bearer tokens and authorization headers', () => {
  const sanitized = sanitizeLogMessage(
    `Authorization: Bearer ${jwt} X-Agent-Stream-Upstream-Authorization=${jwt}`,
  );
  assert.equal(sanitized.includes(jwt), false);
  assert.match(sanitized, /Authorization: \[redacted\]/);
  assert.match(sanitized, /X-Agent-Stream-Upstream-Authorization: \[redacted\]/);
  assert.equal(sanitizeLogMessage('Bearer opaque-secret-token').includes('opaque-secret-token'), false);
});

test('sanitizeLogMessage redacts a personal key header line', () => {
  const sanitized = sanitizeLogMessage('ANTHROPIC_CUSTOM_HEADERS=X-Agent-Stream-Key: assec_live_secret');
  assert.equal(sanitized.includes('assec_live_secret'), false);
  assert.match(sanitized, /X-Agent-Stream-Key: \[redacted\]/);
});

test('sanitizeLogMessage redacts a bare personal key under any header name', () => {
  const sanitized = sanitizeLogMessage(
    'X-Team-Gateway-Key: assec_8fJk2Lm-N0_pQr rejected; {"key":"assec_Zz9_y-8"} key id askey_01HZX3Y4Z5',
  );
  assert.equal(
    sanitized,
    'X-Team-Gateway-Key: [redacted] rejected; {"key":"[redacted]"} key id askey_01HZX3Y4Z5',
  );
  assert.equal(sanitizeLogMessage('no key here: assessment_done'), 'no key here: assessment_done');
});

test('sanitizeLogMessage leaves scheme words in ordinary text alone', () => {
  // Lines the extension writes itself, and ordinary text around a scheme word.
  for (const line of [
    'Upstream slot "oauth:graph-copilot" publishes no scopes; no upstream token is obtained.',
    'Entra token acquired.',
    'Entra token acquisition took 120ms.',
    'Token refresh failed',
    'Sign-in: bearer token is not a JWT (1 segments).',
    'Basic setup failed',
  ]) {
    assert.equal(sanitizeLogMessage(line), line);
  }
});

test('sanitizeLogMessage still redacts a credential after a scheme word', () => {
  // Made-up values, built here so that no credential-shaped string is written in the source.
  const opaque = 'abc123'.repeat(3);
  const basic = Buffer.from('user:pass').toString('base64');
  const hex = '9944b091'.repeat(5);
  for (const [line, secret] of [
    [`Bearer ${opaque}`, opaque],
    [`bearer ${opaque}`, opaque],
    [`Bearer%20${opaque}`, opaque],
    [`Basic ${basic}`, basic],
    [`Token ${hex}`, hex],
    [`token ${hex} rejected`, hex],
    [`Token+${hex}`, hex],
    [`Authorization: Token ${opaque}`, opaque],
    [`Authorization: token ${opaque}`, opaque],
  ]) {
    assert.equal(sanitizeLogMessage(line).includes(secret), false, line);
  }
});

test('sanitizeLogMessage neutralizes CR, LF, and control characters', () => {
  const sanitized = sanitizeLogMessage('first\r\nFORGED: second\u0000third');
  assert.equal(sanitized.includes('\r'), false);
  assert.equal(sanitized.includes('\n'), false);
  assert.equal(sanitized, 'first\\r\\nFORGED: second\\u0000third');
});

test('sanitizeLogMessage redacts sensitive URL credentials and query parameters', () => {
  const sanitized = sanitizeLogMessage(
    // Made-up credentials, assembled here so that no credential-shaped URL is written in the source.
    `GET https://${['user', 'secret'].join(':')}@example.com/path?access_token=abc&id_token=def&client_secret=ghi&api_key=jkl&ok=1`,
  );
  assert.equal(sanitized.includes('user:secret'), false);
  assert.equal(sanitized.includes('abc'), false);
  assert.equal(sanitized.includes('def'), false);
  assert.equal(sanitized.includes('ghi'), false);
  assert.equal(sanitized.includes('jkl'), false);
  assert.match(sanitized, /ok=1/);
});

test('sanitizeLogMessage redacts common secret headers and structured fields', () => {
  const sanitized = sanitizeLogMessage(
    'Proxy-Authorization: Basic dXNlcjpwYXNz\n' +
      'X-Api-Key: sk-test-123\n' +
      'Cookie: session=abc; other=def\n' +
      '{"client_secret":"json-secret","password":"pw","token":"opaque"} apiKey=plain-secret',
  );
  assert.equal(sanitized.includes('dXNlcjpwYXNz'), false);
  assert.equal(sanitized.includes('sk-test-123'), false);
  assert.equal(sanitized.includes('session=abc'), false);
  assert.equal(sanitized.includes('json-secret'), false);
  assert.equal(sanitized.includes('plain-secret'), false);
  assert.match(sanitized, /Proxy-Authorization: \[redacted\]/);
  assert.match(sanitized, /X-Api-Key: \[redacted\]/);
  assert.match(sanitized, /"client_secret": "\[redacted\]"/);
});
