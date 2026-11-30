import test from 'node:test';
import assert from 'node:assert/strict';

import {
  PROJECT_HEADER,
  baseUrlFromSettings,
  chooseProject,
  customHeaderValue,
  hasExpired,
  mergeCustomHeaders,
  mergeLocalSettings,
  needsRenewal,
  normalizeProjectName,
  parsePersonalKey,
  parseSettingsText,
  projectFromSettings,
  sameBaseUrl,
} from './claude_code_settings';

const DAY = 24 * 60 * 60 * 1000;
const NOW = Date.parse('2026-12-01T00:00:00Z');

const issued = {
  key: 'ask_live_abc123',
  key_id: 'key_1',
  header: 'X-Agent-Stream-Key',
  identity: 'dana@example.com',
  expires_at: '2027-03-01T00:00:00Z',
  projects: ['payments', 'search'],
};

test('parsePersonalKey accepts the gateway response and keeps valid projects', () => {
  const key = parsePersonalKey({ ...issued, projects: ['payments', 'bad\nname', 42, ' search '] });
  assert.deepEqual(key, { ...issued, projects: ['payments', 'search'] });
});

test('parsePersonalKey treats missing projects as none', () => {
  const { projects: _projects, ...withoutProjects } = issued;
  assert.deepEqual(parsePersonalKey(withoutProjects).projects, []);
});

test('parsePersonalKey refuses keys and headers that could break a header line', () => {
  assert.throws(() => parsePersonalKey({ ...issued, key: 'abc\nX-Other: 1' }), /no usable key/);
  assert.throws(() => parsePersonalKey({ ...issued, key: '' }), /no usable key/);
  assert.throws(() => parsePersonalKey({ ...issued, header: 'X-Key: injected' }), /no valid request header/);
  assert.throws(() => parsePersonalKey({ ...issued, header: PROJECT_HEADER.toLowerCase() }), /as its header/);
  assert.throws(() => parsePersonalKey({ ...issued, expires_at: 'next week' }), /no valid expiry/);
  assert.throws(() => parsePersonalKey(['not', 'an', 'object']), /not a JSON object/);
});

test('needsRenewal is false only when the key expires more than seven days from now', () => {
  assert.equal(needsRenewal(new Date(NOW + 8 * DAY).toISOString(), NOW), false);
  assert.equal(needsRenewal(new Date(NOW + 7 * DAY).toISOString(), NOW), true);
  assert.equal(needsRenewal(new Date(NOW + DAY).toISOString(), NOW), true);
  assert.equal(needsRenewal(new Date(NOW - DAY).toISOString(), NOW), true);
  assert.equal(needsRenewal('2027-01-01T00:00:00+02:00', NOW), false);
  assert.equal(needsRenewal('garbage', NOW), true);
});

test('hasExpired compares against now and treats unreadable expiries as expired', () => {
  assert.equal(hasExpired(new Date(NOW + 1000).toISOString(), NOW), false);
  assert.equal(hasExpired(new Date(NOW - 1000).toISOString(), NOW), true);
  assert.equal(hasExpired('2026-13-45', NOW), true);
});

test('mergeCustomHeaders replaces key and project lines and keeps committed lines', () => {
  const committed = 'X-Team-Trace: on\nx-agent-stream-key: old\nX-AGENT-STREAM-PROJECT: legacy\r\n\nAnthropic-Beta: tools';
  assert.equal(
    mergeCustomHeaders(committed, 'X-Agent-Stream-Key', 'new', 'payments'),
    'X-Team-Trace: on\nAnthropic-Beta: tools\nX-Agent-Stream-Key: new\nX-Agent-Stream-Project: payments',
  );
});

test('mergeCustomHeaders writes only the key line with no committed headers and no project', () => {
  assert.equal(mergeCustomHeaders(undefined, 'X-Agent-Stream-Key', 'k'), 'X-Agent-Stream-Key: k');
  assert.equal(mergeCustomHeaders(42, 'X-Agent-Stream-Key', 'k'), 'X-Agent-Stream-Key: k');
});

test('projectFromSettings and customHeaderValue read header lines case-insensitively', () => {
  const settings = { env: { ANTHROPIC_CUSTOM_HEADERS: 'x-agent-stream-project:  search \nX-Agent-Stream-Key: k1' } };
  assert.equal(projectFromSettings(settings), 'search');
  assert.equal(customHeaderValue(settings, 'x-agent-stream-key'), 'k1');
  assert.equal(projectFromSettings({ env: { ANTHROPIC_CUSTOM_HEADERS: 'X-Other: 1' } }), undefined);
  assert.equal(projectFromSettings({ env: { ANTHROPIC_CUSTOM_HEADERS: 'X-Agent-Stream-Project:' } }), undefined);
  assert.equal(projectFromSettings({ env: 'not an object' }), undefined);
  assert.equal(projectFromSettings(undefined), undefined);
});

test('baseUrlFromSettings and sameBaseUrl ignore trailing slashes', () => {
  assert.equal(baseUrlFromSettings({ env: { ANTHROPIC_BASE_URL: 'https://gw.example.com/ide/' } }), 'https://gw.example.com/ide/');
  assert.equal(baseUrlFromSettings({ env: { ANTHROPIC_BASE_URL: 7 } }), undefined);
  assert.equal(sameBaseUrl('https://gw.example.com/ide/', 'https://gw.example.com/ide'), true);
  assert.equal(sameBaseUrl('https://evil.example.com/ide', 'https://gw.example.com/ide'), false);
});

test('chooseProject prefers an explicit choice, then the committed project, then the only project', () => {
  assert.deepEqual(chooseProject('search', 'payments', ['payments', 'search']), {
    kind: 'chosen',
    project: 'search',
    listed: true,
  });
  assert.deepEqual(chooseProject(undefined, 'Payments', ['payments', 'search']), {
    kind: 'chosen',
    project: 'Payments',
    listed: true,
  });
  assert.deepEqual(chooseProject(undefined, undefined, ['payments']), { kind: 'chosen', project: 'payments', listed: true });
});

test('chooseProject asks with several projects and sends none with no projects', () => {
  assert.deepEqual(chooseProject(undefined, undefined, ['payments', 'search']), {
    kind: 'ask',
    options: ['payments', 'search'],
  });
  assert.deepEqual(chooseProject(undefined, undefined, []), { kind: 'none' });
});

test('chooseProject flags a project that is not one of the caller projects', () => {
  assert.deepEqual(chooseProject('billing', undefined, ['payments']), { kind: 'chosen', project: 'billing', listed: false });
  assert.deepEqual(chooseProject('billing', undefined, []), { kind: 'chosen', project: 'billing', listed: true });
});

test('chooseProject refuses project names the gateway cannot read', () => {
  assert.throws(() => chooseProject(undefined, 'café', ['payments']), /visible ASCII/);
  assert.throws(() => chooseProject('x'.repeat(257), undefined, []), /at most 256/);
  assert.equal(normalizeProjectName('  ops  '), 'ops');
  assert.equal(normalizeProjectName('   '), undefined);
});

test('mergeLocalSettings keeps other keys and env vars and overrides the committed headers', () => {
  const local = {
    permissions: { allow: ['Bash(ls)'] },
    env: { FOO: 'bar', ANTHROPIC_BASE_URL: 'https://old.example.com', ANTHROPIC_CUSTOM_HEADERS: 'X-Agent-Stream-Key: old' },
  };
  const committed = {
    env: {
      ANTHROPIC_BASE_URL: 'https://committed.example.com',
      ANTHROPIC_CUSTOM_HEADERS: 'X-Trace: 1\nX-Agent-Stream-Project: payments',
    },
  };
  const merged = mergeLocalSettings(local, committed, {
    baseUrl: 'https://gw.example.com/ide',
    keyHeader: 'X-Agent-Stream-Key',
    key: 'fresh',
    project: 'payments',
  });
  assert.deepEqual(merged, {
    permissions: { allow: ['Bash(ls)'] },
    env: {
      FOO: 'bar',
      ANTHROPIC_BASE_URL: 'https://gw.example.com/ide',
      ANTHROPIC_CUSTOM_HEADERS: 'X-Trace: 1\nX-Agent-Stream-Key: fresh\nX-Agent-Stream-Project: payments',
    },
  });
  assert.equal(local.env.ANTHROPIC_CUSTOM_HEADERS, 'X-Agent-Stream-Key: old');
});

test('mergeLocalSettings starts an empty document and refuses a non-object env', () => {
  assert.deepEqual(
    mergeLocalSettings(undefined, undefined, { baseUrl: 'https://gw.example.com', keyHeader: 'X-K', key: 'k' }),
    { env: { ANTHROPIC_BASE_URL: 'https://gw.example.com', ANTHROPIC_CUSTOM_HEADERS: 'X-K: k' } },
  );
  assert.throws(
    () => mergeLocalSettings({ env: ['x'] }, undefined, { baseUrl: 'https://gw.example.com', keyHeader: 'X-K', key: 'k' }),
    /not a JSON object/,
  );
});

test('parseSettingsText refuses invalid JSON and non-object documents', () => {
  assert.deepEqual(parseSettingsText('{"env":{}}', 'settings'), { env: {} });
  assert.throws(() => parseSettingsText('{', 'settings'), /not valid JSON/);
  assert.throws(() => parseSettingsText('[]', 'settings'), /JSON object/);
});
