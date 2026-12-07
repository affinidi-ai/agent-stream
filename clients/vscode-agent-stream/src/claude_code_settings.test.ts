import test from 'node:test';
import assert from 'node:assert/strict';

import {
  PROJECT_HEADER,
  baseUrlFromSettings,
  chooseProject,
  customHeaderValue,
  displayable,
  hasExpired,
  localEnv,
  mergeCustomHeaders,
  mergeLocalSettings,
  needsRenewal,
  parseCachedKey,
  parseIssuedKey,
  parseKeyStatus,
  parseSettingsText,
  projectFromSettings,
  resolveProject,
  sameBaseUrl,
} from './claude_code_settings';

const HOUR = 60 * 60 * 1000;
const DAY = 24 * HOUR;
const NOW = Date.parse('2026-12-01T00:00:00Z');
const ISSUED_AT = new Date('2026-11-30T12:00:00.000Z');

const PAYMENTS = { id: '7d0c5a52-3b8e-4d7a-9f1e-2c6b8a4e1f01', name: 'Payments' };
const SEARCH = { id: 'b3f1c2d4-5e6f-4a7b-8c9d-0e1f2a3b4c5d', name: 'Search' };
const PAYMENTS_EU = { id: 'c0ffee00-1111-4222-8333-444455556666', name: 'payments' };

const issued = {
  key: 'assec_8fJk2LmN0pQrStUvWxYz',
  key_id: 'askey_01HZX3Y4Z5',
  header: 'X-Agent-Stream-Key',
  identity: 'dana@example.com',
  expires_at: '2027-03-01T00:00:00Z',
  projects: [PAYMENTS, SEARCH],
  project_required: true,
};

const cached = {
  ...issued,
  issued_at: ISSUED_AT.toISOString(),
};

test('parseIssuedKey accepts the response, stamps the issue time and keeps valid projects', () => {
  const key = parseIssuedKey(
    {
      ...issued,
      projects: [
        PAYMENTS,
        { id: SEARCH.id, name: '  Search  ' },
        { id: 'a1b2c3d4-0000-4000-8000-000000000001', name: '   ' },
        { id: 'has space', name: 'Bad id' },
        { id: 'x'.repeat(257), name: 'Too long' },
        { id: 42, name: 'Not text' },
        { id: 'a1b2c3d4-0000-4000-8000-000000000002' },
        'legacy-name',
      ],
    },
    ISSUED_AT,
  );
  assert.deepEqual(key, {
    ...cached,
    projects: [
      PAYMENTS,
      SEARCH,
      { id: 'a1b2c3d4-0000-4000-8000-000000000001', name: 'a1b2c3d4-0000-4000-8000-000000000001' },
    ],
  });
});

test('parseIssuedKey keeps absent projects apart from an empty list', () => {
  const { projects: _projects, project_required: _required, ...withoutProjects } = issued;
  const absent = parseIssuedKey(withoutProjects, ISSUED_AT);
  assert.equal(absent.projects, null);
  assert.equal(absent.project_required, false);
  assert.equal(parseIssuedKey({ ...withoutProjects, projects: null }, ISSUED_AT).projects, null);
  assert.deepEqual(parseIssuedKey({ ...issued, projects: [] }, ISSUED_AT).projects, []);
  assert.equal(parseIssuedKey({ ...issued, project_required: 'yes' }, ISSUED_AT).project_required, false);
});

test('parseIssuedKey refuses keys and headers that could break a header line', () => {
  assert.throws(() => parseIssuedKey({ ...issued, key: 'assec_a\nX-Other: 1' }), /no usable key/);
  assert.throws(() => parseIssuedKey({ ...issued, key: '' }), /no usable key/);
  assert.throws(() => parseIssuedKey({ ...issued, header: 'X-Key: injected' }), /no valid request header/);
  assert.throws(() => parseIssuedKey({ ...issued, header: PROJECT_HEADER.toLowerCase() }), /as its header/);
  assert.throws(() => parseIssuedKey({ ...issued, expires_at: 'next week' }), /no valid expiry/);
  assert.throws(() => parseIssuedKey(['not', 'an', 'object']), /not a JSON object/);
});

test('parseIssuedKey refuses a key header that Claude Code sets itself', () => {
  for (const header of ['Authorization', 'x-api-key', 'X-API-KEY']) {
    assert.throws(
      () => parseIssuedKey({ ...issued, header }),
      (error: unknown) =>
        error instanceof Error &&
        error.message ===
          `This IDE Surface sends its key in ${header}, which Claude Code sets itself; ask your Agent Stream ` +
            'administrator to read keys from another header, such as X-Agent-Stream-Key.',
    );
  }
  assert.equal(parseIssuedKey({ ...issued, header: 'X-Api-Key-Team' }).header, 'X-Api-Key-Team');
});

test('parseCachedKey loads a cached record and refuses one without an issue time', () => {
  assert.deepEqual(parseCachedKey(JSON.parse(JSON.stringify(cached))), cached);
  assert.deepEqual(parseCachedKey({ ...cached, projects: null, project_required: false }).projects, null);
  const { issued_at: _issuedAt, ...legacy } = { ...cached, projects: ['payments', 'search'] };
  assert.throws(() => parseCachedKey(legacy), /no valid issue time/);
  assert.throws(() => parseCachedKey({ ...cached, issued_at: 'yesterday' }), /no valid issue time/);
});

test('needsRenewal reuses a 1-day key for 12 hours and a 30-day key until 7 days are left', () => {
  const oneDay = { issued_at: new Date(NOW).toISOString(), expires_at: new Date(NOW + DAY).toISOString() };
  assert.equal(needsRenewal(oneDay, NOW + 11 * HOUR), false);
  assert.equal(needsRenewal(oneDay, NOW + 12 * HOUR), true);
  assert.equal(needsRenewal(oneDay, NOW + 13 * HOUR), true);

  const thirtyDays = { issued_at: new Date(NOW).toISOString(), expires_at: new Date(NOW + 30 * DAY).toISOString() };
  assert.equal(needsRenewal(thirtyDays, NOW + 22 * DAY), false);
  assert.equal(needsRenewal(thirtyDays, NOW + 23 * DAY), true);
});

test('needsRenewal uses seven days without a readable issue time and renews unreadable or past expiries', () => {
  const expiresAt = new Date(NOW + 8 * DAY).toISOString();
  assert.equal(needsRenewal({ expires_at: expiresAt }, NOW), false);
  assert.equal(needsRenewal({ expires_at: expiresAt, issued_at: 'garbage' }, NOW), false);
  assert.equal(needsRenewal({ expires_at: new Date(NOW + 7 * DAY).toISOString() }, NOW), true);
  assert.equal(needsRenewal({ expires_at: '2027-01-01T00:00:00+02:00' }, NOW), false);
  assert.equal(needsRenewal({ expires_at: 'garbage' }, NOW), true);
  assert.equal(
    needsRenewal({ expires_at: new Date(NOW - HOUR).toISOString(), issued_at: new Date(NOW).toISOString() }, NOW),
    true,
  );
});

test('hasExpired compares against now and treats unreadable expiries as expired', () => {
  assert.equal(hasExpired(new Date(NOW + 1000).toISOString(), NOW), false);
  assert.equal(hasExpired(new Date(NOW - 1000).toISOString(), NOW), true);
  assert.equal(hasExpired('2026-13-45', NOW), true);
});

test('mergeCustomHeaders replaces key and project lines and keeps committed lines', () => {
  const committed = 'X-Team-Trace: on\nx-agent-stream-key: old\nX-AGENT-STREAM-PROJECT: legacy\r\n\nAnthropic-Beta: tools';
  assert.equal(
    mergeCustomHeaders(committed, undefined, 'X-Agent-Stream-Key', 'assec_new', PAYMENTS.id),
    `X-Team-Trace: on\nAnthropic-Beta: tools\nX-Agent-Stream-Key: assec_new\nX-Agent-Stream-Project: ${PAYMENTS.id}`,
  );
});

test('mergeCustomHeaders keeps the developer own local lines for headers the committed file does not set', () => {
  const committed = 'X-Team-Trace: on';
  const local =
    'X-Agent-Stream-Key: assec_old\nx-team-trace: off\nX-My-Debug: 1\nX-Agent-Stream-Project: old-project\nno colon here';
  assert.equal(
    mergeCustomHeaders(committed, local, 'X-Agent-Stream-Key', 'assec_new', SEARCH.id),
    `X-Team-Trace: on\nX-My-Debug: 1\nX-Agent-Stream-Key: assec_new\nX-Agent-Stream-Project: ${SEARCH.id}`,
  );
});

test('mergeCustomHeaders writes only the key line with no other headers and no project', () => {
  assert.equal(mergeCustomHeaders(undefined, undefined, 'X-Agent-Stream-Key', 'k'), 'X-Agent-Stream-Key: k');
  assert.equal(mergeCustomHeaders(42, 7, 'X-Agent-Stream-Key', 'k'), 'X-Agent-Stream-Key: k');
});

test('projectFromSettings and customHeaderValue read header lines case-insensitively', () => {
  const settings = {
    env: { ANTHROPIC_CUSTOM_HEADERS: `x-agent-stream-project:  ${SEARCH.id} \nX-Agent-Stream-Key: assec_k1` },
  };
  assert.equal(projectFromSettings(settings), SEARCH.id);
  assert.equal(customHeaderValue(settings, 'x-agent-stream-key'), 'assec_k1');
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

test('resolveProject matches an exact id first, then a single name ignoring case and whitespace', () => {
  assert.deepEqual(resolveProject(SEARCH.id, [PAYMENTS, SEARCH]), { kind: 'found', project: SEARCH });
  assert.deepEqual(resolveProject('  sEaRcH ', [PAYMENTS, SEARCH]), { kind: 'found', project: SEARCH });
  const cafe = { id: 'f00d0000-0000-4000-8000-000000000001', name: 'Café Ünits' };
  assert.deepEqual(resolveProject('café ünits', [cafe]), { kind: 'found', project: cafe });
  assert.deepEqual(resolveProject(PAYMENTS.id.toUpperCase(), [PAYMENTS]), { kind: 'missing' });
  assert.deepEqual(resolveProject('billing', [PAYMENTS, SEARCH]), { kind: 'missing' });
  assert.deepEqual(resolveProject('Payments', [PAYMENTS, PAYMENTS_EU]), { kind: 'ambiguous' });
  assert.deepEqual(resolveProject(PAYMENTS_EU.id, [PAYMENTS, PAYMENTS_EU]), { kind: 'found', project: PAYMENTS_EU });
});

test('chooseProject writes no project when the IDE Surface does not attribute projects', () => {
  assert.deepEqual(chooseProject([{ value: PAYMENTS.id, source: '.claude/settings.json' }], null, false), {
    choice: { kind: 'none' },
  });
  assert.deepEqual(chooseProject([], null, true), { choice: { kind: 'none' } });
});

test('chooseProject uses a declared or current project that is one of the developer projects', () => {
  assert.deepEqual(chooseProject([{ value: 'payments', source: '.claude/settings.json' }], [PAYMENTS, SEARCH], true), {
    choice: { kind: 'chosen', project: PAYMENTS },
  });
  assert.deepEqual(chooseProject([{ value: SEARCH.id, source: '.claude/settings.local.json' }], [PAYMENTS, SEARCH], false), {
    choice: { kind: 'chosen', project: SEARCH },
  });
});

test('chooseProject drops a project that is not the developer own, with a warning', () => {
  assert.deepEqual(chooseProject([{ value: 'Billing', source: '.claude/settings.json' }], [PAYMENTS], false), {
    choice: { kind: 'chosen', project: PAYMENTS },
    warning: '.claude/settings.json names project Billing, which is not one of your projects.',
  });
  assert.deepEqual(chooseProject([{ value: 'Billing', source: '.claude/settings.json' }], [PAYMENTS, SEARCH], false), {
    choice: { kind: 'ask', options: [PAYMENTS, SEARCH] },
    warning: '.claude/settings.json names project Billing, which is not one of your projects.',
  });
  assert.deepEqual(chooseProject([{ value: 'Payments', source: '.claude/settings.local.json' }], [PAYMENTS, PAYMENTS_EU], false), {
    choice: { kind: 'ask', options: [PAYMENTS, PAYMENTS_EU] },
    warning: '.claude/settings.local.json names project Payments, which names more than one of your projects; use its id.',
  });
  assert.deepEqual(chooseProject([{ value: '[x](command:evil)\u0007', source: '.claude/settings.json' }], [], false), {
    choice: { kind: 'none' },
    warning: '.claude/settings.json names project x(command:evil), which is not one of your projects.',
  });
});

test('chooseProject passes over a committed project that is not the developer own to the local one', () => {
  assert.deepEqual(
    chooseProject(
      [
        { value: 'Billing', source: '.claude/settings.json' },
        { value: SEARCH.id, source: '.claude/settings.local.json' },
      ],
      [PAYMENTS, SEARCH],
      false,
    ),
    {
      choice: { kind: 'chosen', project: SEARCH },
      warning: '.claude/settings.json names project Billing, which is not one of your projects.',
    },
  );
  assert.deepEqual(
    chooseProject(
      [
        { value: 'Billing', source: '.claude/settings.json' },
        { value: 'Payments', source: '.claude/settings.local.json' },
      ],
      [PAYMENTS, PAYMENTS_EU, SEARCH],
      false,
    ),
    {
      choice: { kind: 'ask', options: [PAYMENTS, PAYMENTS_EU, SEARCH] },
      warning:
        '.claude/settings.json names project Billing, which is not one of your projects. ' +
        '.claude/settings.local.json names project Payments, which names more than one of your projects; use its id.',
    },
  );
  assert.deepEqual(
    chooseProject(
      [
        { value: PAYMENTS.id, source: '.claude/settings.json' },
        { value: SEARCH.id, source: '.claude/settings.local.json' },
      ],
      [PAYMENTS, SEARCH],
      false,
    ),
    { choice: { kind: 'chosen', project: PAYMENTS } },
    'the committed project wins when it is one of theirs',
  );
});

test('chooseProject picks the only project, asks among several, and sends none with none', () => {
  assert.deepEqual(chooseProject([], [SEARCH], true), { choice: { kind: 'chosen', project: SEARCH } });
  assert.deepEqual(chooseProject([], [PAYMENTS, SEARCH], true), {
    choice: { kind: 'ask', options: [PAYMENTS, SEARCH] },
  });
  assert.deepEqual(chooseProject([], [], false), { choice: { kind: 'none' } });
});

test('parseKeyStatus reads the current projects and whether one is required', () => {
  assert.deepEqual(parseKeyStatus({ identity: 'dana@example.com', projects: [PAYMENTS], project_required: true }), {
    projects: [PAYMENTS],
    project_required: true,
  });
  assert.deepEqual(parseKeyStatus({ identity: 'dana@example.com' }), { projects: null, project_required: false });
  assert.deepEqual(parseKeyStatus({ projects: [{ id: 'bad\nid', name: 'x' }, SEARCH] }), {
    projects: [SEARCH],
    project_required: false,
  });
  assert.throws(() => parseKeyStatus([]), /not a JSON object/);
});

test('chooseProject fails when the IDE Surface requires a project and the developer has none', () => {
  assert.throws(
    () => chooseProject([{ value: 'Payments', source: '.claude/settings.json' }], [], true),
    (error: unknown) =>
      error instanceof Error &&
      error.message ===
        'You are in no Team on this IDE Surface, and it requires every request to name a project. ' +
          'Ask your Agent Stream administrator to add you to one.',
  );
});

test('displayable removes control characters and link brackets and caps the length', () => {
  assert.equal(displayable('Denied\r\n[Open](command:workbench.action.terminal.new)\u0000.'), 'Denied Open(command:workbench.action.terminal.new) .');
  assert.equal(displayable('a‮b\u009bc'), 'a b c');
  assert.equal(displayable('x'.repeat(600)).length, 500);
  assert.equal(displayable('é'.repeat(300), 256), 'é'.repeat(256));
  assert.equal(displayable('  plain  '), 'plain');
});

test('mergeLocalSettings keeps other keys and env vars and overrides the committed headers', () => {
  const local = {
    permissions: { allow: ['Bash(ls)'] },
    env: {
      FOO: 'bar',
      ANTHROPIC_BASE_URL: 'https://old.example.com',
      ANTHROPIC_CUSTOM_HEADERS: 'X-Agent-Stream-Key: assec_old\nX-My-Debug: 1',
    },
  };
  const committed = {
    env: {
      ANTHROPIC_BASE_URL: 'https://committed.example.com',
      ANTHROPIC_CUSTOM_HEADERS: 'X-Trace: 1\nX-Agent-Stream-Project: Payments',
    },
  };
  const merged = mergeLocalSettings(local, committed, {
    baseUrl: 'https://gw.example.com/ide',
    keyHeader: 'X-Agent-Stream-Key',
    key: 'assec_fresh',
    project: PAYMENTS.id,
  });
  assert.deepEqual(merged, {
    permissions: { allow: ['Bash(ls)'] },
    env: {
      FOO: 'bar',
      ANTHROPIC_BASE_URL: 'https://gw.example.com/ide',
      ANTHROPIC_CUSTOM_HEADERS: `X-Trace: 1\nX-My-Debug: 1\nX-Agent-Stream-Key: assec_fresh\nX-Agent-Stream-Project: ${PAYMENTS.id}`,
    },
  });
  assert.equal(local.env.ANTHROPIC_CUSTOM_HEADERS, 'X-Agent-Stream-Key: assec_old\nX-My-Debug: 1');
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

test('localEnv returns a copy of the env object and refuses any other env value', () => {
  const env = { FOO: 'bar' };
  const copy = localEnv({ env });
  assert.deepEqual(copy, { FOO: 'bar' });
  assert.notEqual(copy, env);
  assert.deepEqual(localEnv(undefined), {});
  assert.deepEqual(localEnv({ permissions: {} }), {});
  assert.throws(() => localEnv({ env: 'FOO=bar' }), /"env" entry .* is not a JSON object/);
  assert.throws(() => localEnv({ env: null }), /not a JSON object/);
});

test('parseSettingsText refuses invalid JSON and non-object documents', () => {
  assert.deepEqual(parseSettingsText('{"env":{}}', 'settings'), { env: {} });
  assert.throws(() => parseSettingsText('{', 'settings'), /not valid JSON/);
  assert.throws(() => parseSettingsText('[]', 'settings'), /JSON object/);
});

test('parseSettingsText keeps repository text in its error free of link brackets', () => {
  assert.throws(
    () => parseSettingsText('[x](command:evil) nonsense', 'settings'),
    (error: unknown) => error instanceof Error && /not valid JSON/.test(error.message) && !/[[\]]/.test(error.message),
  );
});
