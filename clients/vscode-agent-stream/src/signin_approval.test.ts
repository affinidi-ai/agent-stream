import test from 'node:test';
import assert from 'node:assert/strict';

import {
  ACCESS_POINT_SLOT,
  approvalKey,
  approvalMessage,
  bootstrapSignIn,
  isApproved,
  mergeEntraConfig,
  withoutSignInModifiers,
} from './signin_approval';

const AP = 'https://gateway.example.com/ide';
const noSettings = { scopes: [] };
const bootstrap = {
  accessPoint: AP,
  tenantId: '11111111-1111-1111-1111-111111111111',
  clientId: '22222222-2222-2222-2222-222222222222',
  scopes: ['api://agent-stream/access_as_user'],
};

test('identifiers a bootstrap supplies are carried for approval, not trusted as set', () => {
  const config = mergeEntraConfig(noSettings, bootstrap);
  assert.equal(config.tenantId, bootstrap.tenantId);
  assert.equal(config.clientId, bootstrap.clientId);
  assert.deepEqual(config.approval, {
    accessPoint: AP,
    slot: ACCESS_POINT_SLOT,
    target: { tenantId: bootstrap.tenantId, clientId: bootstrap.clientId, scopes: bootstrap.scopes },
  });
});

test('identifiers from the user settings need no approval and win over the bootstrap', () => {
  const settings = { tenantId: 'contoso.example', clientId: 'my-app', scopes: ['api://mine/.default'] };
  const config = mergeEntraConfig(settings, bootstrap);
  assert.equal(config.tenantId, 'contoso.example');
  assert.equal(config.clientId, 'my-app');
  assert.deepEqual(config.scopes, ['api://mine/.default']);
  assert.equal(config.approval, undefined);
  assert.equal(mergeEntraConfig(settings).approval, undefined);
});

test('only the fields the bootstrap fills in are put to the user', () => {
  const config = mergeEntraConfig({ tenantId: 'contoso.example', scopes: [] }, bootstrap);
  assert.equal(config.tenantId, 'contoso.example');
  assert.deepEqual(config.approval?.target, {
    tenantId: undefined,
    clientId: bootstrap.clientId,
    scopes: bootstrap.scopes,
  });
});

test('a bootstrap cannot steer the sign-in through VS Code scope modifiers', () => {
  const config = mergeEntraConfig(noSettings, {
    accessPoint: AP,
    scopes: ['VSCODE_TENANT:other-tenant.example', ' vscode_client_id:33333333', 'api://agent-stream/access_as_user'],
  });
  assert.deepEqual(config.scopes, ['api://agent-stream/access_as_user']);
  assert.deepEqual(withoutSignInModifiers(['VSCODE_TENANT:x', 'openid']), ['openid']);
});

test('a bootstrap that supplies nothing needs no approval', () => {
  assert.equal(mergeEntraConfig(noSettings, { accessPoint: AP }).approval, undefined);
  assert.equal(bootstrapSignIn(AP, ACCESS_POINT_SLOT, { scopes: [] }), undefined);
});

test('an approval holds only for the exact identifiers approved', () => {
  const request = mergeEntraConfig(noSettings, bootstrap).approval!;
  const approved = { ...request.target };
  assert.equal(isApproved(request, approved), true);
  assert.equal(isApproved(request, { ...approved, tenantId: approved.tenantId!.toUpperCase() }), true);
  assert.equal(isApproved(request, undefined), false);
  assert.equal(isApproved(request, { ...approved, tenantId: 'other-tenant.example' }), false);
  assert.equal(isApproved(request, { ...approved, clientId: '33333333-3333-3333-3333-333333333333' }), false);
  assert.equal(isApproved(request, { ...approved, scopes: ['https://graph.microsoft.com/Mail.Read'] }), false);
  assert.equal(isApproved(request, { ...approved, scopes: [...approved.scopes, 'offline_access'] }), false);
  assert.equal(isApproved(request, { tenantId: approved.tenantId } as never), false);
});

test('approvals are kept per Access Point and per slot', () => {
  const request = mergeEntraConfig(noSettings, bootstrap).approval!;
  const other = mergeEntraConfig(noSettings, { ...bootstrap, accessPoint: 'https://other.example.com/ide' }).approval!;
  const upstream = bootstrapSignIn(AP, 'upstream:graph', request.target)!;
  assert.notEqual(approvalKey(request), approvalKey(other));
  assert.notEqual(approvalKey(request), approvalKey(upstream));
});

test('the question names the Access Point and every identifier it proposes', () => {
  const request = mergeEntraConfig(noSettings, bootstrap).approval!;
  const { detail } = approvalMessage(request);
  for (const shown of [AP, bootstrap.tenantId, bootstrap.clientId, bootstrap.scopes[0]]) {
    assert.ok(detail.includes(shown), `${shown} missing from: ${detail}`);
  }
  assert.ok(!detail.includes('differ'));
  const changed = approvalMessage(request, { tenantId: 'old.example', scopes: [] });
  assert.ok(changed.detail.includes('differ from what you approved'));
  const upstream = approvalMessage(bootstrapSignIn(AP, 'upstream:graph', request.target)!);
  assert.ok(upstream.detail.includes('upstream slot "graph"'));
});
