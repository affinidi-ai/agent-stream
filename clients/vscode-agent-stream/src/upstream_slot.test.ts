import test from 'node:test';
import assert from 'node:assert/strict';

import { byAllowedService, namedScopePrefixes, scopePrefixes, serviceOf, upstreamNotListed, upstreamSignIn } from './remote_values';

// A model's second sign-in (an upstream slot) is a token for another service, sent to the surface.
// It is requested only for a service the person named in their own settings.
const otherApplication = { tenant_id: 'tenant-1', client_id: 'client-1', scopes: ['api://other-application/.default'] };
const graph = {
  tenant_id: 'tenant-1',
  client_id: 'client-2',
  scopes: ['https://graph.microsoft.com/Sites.Read.All', 'https://graph.microsoft.com/Mail.Read', 'offline_access'],
};

test('a second sign-in is not requested for a service the person has not named', () => {
  // Setting unset: the default list covers the surface's own sign-in only.
  assert.equal(upstreamSignIn(otherApplication, namedScopePrefixes(undefined)).request, undefined);
  assert.equal(upstreamSignIn(graph, namedScopePrefixes(undefined)).request, undefined);
  // A bare "api://" in the person's own list names no application either.
  assert.equal(upstreamSignIn(otherApplication, namedScopePrefixes(['api://'])).request, undefined);
  // Naming another service does not allow this one.
  assert.equal(upstreamSignIn(otherApplication, namedScopePrefixes(['api://', 'https://graph.microsoft.com/'])).request, undefined);
  // What was left out is reported, so the person can see why.
  assert.deepEqual(upstreamSignIn(otherApplication, namedScopePrefixes(undefined)).refused, ['api://other-application/.default']);
});

test('a second sign-in is requested once the person names its service', () => {
  assert.deepEqual(upstreamSignIn(otherApplication, namedScopePrefixes(['api://', 'api://other-application/'])).request, {
    tenantId: 'tenant-1',
    clientId: 'client-1',
    scopes: ['api://other-application/.default'],
  });
  const named = upstreamSignIn(graph, namedScopePrefixes(['api://', 'https://graph.microsoft.com/']));
  assert.deepEqual(named.request?.scopes, ['https://graph.microsoft.com/Sites.Read.All', 'https://graph.microsoft.com/Mail.Read']);
  assert.deepEqual(named.refused, ['offline_access']);
  // What the surface published is still checked: a sign-in modifier or a bad identifier never passes.
  const crafted = upstreamSignIn(
    { tenant_id: 'tenant 1', client_id: 'VSCODE_CLIENT_ID:x', scopes: ['VSCODE_TENANT:other', 'https://graph.microsoft.com/User.Read'] },
    namedScopePrefixes(['https://graph.microsoft.com/']),
  );
  assert.deepEqual(crafted.request, { tenantId: undefined, clientId: undefined, scopes: ['https://graph.microsoft.com/User.Read'] });
});

test('the surface sign-in keeps its default', () => {
  assert.deepEqual(scopePrefixes(undefined), ['api://']);
  assert.deepEqual(byAllowedService(['api://agent-stream/access_as_user'], scopePrefixes(undefined)).allowed, ['api://agent-stream/access_as_user']);
  // Only a whole host or application can be named; anything else in the setting is ignored.
  assert.deepEqual(namedScopePrefixes(['API://Other-Application/', 'https://graph.microsoft.com', 'graph', 7, 'https://graph.microsoft.com/']), [
    'api://other-application/',
    'https://graph.microsoft.com/',
  ]);
});

test('a refused second sign-in names the service to add and the full setting', () => {
  assert.equal(serviceOf('https://graph.microsoft.com/Sites.Read.All'), 'https://graph.microsoft.com/');
  assert.equal(serviceOf('api://Other-Application/.default'), 'api://other-application/');
  assert.equal(serviceOf('offline_access'), undefined);

  const message = upstreamNotListed('m365', graph.scopes, ['api://']);
  assert.match(message, /"m365"/);
  assert.match(message, /"agentStream\.entra\.allowedScopePrefixes": \["api:\/\/", "https:\/\/graph\.microsoft\.com\/"\]/);
  // A person who holds the surface to one application keeps that entry.
  assert.match(upstreamNotListed('x', otherApplication.scopes, ['api://agent-stream/']), /\["api:\/\/agent-stream\/", "api:\/\/other-application\/"\]/);
  // A slot whose scopes name no service cannot be allowed by a setting; the message says so.
  const unnamed = upstreamNotListed('x', ['User.Read'], ['api://']);
  assert.doesNotMatch(unnamed, /\[/);
  assert.match(unnamed, /no scope that names its service/);
});
