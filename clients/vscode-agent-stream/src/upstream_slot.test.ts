import test from 'node:test';
import assert from 'node:assert/strict';

import {
  IncompleteCatalogError,
  MAX_CATALOG_MODELS,
  UNREADABLE_SLOT,
  blockSlotReference,
  byAllowedService,
  catalogEntries,
  dispatchEntry,
  entryFromSignedInList,
  listBeforeDispatch,
  namedScopePrefixes,
  normaliseBootstrap,
  referencedSlot,
  requirePublishedOrCompleteList,
  requiredUpstreamSignIn,
  resolveSentModel,
  scopePrefixes,
  serviceOf,
  slotReference,
  upstreamNotListed,
  upstreamSignIn,
} from './remote_values';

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

const frontDoor = { provider: 'entra', tenant_id: 'tenant-1', client_id: 'client-1', scopes: ['api://agent-stream/access_as_user'] };

test('the checked bootstrap keeps where the surface issues personal keys', () => {
  // Claude Code's connect and key renewal read this path; without it every surface looks as if it issued none.
  assert.equal(normaliseBootstrap({ auth: frontDoor, personal_key_path: '/v1/personal-key' })?.personal_key_path, '/v1/personal-key');
  assert.equal(normaliseBootstrap({ auth: frontDoor, personal_key_path: ' /v1/personal-key ' })?.personal_key_path, '/v1/personal-key');
  // Absent, empty or of the wrong type: the surface issues none.
  for (const value of [undefined, null, 7, {}, ['/v1/personal-key'], '', '   ']) {
    assert.equal(normaliseBootstrap({ auth: frontDoor, personal_key_path: value })?.personal_key_path, undefined, String(value));
  }
});

test('every upstream slot a surface publishes is kept, up to one per model', () => {
  const slot = (i: number) => ({ id: `oauth:profile-${i}`, provider: 'entra', tenant_id: 'tenant-1', client_id: 'client-1', scopes: ['https://graph.microsoft.com/User.Read'] });
  // The surface publishes one slot per distinct upstream profile, so a large catalogue has more than 20.
  const bootstrap = normaliseBootstrap({ auth: frontDoor, upstreams: Array.from({ length: 30 }, (_v, i) => slot(i)) });
  assert.equal(bootstrap?.upstreams?.length, 30);
  assert.equal(referencedSlot(bootstrap?.upstreams, 'oauth:profile-29', 'm365')?.id, 'oauth:profile-29');
  // Still bounded: no more slots than the 500 models a catalogue is read for.
  assert.equal(normaliseBootstrap({ auth: frontDoor, upstreams: Array.from({ length: 600 }, (_v, i) => slot(i)) })?.upstreams?.length, 500);
});

test('a model that names an upstream slot the bootstrap does not carry is not sent', () => {
  const upstreams = [{ id: 'oauth:graph' }];
  assert.equal(referencedSlot(upstreams, undefined, 'm365'), undefined);
  assert.equal(referencedSlot(upstreams, '  ', 'm365'), undefined);
  assert.deepEqual(referencedSlot(upstreams, ' oauth:graph ', 'm365'), { id: 'oauth:graph' });
  // Without the slot's token the surface would send the sign-in token itself to the upstream.
  assert.throws(() => referencedSlot(upstreams, 'oauth:other', 'm365'), /Model "m365".*"oauth:other".*not sent/);
  assert.throws(() => referencedSlot(undefined, 'oauth:graph', 'm365'), /not sent/);
});

test('a model whose slot gives no scope to request is not sent', () => {
  const named = namedScopePrefixes(['api://', 'https://graph.microsoft.com/']);
  const current = ['api://', 'https://graph.microsoft.com/'];
  // The surface publishes a slot with no scopes for a member whose upstream sign-in no longer resolves.
  for (const slot of [{ id: 'oauth:gone', scopes: [] }, { id: 'oauth:gone' }, { id: 'oauth:gone', scopes: ['VSCODE_TENANT:x', ''] }]) {
    const { request, refused } = upstreamSignIn(slot, named);
    assert.throws(() => requiredUpstreamSignIn(request, refused, 'm365', current), /Model "m365".*no setting can allow it/, JSON.stringify(slot));
  }
  // A slot for a service the person has not named stops with the setting to add.
  const unnamed = upstreamSignIn(graph, namedScopePrefixes(undefined));
  assert.throws(() => requiredUpstreamSignIn(unnamed.request, unnamed.refused, 'm365', ['api://']), /"https:\/\/graph\.microsoft\.com\/"\]/);
  // A slot with a scope for a named service signs in.
  const allowed = upstreamSignIn(graph, named);
  assert.deepEqual(requiredUpstreamSignIn(allowed.request, allowed.refused, 'm365', current).scopes, [
    'https://graph.microsoft.com/Sites.Read.All',
    'https://graph.microsoft.com/Mail.Read',
  ]);
});

test('a published model is sent as published even when a fallback entry shares its id', () => {
  const published = { id: 'm365', upstreamAuthId: 'oauth:graph' };
  const fallbacks = [{ id: 'gpt-4o' }, { id: 'm365', endpoint: 'https://surface.example/' }];
  // The fallback list is shown only when discovery gives no models, so it never replaces a published model or its second sign-in.
  assert.deepEqual(dispatchEntry('m365', published, fallbacks), { published });
  // A model the surface did not publish uses the person's entry of that id, if there is one.
  assert.deepEqual(dispatchEntry('gpt-4o', undefined, fallbacks), { fallback: { id: 'gpt-4o' } });
  assert.deepEqual(dispatchEntry('other', undefined, fallbacks), { fallback: undefined });
});

test('a model whose upstream slot reference cannot be read is not sent', () => {
  const upstreams = [{ id: 'oauth:graph' }];
  // Present but not usable text: reading it as "no slot" would send the model without the second sign-in it asks for.
  for (const value of [7, 0, false, {}, { id: 'oauth:graph' }, ['oauth:graph'], '', '   ', `oauth:${'x'.repeat(100)}`]) {
    assert.throws(() => referencedSlot(upstreams, slotReference(value), 'm365'), /Model "m365".*not sent/, JSON.stringify(value));
  }
  // Absent, or null as a serializer writes "none": the model names no slot.
  assert.equal(referencedSlot(upstreams, slotReference(undefined), 'm365'), undefined);
  assert.equal(referencedSlot(upstreams, slotReference(null), 'm365'), undefined);
  assert.deepEqual(referencedSlot(upstreams, slotReference(' oauth:graph '), 'm365'), { id: 'oauth:graph' });
});

test('a fallback entry is used only once a signed-in model list leaves its id out', () => {
  const published = { id: 'm365', upstreamAuthId: 'oauth:graph' };
  const fallbacks = [{ id: 'm365', endpoint: 'https://surface.example/' }, { id: 'gpt-4o' }];
  // A list taken before sign-in fails and the editor offers the fallback list: list again with the sign-in first.
  assert.equal(listBeforeDispatch(dispatchEntry('m365', undefined, fallbacks), false), true);
  // After a signed-in list that leaves the id out, the fallback entry is the person's own route.
  assert.equal(listBeforeDispatch(dispatchEntry('m365', undefined, fallbacks), true), false);
  // A published model needs no second list; an unknown id without a fallback recovers through the list, as before.
  assert.equal(listBeforeDispatch(dispatchEntry('m365', published, fallbacks), false), false);
  assert.equal(listBeforeDispatch(dispatchEntry('other', undefined, fallbacks), true), true);

  // The signed-in list decides: a published model keeps its slot even with a fallback entry of the same id.
  assert.deepEqual(entryFromSignedInList('m365', [published], fallbacks), { published });
  // A model it does not publish uses the person's entry, and an unknown id without one goes to the surface's first model.
  assert.deepEqual(entryFromSignedInList('gpt-4o', [published], fallbacks), { fallback: { id: 'gpt-4o' } });
  assert.deepEqual(entryFromSignedInList('other', [published], fallbacks), { published });
  assert.deepEqual(entryFromSignedInList('other', [], fallbacks), { fallback: undefined });
});

test('blockSlotReference reads the slot only from an agent_stream object', () => {
  assert.equal(blockSlotReference(undefined), undefined);
  assert.equal(blockSlotReference(null), undefined);
  assert.equal(blockSlotReference({}), undefined);
  assert.equal(blockSlotReference({ upstream_auth_id: 'm365' }), 'm365');
  assert.equal(blockSlotReference({ upstream_auth_id: 42 }), UNREADABLE_SLOT);
  for (const malformed of ['{"upstream_auth_id":"m365"}', ['m365'], 7, true]) {
    assert.equal(blockSlotReference(malformed), UNREADABLE_SLOT, JSON.stringify(malformed));
  }
});

test('a model missing from a catalogue that was cut is not sent', () => {
  const published = { id: 'm365' };
  const fallbacks = [{ id: 'other' }];

  assert.throws(() => entryFromSignedInList('other', [published], fallbacks, false), IncompleteCatalogError);
  assert.throws(() => requirePublishedOrCompleteList('other', undefined, false), IncompleteCatalogError);
  assert.deepEqual(entryFromSignedInList('m365', [published], fallbacks, false), { published });
  assert.deepEqual(entryFromSignedInList('other', [published], fallbacks, true), { fallback: { id: 'other' } });
  assert.doesNotThrow(() => requirePublishedOrCompleteList('other', undefined, true));
  assert.doesNotThrow(() => requirePublishedOrCompleteList('m365', published, false));
});

test('a fallback entry is checked by the model it sends, not only by its id', () => {
  const published = { id: 'm365', upstreamAuthId: 'oauth:graph' };
  const copilot = { id: 'copilot', model: 'm365' };
  const dated = { id: 'gpt-4o', model: 'gpt-4o-2024' };
  const lookup = (id: string) => (id === 'm365' ? published : undefined);

  // The entry sends m365, which the surface publishes with a second sign-in: it goes as published, with that sign-in.
  assert.deepEqual(entryFromSignedInList('copilot', [published], [copilot, dated]), { published });
  assert.deepEqual(resolveSentModel({ fallback: copilot }, lookup, true), { published });
  // A sent model the surface does not publish keeps the person's entry.
  assert.deepEqual(entryFromSignedInList('gpt-4o', [published], [copilot, dated]), { fallback: dated });
  assert.deepEqual(resolveSentModel({ fallback: dated }, lookup, true), { fallback: dated });
  // A sent model missing from a list not read in full is not sent.
  assert.throws(() => resolveSentModel({ fallback: dated }, lookup, false), IncompleteCatalogError);
  assert.deepEqual(resolveSentModel({ fallback: copilot }, lookup, false), { published });
  // A published entry, or no entry, is left as it is.
  assert.deepEqual(resolveSentModel({ published }, () => undefined, false), { published });
  assert.deepEqual(resolveSentModel({ fallback: undefined }, lookup, false), { fallback: undefined });
});

test('a catalogue with an entry the connector cannot read is not complete', () => {
  const readable = (entry: unknown): entry is { id: string } =>
    typeof entry === 'object' && entry !== null && typeof (entry as { id?: unknown }).id === 'string' && (entry as { id: string }).id.length <= 200;
  const long = { id: 'm'.repeat(201) };

  assert.deepEqual(catalogEntries([{ id: 'a' }, { id: 'b' }], readable), { entries: [{ id: 'a' }, { id: 'b' }], complete: true });
  assert.deepEqual(catalogEntries([], readable), { entries: [], complete: true });
  // An entry left out may be a published model with a second sign-in, so its absence proves nothing.
  assert.deepEqual(catalogEntries([{ id: 'a' }, long], readable), { entries: [{ id: 'a' }], complete: false });
  assert.deepEqual(catalogEntries([null, { id: 'a' }], readable), { entries: [{ id: 'a' }], complete: false });
  // Also when no entry is left: a fallback of the dropped id is not sent.
  const none = catalogEntries([long], readable);
  assert.deepEqual(none, { entries: [], complete: false });
  assert.throws(() => entryFromSignedInList(long.id, none.entries, [{ id: long.id }], none.complete), IncompleteCatalogError);
  // A catalogue longer than the cap is cut and incomplete; one at the cap is whole.
  const many = Array.from({ length: MAX_CATALOG_MODELS + 1 }, (_, i) => ({ id: `m${i}` }));
  const cut = catalogEntries(many, readable);
  assert.equal(cut.entries.length, MAX_CATALOG_MODELS);
  assert.equal(cut.complete, false);
  assert.equal(catalogEntries(many.slice(0, MAX_CATALOG_MODELS), readable).complete, true);
});
