import { ideSourceDefinition } from '../definitions';
import { readIdePersonalKeys, splitAudiences } from '../ideNodesFromConfig';
import type { CanvasNode } from '../../../SurfaceCanvas';

const signedIn = {
  client_auth_oauth_identifier_id: 'entra-profile',
  personal_keys: true,
  personal_keys_strategy_id: 'entra-strategy',
  personal_keys_audiences: 'api://agent-stream',
  personal_keys_identity_claim: 'email',
  personal_keys_lifetime_days: 30,
};

const source = (config: Record<string, unknown>): CanvasNode[] => [
  { id: 'ide-source', type: 'ide-source', label: 'Access Point', configured: true, config },
];

const issues = (config: Record<string, unknown>) =>
  (ideSourceDefinition.validate?.({ prefix: '/ide', custom_path: 'claude', ...config }) ??
    []) as Array<{ field: string; message: string }>;

describe('personal keys on the Access Point', () => {
  it('splits audiences on commas and spaces and drops blanks', () => {
    expect(splitAudiences(' api://a, api://b  api://c ,, ')).toEqual([
      'api://a',
      'api://b',
      'api://c',
    ]);
    expect(splitAudiences('')).toEqual([]);
    expect(splitAudiences(undefined)).toEqual([]);
  });

  it('reads nothing while personal keys are off', () => {
    expect(readIdePersonalKeys(source({ ...signedIn, personal_keys: false }))).toBeNull();
    expect(readIdePersonalKeys([])).toBeNull();
  });

  it('reads the sign-in check, claim and lifetime while on', () => {
    expect(
      readIdePersonalKeys(
        source({
          ...signedIn,
          personal_keys_audiences: 'api://a, api://b',
          personal_keys_lifetime_days: 7,
        })
      )
    ).toEqual({
      sign_in: {
        jwt_verification_strategy_id: 'entra-strategy',
        audiences: ['api://a', 'api://b'],
      },
      identity_claim: 'email',
      lifetime_days: 7,
    });
    expect(
      readIdePersonalKeys(
        source({ ...signedIn, personal_keys_identity_claim: ' ', personal_keys_lifetime_days: 'x' })
      )
    ).toMatchObject({ identity_claim: 'email', lifetime_days: 30 });
  });

  it('reads the required scope trimmed, and none when blank', () => {
    expect(
      readIdePersonalKeys(
        source({ ...signedIn, personal_keys_required_scope: ' personal_key.issue ' })
      )?.required_scope
    ).toBe('personal_key.issue');
    expect(
      readIdePersonalKeys(source({ ...signedIn, personal_keys_required_scope: '  ' }))
        ?.required_scope
    ).toBeUndefined();
    expect(readIdePersonalKeys(source(signedIn))?.required_scope).toBeUndefined();
  });

  it('accepts one scope name and blocks a list or a quote', () => {
    expect(issues({ ...signedIn, personal_keys_required_scope: 'personal_key.issue' })).toEqual([]);
    expect(issues({ ...signedIn, personal_keys_required_scope: '' })).toEqual([]);
    for (const scope of ['personal_key.issue access_as_user', 'a"b', 's'.repeat(257)]) {
      expect(
        issues({ ...signedIn, personal_keys_required_scope: scope }).map(issue => issue.field)
      ).toEqual(['personal_keys_required_scope']);
    }
  });

  it('accepts a complete setup and ignores the fields while off', () => {
    expect(issues(signedIn)).toEqual([]);
    expect(issues({ personal_keys: false, personal_keys_lifetime_days: 0 })).toEqual([]);
  });

  it.each([
    [{ client_auth_oauth_identifier_id: '' }, 'client_auth_oauth_identifier_id'],
    [{ personal_keys_strategy_id: '' }, 'personal_keys_strategy_id'],
    [{ personal_keys_audiences: ' , ' }, 'personal_keys_audiences'],
    [{ personal_keys_identity_claim: '' }, 'personal_keys_identity_claim'],
    [{ personal_keys_lifetime_days: 0 }, 'personal_keys_lifetime_days'],
    [{ personal_keys_lifetime_days: 91 }, 'personal_keys_lifetime_days'],
  ])('blocks the save while %o is missing or out of range', (change, field) => {
    expect(issues({ ...signedIn, ...change }).map(issue => issue.field)).toEqual([field]);
  });

  it('counts inline sign-in identifiers as published', () => {
    expect(
      issues({
        ...signedIn,
        client_auth_oauth_identifier_id: '',
        client_auth_tenant_id: 'tenant',
        client_auth_client_id: 'client',
        client_auth_scopes: ['api://agent-stream/access_as_user'],
      })
    ).toEqual([]);
  });
});
