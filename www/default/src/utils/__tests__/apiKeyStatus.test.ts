import {
  apiKeyState,
  apiKeyStateBadge,
  canRotateApiKey,
  isApiKeyExpired,
  isPersonalApiKey,
  PERSONAL_KEY_METHOD,
} from '../apiKeyStatus';

const NOW = Date.parse('2026-12-02T00:00:00Z');
const PAST = '2026-12-01T00:00:00Z';
const FUTURE = '2026-12-31T00:00:00Z';

const personal = { method: PERSONAL_KEY_METHOD, actor: 'dana@example.com' };
const operator = { method: 'api', actor: 'admin' };

describe('apiKeyStatus', () => {
  it('marks a key an IDE Surface issued at sign-in as personal', () => {
    expect(isPersonalApiKey({ issuer: personal })).toBe(true);
  });

  it('does not mark an operator, rotated or issuer-less key as personal', () => {
    expect(isPersonalApiKey({ issuer: operator })).toBe(false);
    expect(isPersonalApiKey({ issuer: { method: 'rotation', actor: 'admin' } })).toBe(false);
    expect(isPersonalApiKey({})).toBe(false);
  });

  it('reports an active key past its expiry as expired', () => {
    expect(isApiKeyExpired({ expires_at: PAST }, NOW)).toBe(true);
    expect(apiKeyState({ status: 'active', expires_at: PAST }, NOW)).toBe('expired');
    expect(apiKeyStateBadge({ status: 'active', expires_at: PAST }, NOW).label).toBe('Expired');
  });

  it('reports an active key before its expiry, or with none, as active', () => {
    expect(isApiKeyExpired({ expires_at: FUTURE }, NOW)).toBe(false);
    expect(isApiKeyExpired({}, NOW)).toBe(false);
    expect(apiKeyState({ status: 'active', expires_at: FUTURE }, NOW)).toBe('active');
    expect(apiKeyState({ status: 'active' }, NOW)).toBe('active');
    expect(apiKeyStateBadge({ status: 'active' }, NOW).label).toBe('Active');
  });

  it('keeps a revoked key revoked whether or not it has expired', () => {
    expect(apiKeyState({ status: 'revoked', expires_at: PAST }, NOW)).toBe('revoked');
    expect(apiKeyState({ status: 'revoked', expires_at: FUTURE }, NOW)).toBe('revoked');
  });

  it('treats an unparseable expiry as not expired', () => {
    expect(isApiKeyExpired({ expires_at: 'not a date' }, NOW)).toBe(false);
  });

  it('offers Rotate only for an active key that is not personal', () => {
    expect(canRotateApiKey({ status: 'active', issuer: operator })).toBe(true);
    expect(canRotateApiKey({ status: 'active', issuer: personal })).toBe(false);
    expect(canRotateApiKey({ status: 'revoked', issuer: operator })).toBe(false);
  });
});
