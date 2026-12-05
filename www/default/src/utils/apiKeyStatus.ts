import type { ApiKeyMeta } from '../api';

/** The issuer method of a personal key an IDE Surface issued at sign-in. */
export const PERSONAL_KEY_METHOD = 'ide_sign_in';

type KeyFields = Pick<ApiKeyMeta, 'status' | 'expires_at' | 'issuer'>;

export type ApiKeyState = 'active' | 'expired' | 'revoked';

/** Whether an IDE Surface issued this key to a developer who signed in. */
export function isPersonalApiKey(key: Pick<ApiKeyMeta, 'issuer'>): boolean {
  return key.issuer?.method === PERSONAL_KEY_METHOD;
}

/** Whether the key's expiry has passed at `now` (unix ms). */
export function isApiKeyExpired(key: Pick<ApiKeyMeta, 'expires_at'>, now = Date.now()): boolean {
  if (!key.expires_at) return false;
  const expiry = new Date(key.expires_at).getTime();
  return Number.isFinite(expiry) && expiry <= now;
}

/** What the key can do now: a revoked key stays revoked, an active one past its expiry has expired. */
export function apiKeyState(key: KeyFields, now = Date.now()): ApiKeyState {
  if (key.status !== 'active') return 'revoked';
  return isApiKeyExpired(key, now) ? 'expired' : 'active';
}

const STATE_BADGE: Record<ApiKeyState, { label: string; className: string }> = {
  active: { label: 'Active', className: 'text-bg-success' },
  expired: { label: 'Expired', className: 'text-bg-secondary' },
  revoked: { label: 'Revoked', className: 'text-bg-danger' },
};

/** The label and badge class for the key's state. */
export function apiKeyStateBadge(key: KeyFields, now = Date.now()) {
  return STATE_BADGE[apiKeyState(key, now)];
}

/**
 * Whether the dashboard offers Rotate: never for a personal key, which the
 * backend refuses to rotate because its developer renews it by signing in again.
 */
export function canRotateApiKey(key: KeyFields): boolean {
  return key.status === 'active' && !isPersonalApiKey(key);
}
