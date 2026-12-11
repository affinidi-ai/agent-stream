import { ApiError, apiClient } from '../api';
import type {
  MediatorAccessDid,
  MediatorAccessRefusal,
} from '../components/shared/MediatorAccessStep';

/** What a pairing paused for mediator access waits for, as the API returns it. */
export interface MediatorAccess {
  mediator_did: string;
  mediator_name: string;
  dids: { role: string; did: string; mediator_did: string; mediator_name?: string }[];
  expires_at?: string;
}

/** The label of each DID role, per wizard. */
export type MediatorAccessLabels = Record<string, string>;

export const CONNECTION_POINT_DID_LABELS: MediatorAccessLabels = {
  connection_point: 'Connection Point DID',
  permanent: 'Permanent DID for the paired gateway',
};

export const ADD_GATEWAY_DID_LABELS: MediatorAccessLabels = {
  temporary: 'Temporary DID for the handshake',
  permanent: 'Permanent DID for this pairing',
};

export const MEDIATOR_DID_LABELS: MediatorAccessLabels = {
  mediator: "Agent Stream's DID for this mediator",
};

/** The own DID of a stored mediator, which the mediator must admit before it works. */
export function mediatorOwnAccess(mediator: {
  did: string;
  name: string;
  our_did?: string;
}): MediatorAccess {
  return {
    mediator_did: mediator.did,
    mediator_name: mediator.name,
    dids: mediator.our_did
      ? [
          {
            role: 'mediator',
            did: mediator.our_did,
            mediator_did: mediator.did,
            mediator_name: mediator.name,
          },
        ]
      : [],
  };
}

/** What `POST /mediators/{id}/check-access` answered. */
export type MediatorAccessCheck =
  | { state: 'admitted' }
  | { state: 'waiting'; did: string }
  | { state: 'failed'; message: string };

/**
 * Checks whether a stored mediator admits this Agent Stream's own DID. A refusal is
 * `waiting`, never `failed`: `failed` is only an answer that says nothing about
 * admission, such as a mediator that cannot be reached.
 */
export async function checkMediatorAccess(id: string): Promise<MediatorAccessCheck> {
  try {
    await apiClient.post(`/mediators/${encodeURIComponent(id)}/check-access`, {});
    return { state: 'admitted' };
  } catch (err: unknown) {
    const refused = mediatorAccessRefusal(err, MEDIATOR_DID_LABELS);
    if (refused) return { state: 'waiting', did: refused.did };
    return {
      state: 'failed',
      message: err instanceof Error && err.message ? err.message : 'Failed to check the mediator.',
    };
  }
}

/** The DIDs of `access` with their labels, in the order the API sent them. */
export function labelledDids(
  access: MediatorAccess,
  labels: MediatorAccessLabels
): MediatorAccessDid[] {
  return access.dids.map(item => ({
    role: item.role,
    did: item.did,
    label: labels[item.role] ?? item.role,
    mediatorDid: item.mediator_did || access.mediator_did,
    mediatorName:
      item.mediator_name ||
      (item.mediator_did === access.mediator_did ? access.mediator_name : item.mediator_did),
  }));
}

/** Whether a paused pairing's invitation has expired, so Continue can only fail. */
export function mediatorAccessExpired(access: MediatorAccess, now: Date = new Date()): boolean {
  return Boolean(access.expires_at) && new Date(access.expires_at as string) <= now;
}

/** The refused DID of a `409 mediator_access_refused`, or `null` for any other error. */
export function mediatorAccessRefusal(
  error: unknown,
  labels: MediatorAccessLabels
): MediatorAccessRefusal | null {
  if (!(error instanceof ApiError) || error.code !== 'mediator_access_refused') return null;
  try {
    const body = JSON.parse(error.body ?? '') as { role?: string; did?: string };
    if (!body.did) return null;
    return { did: body.did, label: labels[body.role ?? ''] ?? body.role ?? 'DID' };
  } catch {
    return null;
  }
}
