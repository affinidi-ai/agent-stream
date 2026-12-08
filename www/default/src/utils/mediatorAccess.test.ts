import { ApiError } from '../api';
import {
  ADD_GATEWAY_DID_LABELS,
  CONNECTION_POINT_DID_LABELS,
  labelledDids,
  mediatorAccessExpired,
  mediatorAccessRefusal,
} from './mediatorAccess';

const access = {
  mediator_did: 'did:web:mediator.example',
  mediator_name: 'Mediator X',
  dids: [
    { role: 'connection_point', did: 'did:peer:2.cp', mediator_did: 'did:web:mediator.example' },
    { role: 'permanent', did: 'did:peer:2.perm', mediator_did: 'did:web:mediator.example' },
  ],
};

describe('mediatorAccess', () => {
  it('labels each DID by its role, in the order the API sent them', () => {
    expect(labelledDids(access, CONNECTION_POINT_DID_LABELS)).toEqual([
      {
        role: 'connection_point',
        did: 'did:peer:2.cp',
        label: 'Connection Point DID',
        mediatorDid: 'did:web:mediator.example',
        mediatorName: 'Mediator X',
      },
      {
        role: 'permanent',
        did: 'did:peer:2.perm',
        label: 'Permanent DID for the paired gateway',
        mediatorDid: 'did:web:mediator.example',
        mediatorName: 'Mediator X',
      },
    ]);
  });

  it('labels the Add Gateway roles', () => {
    const labelled = labelledDids(
      {
        ...access,
        dids: [
          { role: 'temporary', did: 'did:peer:2.tmp', mediator_did: access.mediator_did },
          { role: 'permanent', did: 'did:peer:2.perm', mediator_did: access.mediator_did },
        ],
      },
      ADD_GATEWAY_DID_LABELS
    );

    expect(labelled.map(item => item.label)).toEqual([
      'Temporary DID for the handshake',
      'Permanent DID for this pairing',
    ]);
  });

  it("keeps each DID's own mediator name, else the mediator DID", () => {
    const labelled = labelledDids(
      {
        ...access,
        dids: [
          { role: 'connection_point', did: 'did:peer:2.cp', mediator_did: access.mediator_did },
          {
            role: 'permanent',
            did: 'did:peer:2.perm',
            mediator_did: 'did:web:other.example',
            mediator_name: 'Other',
          },
          { role: 'extra', did: 'did:peer:2.x', mediator_did: 'did:web:third.example' },
        ],
      },
      CONNECTION_POINT_DID_LABELS
    );

    expect(labelled.map(item => [item.mediatorDid, item.mediatorName, item.label])).toEqual([
      ['did:web:mediator.example', 'Mediator X', 'Connection Point DID'],
      ['did:web:other.example', 'Other', 'Permanent DID for the paired gateway'],
      ['did:web:third.example', 'did:web:third.example', 'extra'],
    ]);
  });

  it('knows when the invitation has expired', () => {
    const now = new Date('2026-12-10T10:00:00Z');

    expect(mediatorAccessExpired({ ...access, expires_at: '2026-12-10T09:59:59Z' }, now)).toBe(
      true
    );
    expect(mediatorAccessExpired({ ...access, expires_at: '2026-12-11T10:00:00Z' }, now)).toBe(
      false
    );
    expect(mediatorAccessExpired(access, now)).toBe(false);
  });

  it('reads the refused DID from a 409 mediator_access_refused', () => {
    const body = JSON.stringify({
      code: 'mediator_access_refused',
      role: 'permanent',
      did: 'did:peer:2.perm',
      message: 'The mediator still refuses this DID.',
    });

    expect(
      mediatorAccessRefusal(new ApiError('refused (409)', 409, body), CONNECTION_POINT_DID_LABELS)
    ).toEqual({
      did: 'did:peer:2.perm',
      label: 'Permanent DID for the paired gateway',
    });
  });

  it('is null for any other error', () => {
    expect(
      mediatorAccessRefusal(new ApiError('boom', 500, 'boom'), CONNECTION_POINT_DID_LABELS)
    ).toBeNull();
    expect(mediatorAccessRefusal(new Error('boom'), CONNECTION_POINT_DID_LABELS)).toBeNull();
    expect(
      mediatorAccessRefusal(
        new ApiError('x', 409, JSON.stringify({ code: 'other', did: 'did:peer:2.perm' })),
        CONNECTION_POINT_DID_LABELS
      )
    ).toBeNull();
    expect(
      mediatorAccessRefusal(
        new ApiError('x', 409, JSON.stringify({ code: 'mediator_access_refused' })),
        CONNECTION_POINT_DID_LABELS
      )
    ).toBeNull();
  });
});
