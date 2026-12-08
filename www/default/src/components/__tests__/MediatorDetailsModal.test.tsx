import React from 'react';
import { fireEvent, render, screen } from '@testing-library/react';
import '@testing-library/jest-dom';
import MediatorDetailsModal from '../MediatorDetailsModal';
import { ApiError, apiClient } from '../../api';

jest.mock('../../api', () => ({
  ...jest.requireActual('../../api'),
  apiClient: { post: jest.fn() },
}));

const mockPost = apiClient.post as jest.Mock;

const OUR_DID = 'did:peer:2.test-own-did-for-this-mediator';

const mediator = (overrides: Record<string, unknown> = {}) => ({
  id: 'med-1',
  name: 'Shared',
  description: '',
  did: 'did:web:mediator.example',
  our_did: OUR_DID,
  status: 'active',
  did_document: {
    id: 'did:web:mediator.example',
    service: [{ id: '#didcomm', type: 'DIDCommMessaging', serviceEndpoint: 'https://m.example' }],
  },
  created_at: '2026-12-01T00:00:00Z',
  updated_at: '2026-12-01T00:00:00Z',
  ...overrides,
});

const refusal = () =>
  new ApiError(
    'The mediator still refuses this DID. (409)',
    409,
    JSON.stringify({ code: 'mediator_access_refused', role: 'mediator', did: OUR_DID })
  );

beforeEach(() => mockPost.mockReset());

describe('MediatorDetailsModal', () => {
  it('checks the mediator with its own DID and shows success when admitted', async () => {
    mockPost.mockResolvedValue({ data: mediator() });

    render(<MediatorDetailsModal mediator={mediator()} onClose={jest.fn()} />);

    expect(await screen.findByText(/The mediator admits this Agent Stream/)).toBeInTheDocument();
    expect(mockPost).toHaveBeenCalledWith('/mediators/med-1/check-access', {});
    expect(mockPost).not.toHaveBeenCalledWith('/mediators/check-auth', expect.anything());
  });

  it('shows the waiting state, never Authentication Incompatible, for a refusal', async () => {
    mockPost.mockRejectedValue(refusal());
    const onContinue = jest.fn();

    render(
      <MediatorDetailsModal mediator={mediator()} onClose={jest.fn()} onContinue={onContinue} />
    );

    const waiting = await screen.findByTestId('mediator-waiting-details');
    expect(waiting).toHaveTextContent('Waiting for mediator access');
    expect(waiting).toHaveTextContent(OUR_DID);
    expect(screen.queryByText(/Authentication Incompatible/)).toBeNull();
    expect(screen.queryByText(/cannot be reached/)).toBeNull();

    fireEvent.click(screen.getByTestId('mediator-waiting-continue'));
    expect(onContinue).toHaveBeenCalled();
  });

  it('shows another failure as a failed check', async () => {
    mockPost.mockRejectedValue(new ApiError('Could not check whether the mediator admits it', 502));

    render(<MediatorDetailsModal mediator={mediator()} onClose={jest.fn()} />);

    expect(await screen.findByText('Authentication Check Failed!')).toBeInTheDocument();
    expect(screen.queryByTestId('mediator-waiting-details')).toBeNull();
  });

  it('shows no waiting notice while the check is still running', () => {
    mockPost.mockReturnValue(new Promise(() => undefined));

    render(
      <MediatorDetailsModal
        mediator={mediator({ awaiting_mediator_access: true })}
        onClose={jest.fn()}
      />
    );

    expect(screen.queryByTestId('mediator-waiting-details')).toBeNull();
    expect(screen.getByText(/Checking whether the mediator admits/)).toBeInTheDocument();
  });
});
