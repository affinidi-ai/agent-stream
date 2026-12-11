import React from 'react';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import '@testing-library/jest-dom';
import { MemoryRouter } from 'react-router-dom';
import MediatorsPage from '../MediatorsPage';
import { ApiError, apiClient } from '../../api';

jest.mock('../../api', () => ({
  ...jest.requireActual('../../api'),
  apiClient: { get: jest.fn(), post: jest.fn(), delete: jest.fn() },
}));

const mockNavigate = jest.fn();
jest.mock('react-router-dom', () => ({
  ...jest.requireActual('react-router-dom'),
  useNavigate: () => mockNavigate,
}));

jest.mock('../../hooks/useLimitGuard', () => ({
  useLimitGuard: () => ({
    guard: (_dimension: string, action: () => void) => action(),
    balloonNode: null,
  }),
}));

let mockPermissions: string[] = [];
jest.mock('../../context/PermissionsContext', () => ({
  usePermissions: () => ({
    hasPermission: (feature: string) => mockPermissions.includes(feature),
    loading: false,
  }),
}));

const mockGet = apiClient.get as jest.Mock;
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

const renderPage = async (mediators: unknown[]) => {
  mockGet.mockResolvedValue({ data: mediators });
  render(
    <MemoryRouter>
      <MediatorsPage externalSearchTerm="" />
    </MemoryRouter>
  );
  await screen.findByText('All Mediators');
};

beforeEach(() => {
  mockPermissions = ['mediators.edit'];
  mockGet.mockReset();
  mockPost.mockReset();
  mockNavigate.mockReset();
});

describe('MediatorsPage mediator access', () => {
  it('shows Waiting for mediator access and Continue for a waiting mediator only', async () => {
    await renderPage([
      mediator({ awaiting_mediator_access: true }),
      mediator({ id: 'med-2', name: 'Other' }),
    ]);

    expect(screen.getByTestId('mediators-awaiting-access-med-1')).toHaveTextContent(
      'Waiting for mediator access'
    );
    expect(screen.getByTestId('mediators-continue-button-med-1')).toBeInTheDocument();
    expect(screen.queryByTestId('mediators-awaiting-access-med-2')).toBeNull();
    expect(screen.queryByTestId('mediators-continue-button-med-2')).toBeNull();
  });

  it('opens the wizard on the same mediator without checking first when Continue is selected', async () => {
    await renderPage([mediator({ awaiting_mediator_access: true })]);

    fireEvent.click(screen.getByTestId('mediators-continue-button-med-1'));

    expect(mockNavigate).toHaveBeenCalledWith('/mediators/wizard?resume=med-1');
    expect(mockNavigate).not.toHaveBeenCalledWith(expect.stringContaining('/mediators/view/'));
    expect(mockPost).not.toHaveBeenCalled();
  });

  it('offers no Continue without mediators.edit', async () => {
    mockPermissions = [];
    await renderPage([mediator({ awaiting_mediator_access: true })]);

    expect(screen.queryByTestId('mediators-continue-button-med-1')).toBeNull();
  });

  it('shows the waiting state, not Authentication Incompatible, when a re-check is refused', async () => {
    mockPost.mockRejectedValue(refusal());
    await renderPage([mediator()]);

    fireEvent.click(screen.getByText('Shared'));
    fireEvent.click(await screen.findByText('DID Document'));

    const waiting = await screen.findByTestId('mediators-waiting-details-med-1');
    expect(waiting).toHaveTextContent('Waiting for mediator access');
    expect(waiting).toHaveTextContent(OUR_DID);
    expect(screen.queryByText(/Authentication Incompatible/)).toBeNull();
    expect(screen.queryByText(/cannot be reached/)).toBeNull();
    expect(screen.getByTestId('mediators-awaiting-access-med-1')).toBeInTheDocument();
    expect(mockPost).toHaveBeenCalledWith('/mediators/med-1/check-access', {});
  });

  it('clears the waiting state when a re-check finds the DID admitted', async () => {
    mockPost.mockResolvedValue({ data: mediator() });
    await renderPage([mediator({ awaiting_mediator_access: true })]);

    fireEvent.click(screen.getByText('Shared'));
    fireEvent.click(await screen.findByText('DID Document'));

    expect(await screen.findByText(/The mediator admits this Agent Stream/)).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByTestId('mediators-awaiting-access-med-1')).toBeNull());
    expect(screen.queryByTestId('mediators-continue-button-med-1')).toBeNull();
  });

  it('shows another failure as a failed check, keeping the pause as it was', async () => {
    mockPost.mockRejectedValue(new ApiError('Could not check whether the mediator admits it', 502));
    await renderPage([mediator()]);

    fireEvent.click(screen.getByText('Shared'));
    fireEvent.click(await screen.findByText('DID Document'));

    expect(await screen.findByText('Authentication Check Failed!')).toBeInTheDocument();
    expect(screen.getByText(/Could not check whether the mediator admits it/)).toBeInTheDocument();
    expect(screen.queryByTestId('mediators-waiting-details-med-1')).toBeNull();
  });

  it('reports a trust ping refused for want of access as waiting, not as a failure', async () => {
    mockPost.mockResolvedValue({
      data: {
        success: false,
        waiting_for_mediator_access: true,
        message: `Waiting for mediator access: add ${OUR_DID}`,
      },
    });
    await renderPage([mediator({ awaiting_mediator_access: true })]);

    fireEvent.click(screen.getByTitle('Trust Ping - Test connectivity'));

    const notice = await screen.findByTestId('mediators-waiting-notice');
    expect(notice).toHaveTextContent('"Shared" is waiting for mediator access.');
    expect(screen.queryByText(/Trust ping to "Shared" failed/)).toBeNull();
    expect(screen.getByTestId('mediators-awaiting-access-med-1')).toBeInTheDocument();
  });
});
