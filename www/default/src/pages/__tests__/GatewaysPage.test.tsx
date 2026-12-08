import React from 'react';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import '@testing-library/jest-dom';
import { MemoryRouter } from 'react-router-dom';
import GatewaysPage from '../GatewaysPage';
import { apiClient } from '../../api';

jest.mock('../../api', () => ({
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

jest.mock('../../context/AppContext', () => ({
  useApp: () => ({
    actions: { setWsSubscription: jest.fn() },
    getCurrentStats: () => ({ channels: [] }),
  }),
}));

let mockPermissions = ['gateways.edit', 'gateways.delete', 'connection_points.edit'];

jest.mock('../../context/PermissionsContext', () => ({
  usePermissions: () => ({
    hasPermission: (feature: string) => mockPermissions.includes(feature),
    loading: false,
  }),
}));

const mockGet = apiClient.get as jest.Mock;

const gateway = (id: string, status: string, overrides: Record<string, unknown> = {}) => ({
  id,
  name: `Gateway ${id}`,
  description: '',
  did: `did:peer:2.${id}`,
  gateway_type: 'remote',
  status,
  created_at: '2026-12-01T00:00:00Z',
  updated_at: '2026-12-01T00:00:00Z',
  ...overrides,
});

const connectionPoint = (id: string, overrides: Record<string, unknown> = {}) => ({
  id,
  gateway_id: 'self',
  mediator_id: 'med-1',
  name: `Point ${id}`,
  description: '',
  oob_url: `https://stream.example/oob?id=${id}`,
  use_count: 0,
  created_at: '2026-12-01T00:00:00Z',
  expires_at: '2999-12-01T00:00:00Z',
  ...overrides,
});

const renderPage = async (gateways: unknown[], connectionPoints: unknown[]) => {
  mockGet.mockImplementation(async (path: string) => {
    if (path === '/gateways') return { data: gateways };
    if (path === '/connection-points') return { data: connectionPoints };
    if (path === '/mediators') return { data: [{ id: 'med-1', name: 'Test Mediator' }] };
    return { data: [] };
  });
  render(
    <MemoryRouter>
      <GatewaysPage externalSearchTerm="" />
    </MemoryRouter>
  );
  await screen.findByText('Connection Points');
  await waitFor(() => expect(screen.queryByRole('status')).toBeNull());
};

describe('GatewaysPage mediator access', () => {
  beforeEach(() => {
    mockNavigate.mockReset();
    mockGet.mockReset();
  });

  it('shows a paused gateway as waiting for mediator access, with Continue', async () => {
    await renderPage(
      [gateway('gw-1', 'awaiting-mediator-access', { name: 'Paused peer' })],
      [connectionPoint('cp-0')]
    );

    const row = screen.getByRole('row', { name: /Paused peer/ });
    const badge = within(row).getByText('Waiting for mediator access');
    expect(badge).toHaveClass('text-bg-warning');
    const button = within(row).getByRole('button', { name: 'Continue adding gateway Paused peer' });
    expect(button).toHaveAttribute('title', 'Continue adding this gateway');
    expect(within(row).queryByTitle('Edit Gateway')).toBeNull();
    expect(within(row).queryByTitle('Ping Gateway - Test connectivity')).toBeNull();

    fireEvent.click(button);

    expect(mockNavigate).toHaveBeenCalledTimes(1);
    expect(mockNavigate).toHaveBeenCalledWith('/gateways/connect?resume=gw-1');
  });

  it('does not open the details page from a paused gateway row, but does from a pending one', async () => {
    await renderPage(
      [
        gateway('gw-1', 'awaiting-mediator-access', { name: 'Paused peer' }),
        gateway('gw-2', 'pending', { name: 'Pending peer' }),
      ],
      [connectionPoint('cp-0')]
    );

    fireEvent.click(screen.getByText('Paused peer'));
    expect(mockNavigate).not.toHaveBeenCalled();

    fireEvent.click(screen.getByText('Pending peer'));
    expect(mockNavigate).toHaveBeenCalledWith('/gateways/gw-2');
  });

  it('offers no Continue for a gateway that is not paused', async () => {
    await renderPage([gateway('gw-1', 'active')], [connectionPoint('cp-0')]);

    expect(screen.queryByRole('button', { name: /Continue adding gateway/ })).toBeNull();
    expect(screen.queryByText('Waiting for mediator access')).toBeNull();
  });

  it('shows a paused connection point as waiting for mediator access, with only Continue and delete', async () => {
    await renderPage(
      [gateway('self', 'active', { gateway_type: 'self' })],
      [connectionPoint('cp-1', { name: 'Paused point', awaiting_mediator_access: true })]
    );

    const row = screen.getByRole('row', { name: /Paused point/ });
    expect(within(row).getByText('Waiting for mediator access')).toHaveClass('text-bg-warning');
    const button = within(row).getByRole('button', {
      name: 'Continue connection point Paused point',
    });
    expect(button).toHaveAttribute('title', 'Continue creating this connection point');
    expect(within(row).queryByTitle('Copy Connection Point Link')).toBeNull();
    expect(within(row).queryByTitle('Copy Connection Point Secret')).toBeNull();
    expect(within(row).queryByTitle('Edit Connection Point')).toBeNull();
    expect(within(row).getByTitle('Delete connection point')).toBeInTheDocument();

    fireEvent.click(button);
    expect(mockNavigate).toHaveBeenCalledWith('/gateways/publish?resume=cp-1');

    mockNavigate.mockReset();
    fireEvent.click(screen.getByText('Paused point'));
    expect(mockNavigate).not.toHaveBeenCalled();
  });

  it('offers Continue on a paused connection point only with connection_points.edit', async () => {
    mockPermissions = ['gateways.edit', 'gateways.delete'];
    try {
      await renderPage(
        [gateway('self', 'active', { gateway_type: 'self' })],
        [connectionPoint('cp-1', { name: 'Paused point', awaiting_mediator_access: true })]
      );
      const row = screen.getByRole('row', { name: /Paused point/ });
      expect(within(row).queryByRole('button', { name: /Continue connection point/ })).toBeNull();
    } finally {
      mockPermissions = ['gateways.edit', 'gateways.delete', 'connection_points.edit'];
    }
  });

  it('shows an expired paused connection point as EXPIRED, with no Continue', async () => {
    await renderPage(
      [gateway('self', 'active', { gateway_type: 'self' })],
      [
        connectionPoint('cp-1', {
          name: 'Old point',
          awaiting_mediator_access: true,
          expires_at: '2020-01-01T00:00:00Z',
        }),
      ]
    );

    const row = screen.getByRole('row', { name: /Old point/ });
    expect(within(row).getByText('EXPIRED')).toBeInTheDocument();
    expect(within(row).queryByText('Waiting for mediator access')).toBeNull();
    expect(within(row).queryByRole('button', { name: /Continue connection point/ })).toBeNull();
  });

  it('keeps the usual actions on a connection point that is not paused', async () => {
    await renderPage(
      [gateway('self', 'active', { gateway_type: 'self' })],
      [connectionPoint('cp-1', { name: 'Open point' })]
    );

    const row = screen.getByRole('row', { name: /Open point/ });
    expect(within(row).getByText('VALID')).toBeInTheDocument();
    expect(within(row).getByTitle('Copy Connection Point Link')).toBeInTheDocument();
    expect(within(row).getByTitle('Edit Connection Point')).toBeInTheDocument();
    expect(within(row).queryByRole('button', { name: /Continue connection point/ })).toBeNull();

    fireEvent.click(screen.getByText('Open point'));
    expect(mockNavigate).toHaveBeenCalledWith('/connection-points/cp-1');
  });
});
