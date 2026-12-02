import React from 'react';
import { fireEvent, render, screen } from '@testing-library/react';
import '@testing-library/jest-dom';
import { MemoryRouter } from 'react-router-dom';
import NotificationsPage from '../NotificationsPage';
import { apiClient } from '../../api';

jest.mock('../../api', () => ({
  apiClient: {
    get: jest.fn(),
    post: jest.fn(),
    put: jest.fn(),
    delete: jest.fn(),
  },
}));

let mockPermissions: Record<string, boolean> = {};
jest.mock('../../context/PermissionsContext', () => ({
  usePermissions: () => ({
    hasPermission: (feature: string) => mockPermissions[feature] === true,
    loading: false,
  }),
}));

const mockGet = apiClient.get as jest.Mock;
const mockPost = apiClient.post as jest.Mock;

type Outcome = 'installed' | 'held_back' | 'failed';

const notification = (
  action: string,
  { status = 'new', outcome = 'installed' }: { status?: 'new' | 'read'; outcome?: Outcome } = {}
) => ({
  id: 'n-1',
  title: 'Model list 1.0.3',
  message: 'Model list 1.0.3 was installed.',
  notification_type: 'system',
  metadata: {
    action,
    outcome,
    version: '1.0.3',
    publication_sequence: 3,
    ...(outcome === 'held_back' ? { reason: 'price_change' } : {}),
  },
  status,
  created_at: '2026-11-30T00:00:00Z',
  updated_at: '2026-11-30T00:00:00Z',
});

const openNotification = async (served: ReturnType<typeof notification>) => {
  mockGet.mockResolvedValue({ data: [served] });
  render(
    <MemoryRouter>
      <NotificationsPage />
    </MemoryRouter>
  );
  fireEvent.click(await screen.findByText('Model list 1.0.3'));
};

const LINK = 'notification-models-page-link';
const NOTE = 'notification-model-list-operator-note';

describe('NotificationsPage model list update', () => {
  beforeEach(() => {
    jest.clearAllMocks();
    mockPermissions = { 'llm_catalog.edit': true };
  });

  it('links to the Models page for an update notification, read or unread', async () => {
    await openNotification(notification('llm_catalog_update', { status: 'read' }));

    const link = screen.getByTestId(LINK);
    expect(link).toHaveTextContent('Go to Models page');
    expect(link).toHaveAttribute('href', '/llm-providers?tab=built-in');
  });

  it('offers no install action and never refreshes', async () => {
    await openNotification(notification('llm_catalog_update', { outcome: 'held_back' }));

    expect(screen.queryByTestId('notification-update-model-list-button')).not.toBeInTheDocument();
    expect(screen.queryByText(/Install it from the Models page/)).not.toBeInTheDocument();
    expect(mockPost).not.toHaveBeenCalled();
  });

  it('shows no operator note for an installed model list', async () => {
    await openNotification(notification('llm_catalog_update'));

    expect(screen.getByTestId(LINK)).toBeInTheDocument();
    expect(screen.queryByTestId(NOTE)).not.toBeInTheDocument();
  });

  it.each<Outcome>(['held_back', 'failed'])(
    'tells an llm_catalog.edit holder an operator decides for outcome %s',
    async outcome => {
      await openNotification(notification('llm_catalog_update', { outcome }));

      expect(screen.getByTestId(NOTE)).toHaveTextContent(
        'An operator decides whether to install this model list.'
      );
    }
  );

  it('shows only the notification text to a user without llm_catalog.edit', async () => {
    mockPermissions = {};
    await openNotification(notification('llm_catalog_update', { outcome: 'held_back' }));

    expect(screen.getAllByText('Model list 1.0.3 was installed.').length).toBeGreaterThan(0);
    expect(screen.queryByTestId(LINK)).not.toBeInTheDocument();
    expect(screen.queryByTestId(NOTE)).not.toBeInTheDocument();
  });

  it('hides the link for other notifications', async () => {
    await openNotification(notification('user_approval'));

    expect(screen.queryByTestId(LINK)).not.toBeInTheDocument();
  });
});
