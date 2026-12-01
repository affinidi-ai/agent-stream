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

const notification = (action: string, status: 'new' | 'read' = 'new') => ({
  id: 'n-1',
  title: 'New model list available',
  message: 'Model list 1.0.3, published 2026-11-19, is available.',
  notification_type: 'system',
  metadata: {
    action,
    version: '1.0.3',
    publication_sequence: 3,
    published_at: '2026-11-19T00:00:00Z',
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
  fireEvent.click(await screen.findByText('New model list available'));
};

const LINK = 'notification-models-page-link';

describe('NotificationsPage model list update', () => {
  beforeEach(() => {
    jest.clearAllMocks();
    mockPermissions = { 'llm_catalog.edit': true };
  });

  it('links to the Models page for an update notification, read or unread', async () => {
    await openNotification(notification('llm_catalog_update', 'read'));

    const link = screen.getByTestId(LINK);
    expect(link).toHaveTextContent('Go to Models page');
    expect(link).toHaveAttribute('href', '/llm-providers?tab=built-in');
  });

  it('shows no update button and never refreshes', async () => {
    await openNotification(notification('llm_catalog_update'));

    expect(screen.queryByTestId('notification-update-model-list-button')).not.toBeInTheDocument();
    expect(screen.queryByText('Update model list')).not.toBeInTheDocument();
    expect(mockPost).not.toHaveBeenCalled();
  });

  it('hides the link from a user without llm_catalog.edit', async () => {
    mockPermissions = {};
    await openNotification(notification('llm_catalog_update'));

    expect(screen.queryByTestId(LINK)).not.toBeInTheDocument();
  });

  it('hides the link for other notifications', async () => {
    await openNotification(notification('user_approval'));

    expect(screen.queryByTestId(LINK)).not.toBeInTheDocument();
  });
});
