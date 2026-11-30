import React from 'react';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import '@testing-library/jest-dom';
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
const mockPut = apiClient.put as jest.Mock;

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
  render(<NotificationsPage />);
  fireEvent.click(await screen.findByText('New model list available'));
};

const BUTTON = 'notification-update-model-list-button';

describe('NotificationsPage model list update', () => {
  let confirmSpy: jest.SpyInstance;

  beforeEach(() => {
    jest.clearAllMocks();
    mockPermissions = { 'llm_catalog.edit': true };
    confirmSpy = jest.spyOn(window, 'confirm');
    mockPut.mockResolvedValue({ data: {} });
  });

  afterEach(() => {
    confirmSpy.mockRestore();
  });

  it('shows the button for an update notification, read or unread', async () => {
    await openNotification(notification('llm_catalog_update', 'read'));

    expect(screen.getByTestId(BUTTON)).toHaveTextContent('Update model list');
  });

  it('hides the button from a user without llm_catalog.edit', async () => {
    mockPermissions = {};
    await openNotification(notification('llm_catalog_update'));

    expect(screen.queryByTestId(BUTTON)).not.toBeInTheDocument();
  });

  it('hides the button for other notifications', async () => {
    await openNotification(notification('user_approval'));

    expect(screen.queryByTestId(BUTTON)).not.toBeInTheDocument();
  });

  it('does not refresh when the confirm dialog is cancelled', async () => {
    confirmSpy.mockReturnValue(false);
    await openNotification(notification('llm_catalog_update'));

    fireEvent.click(screen.getByTestId(BUTTON));

    expect(confirmSpy).toHaveBeenCalledTimes(1);
    expect(mockPost).not.toHaveBeenCalled();
  });

  it('confirms, refreshes, shows the result and marks the notification read', async () => {
    confirmSpy.mockReturnValue(true);
    mockPost.mockResolvedValue({
      data: {
        outcome: 'updated',
        version: '1.0.3',
        publication_sequence: 3,
        providers: 12,
        added: 1,
        skipped: [],
        backup: true,
      },
    });
    await openNotification(notification('llm_catalog_update'));

    fireEvent.click(screen.getByTestId(BUTTON));

    expect(
      await screen.findByText(
        'Built-in models refreshed to catalog 1.0.3 — 12 providers, 1 added disabled.'
      )
    ).toBeInTheDocument();
    expect(confirmSpy.mock.invocationCallOrder[0]).toBeLessThan(
      mockPost.mock.invocationCallOrder[0]
    );
    expect(mockPost).toHaveBeenCalledWith('/llm-providers/refresh');
    expect(mockPut).toHaveBeenCalledWith('/notifications/n-1', { status: 'read' });
  });

  it('shows the refusal and leaves the notification unread', async () => {
    confirmSpy.mockReturnValue(true);
    mockPost.mockRejectedValue(
      new Error('Request failed 409 - {"error":"The catalog manifest was refused."}')
    );
    await openNotification(notification('llm_catalog_update'));

    fireEvent.click(screen.getByTestId(BUTTON));

    expect(await screen.findByText('The catalog manifest was refused.')).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByTestId(BUTTON)).not.toBeInTheDocument());
    expect(mockPut).not.toHaveBeenCalled();
  });
});
