import React from 'react';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import '@testing-library/jest-dom';
import { MemoryRouter } from 'react-router-dom';
import LlmProvidersPage from '../LlmProvidersPage';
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

const UPDATE = 'llm-refresh-update';

const serve = (updateAvailable: boolean) => {
  mockGet.mockImplementation((url: string) => {
    if (url === '/llm-providers/refresh') {
      return Promise.resolve({
        data: { available: true, update_available: updateAvailable, rollback_available: true },
      });
    }
    if (url === '/llm-providers/custom') {
      return Promise.resolve({ data: { raw: '', providers: [] } });
    }
    return Promise.resolve({ data: { providers: [] } });
  });
};

const renderPage = () =>
  render(
    <MemoryRouter>
      <LlmProvidersPage />
    </MemoryRouter>
  );

describe('LlmProvidersPage', () => {
  let confirmSpy: jest.SpyInstance;

  beforeEach(() => {
    jest.clearAllMocks();
    mockPermissions = { 'llm_catalog.edit': true };
    confirmSpy = jest.spyOn(window, 'confirm');
  });

  afterEach(() => {
    confirmSpy.mockRestore();
  });

  it('shows Updates available, and no rollback button, when an update is pending', async () => {
    serve(true);
    renderPage();

    expect(await screen.findByTestId(UPDATE)).toHaveTextContent('Updates available');
    expect(screen.queryByTestId('llm-refresh-rollback')).not.toBeInTheDocument();
    expect(screen.queryByText('Restore previous model list')).not.toBeInTheDocument();
  });

  it('hides Updates available when no update is pending', async () => {
    serve(false);
    renderPage();

    await waitFor(() => expect(mockGet).toHaveBeenCalledWith('/llm-providers/refresh'));
    expect(screen.queryByTestId(UPDATE)).not.toBeInTheDocument();
  });

  it('hides Updates available from a user without llm_catalog.edit', async () => {
    mockPermissions = {};
    serve(true);
    renderPage();

    await waitFor(() => expect(mockGet).toHaveBeenCalledWith('/llm-providers/refresh'));
    expect(screen.queryByTestId(UPDATE)).not.toBeInTheDocument();
  });

  it('does not refresh when the confirmation is cancelled', async () => {
    serve(true);
    confirmSpy.mockReturnValue(false);
    renderPage();

    fireEvent.click(await screen.findByTestId(UPDATE));

    expect(confirmSpy).toHaveBeenCalled();
    expect(mockPost).not.toHaveBeenCalled();
  });

  it('refreshes after confirmation, shows the result and hides the button', async () => {
    serve(true);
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
    renderPage();

    fireEvent.click(await screen.findByTestId(UPDATE));

    expect(mockPost).toHaveBeenCalledWith('/llm-providers/refresh');
    expect(await screen.findByTestId('llm-refresh-msg')).toHaveTextContent(
      'Built-in models refreshed to catalog 1.0.3 — 12 providers, 1 added disabled.'
    );
    expect(screen.queryByTestId(UPDATE)).not.toBeInTheDocument();
  });

  it('keeps the button and shows the error when the refresh fails', async () => {
    serve(true);
    confirmSpy.mockReturnValue(true);
    mockPost.mockRejectedValue(
      new Error('Request failed 502 - {"error":"The catalog manifest was refused."}')
    );
    renderPage();

    fireEvent.click(await screen.findByTestId(UPDATE));

    expect(await screen.findByTestId('llm-refresh-msg')).toHaveTextContent(
      'The catalog manifest was refused.'
    );
    expect(screen.getByTestId(UPDATE)).toBeInTheDocument();
  });
});
