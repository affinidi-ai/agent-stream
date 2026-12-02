import React from 'react';
import { render, screen, waitFor } from '@testing-library/react';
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

const STATUS_PATH = '/llm-providers/refresh';

const serveResponse = (url: string, { installedVersion = '1.0.3' as string | null } = {}) => {
  if (url === STATUS_PATH) {
    return Promise.resolve({
      data: {
        available: true,
        rollback_available: true,
        installed_version: installedVersion,
        last_checked_at: '2026-12-01T08:00:00Z',
      },
    });
  }
  if (url === '/llm-providers/custom') {
    return Promise.resolve({ data: { raw: '', providers: [] } });
  }
  return Promise.resolve({ data: { providers: [] } });
};

const serve = (options: { installedVersion?: string | null } = {}) => {
  mockGet.mockImplementation((url: string) => serveResponse(url, options));
};

const renderPage = () =>
  render(
    <MemoryRouter>
      <LlmProvidersPage />
    </MemoryRouter>
  );

describe('LlmProvidersPage', () => {
  beforeEach(() => {
    jest.clearAllMocks();
    mockPermissions = { 'llm_catalog.edit': true };
  });

  it('shows the installed model list version and when it was last checked', async () => {
    serve();
    renderPage();

    expect(await screen.findByTestId('llm-catalog-version')).toHaveTextContent(
      'Model list 1.0.3 · checked'
    );
  });

  it('leaves the version out when the installed model list is unknown', async () => {
    serve({ installedVersion: null });
    renderPage();

    const text = await screen.findByTestId('llm-catalog-version');
    expect(text).toHaveTextContent(/^Model list checked /);
    expect(text).not.toHaveTextContent('unknown');
  });

  it('offers no manual update, review or install of the model list', async () => {
    serve();
    renderPage();

    await screen.findByTestId('llm-catalog-version');
    expect(screen.queryByTestId('llm-update-available-button')).not.toBeInTheDocument();
    expect(screen.queryByText('Update available')).not.toBeInTheDocument();
    expect(screen.queryByTestId('llm-update-changes-button')).not.toBeInTheDocument();
    expect(screen.queryByTestId('llm-update-drawer')).not.toBeInTheDocument();
    expect(mockGet).not.toHaveBeenCalledWith('/llm-providers/refresh/review');
    expect(mockPost).not.toHaveBeenCalled();
  });

  it('hides the model list version from a user without llm_catalog.edit', async () => {
    mockPermissions = {};
    serve();
    renderPage();

    await waitFor(() => expect(mockGet).toHaveBeenCalledWith(STATUS_PATH));
    expect(screen.queryByTestId('llm-catalog-version')).not.toBeInTheDocument();
  });
});
