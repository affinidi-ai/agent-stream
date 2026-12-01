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
const mockPut = apiClient.put as jest.Mock;

const INSTALL = 'llm-refresh-update';
const BANNER = 'llm-update-banner';
const REVIEW_PATH = '/llm-providers/refresh/review';

const MISTRAL = {
  enum_value: 'mistral',
  name: 'Mistral',
  enabled: false,
  added_by_refresh: true,
  models: [{ name: 'M1', value: 'm1', enabled: false }],
};

const review = (mistralOn: boolean) => ({
  version: '1.0.4',
  version_id: 'agent-stream:4',
  new_model_count: mistralOn ? 3 : 2,
  providers: [
    {
      enum_value: 'openai',
      name: 'OpenAI',
      installed: true,
      switched_on: true,
      models: [
        { value: 'gpt-5', name: 'GPT-5' },
        { value: 'gpt-5-mini', name: 'GPT-5 mini' },
      ],
    },
    {
      enum_value: 'mistral',
      name: 'Mistral',
      installed: true,
      switched_on: mistralOn,
      models: [{ value: 'm2', name: 'M2' }],
    },
    {
      enum_value: 'newco',
      name: 'NewCo',
      installed: false,
      switched_on: false,
      models: [{ value: 'x1', name: 'X1' }],
    },
  ],
});

let mistralOn = false;

const serve = ({ waiting = true, later = false } = {}) => {
  mockGet.mockImplementation((url: string) => {
    if (url === '/llm-providers/refresh') {
      return Promise.resolve({
        data: {
          available: true,
          update_available: waiting,
          rollback_available: true,
          installed_version: '1.0.3',
          last_checked_at: '2026-12-01T08:00:00Z',
          waiting: waiting
            ? {
                version: '1.0.4',
                version_id: 'agent-stream:4',
                published_at: '2026-11-30T00:00:00Z',
              }
            : null,
          later,
        },
      });
    }
    if (url === REVIEW_PATH) {
      return Promise.resolve({ data: review(mistralOn) });
    }
    if (url === '/llm-providers/mistral') {
      return Promise.resolve({ data: MISTRAL });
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
    mistralOn = false;
    mockPermissions = { 'llm_catalog.edit': true };
    confirmSpy = jest.spyOn(window, 'confirm');
  });

  afterEach(() => {
    confirmSpy.mockRestore();
  });

  it('counts only new models from switched-on providers in the banner', async () => {
    serve();
    renderPage();

    expect(await screen.findByTestId(BANNER)).toHaveTextContent('Model list 1.0.4 is available.');
    expect(await screen.findByTestId('llm-update-count')).toHaveTextContent(
      '2 new models from providers you have switched on.'
    );
    expect(screen.getByTestId(INSTALL)).toHaveTextContent('Install');
    expect(screen.queryByTestId('llm-refresh-rollback')).not.toBeInTheDocument();
  });

  it('shows the installed model list version and when it was last checked', async () => {
    serve({ waiting: false });
    renderPage();

    expect(await screen.findByTestId('llm-catalog-version')).toHaveTextContent(
      'Model list 1.0.3 · last checked'
    );
  });

  it('hides the banner and fetches no review when no update is waiting', async () => {
    serve({ waiting: false });
    renderPage();

    await waitFor(() => expect(mockGet).toHaveBeenCalledWith('/llm-providers/refresh'));
    expect(screen.queryByTestId(BANNER)).not.toBeInTheDocument();
    expect(mockGet).not.toHaveBeenCalledWith(REVIEW_PATH);
  });

  it('hides the banner from a user without llm_catalog.edit', async () => {
    mockPermissions = {};
    serve();
    renderPage();

    await waitFor(() => expect(mockGet).toHaveBeenCalledWith('/llm-providers/refresh'));
    expect(screen.queryByTestId(BANNER)).not.toBeInTheDocument();
    expect(screen.queryByTestId('llm-catalog-version')).not.toBeInTheDocument();
  });

  it('keeps the banner hidden while the waiting model list is put off', async () => {
    serve({ later: true });
    renderPage();

    expect(await screen.findByTestId('llm-catalog-version')).toBeInTheDocument();
    expect(screen.queryByTestId(BANNER)).not.toBeInTheDocument();
    expect(mockGet).not.toHaveBeenCalledWith(REVIEW_PATH);
  });

  it('puts off the waiting model list with Later and hides the banner', async () => {
    serve();
    mockPost.mockResolvedValue({ data: { later_version_id: 'agent-stream:4' } });
    renderPage();

    fireEvent.click(await screen.findByTestId('llm-update-later-button'));

    await waitFor(() => expect(screen.queryByTestId(BANNER)).not.toBeInTheDocument());
    expect(mockPost).toHaveBeenCalledWith('/llm-providers/refresh/later', {
      version_id: 'agent-stream:4',
    });
  });

  it('keeps the banner when Later fails', async () => {
    serve();
    mockPost.mockRejectedValue(
      new Error(
        'Request failed 409 - {"error":"That model list is no longer the one waiting to be installed."}'
      )
    );
    renderPage();

    fireEvent.click(await screen.findByTestId('llm-update-later-button'));

    expect(await screen.findByTestId('llm-refresh-msg')).toHaveTextContent(
      'That model list is no longer the one waiting to be installed.'
    );
    expect(screen.getByTestId(BANNER)).toBeInTheDocument();
  });

  it('switches on a provider from the review with its models', async () => {
    serve();
    confirmSpy.mockReturnValue(true);
    mockPut.mockImplementation(() => {
      mistralOn = true;
      return Promise.resolve({ data: {} });
    });
    renderPage();

    fireEvent.click(await screen.findByTestId('llm-update-review-button'));
    expect(screen.getByTestId('llm-update-review')).toHaveTextContent('Model list 1.0.3');
    expect(screen.getByTestId('llm-update-provider-row-newco')).toHaveTextContent(
      'Added switched off when you install'
    );
    expect(screen.queryByTestId('llm-update-switch-on-button-openai')).not.toBeInTheDocument();

    fireEvent.click(await screen.findByTestId('llm-update-switch-on-button-mistral'));

    await waitFor(() =>
      expect(mockPut).toHaveBeenCalledWith('/llm-providers/mistral', {
        ...MISTRAL,
        enabled: true,
        models: [{ name: 'M1', value: 'm1', enabled: true }],
      })
    );
    expect(await screen.findByTestId('llm-update-count')).toHaveTextContent(
      '3 new models from providers you have switched on.'
    );
    expect(screen.queryByTestId('llm-update-switch-on-button-mistral')).not.toBeInTheDocument();
  });

  it('does not switch on a provider when the confirmation is cancelled', async () => {
    serve();
    confirmSpy.mockReturnValue(false);
    renderPage();

    fireEvent.click(await screen.findByTestId('llm-update-review-button'));
    fireEvent.click(await screen.findByTestId('llm-update-switch-on-button-mistral'));

    expect(mockPut).not.toHaveBeenCalled();
  });

  it('does not install when the confirmation is cancelled', async () => {
    serve();
    confirmSpy.mockReturnValue(false);
    renderPage();

    fireEvent.click(await screen.findByTestId(INSTALL));

    expect(confirmSpy).toHaveBeenCalled();
    expect(mockPost).not.toHaveBeenCalled();
  });

  it('installs after confirmation, shows the result and hides the banner', async () => {
    serve();
    confirmSpy.mockReturnValue(true);
    mockPost.mockResolvedValue({
      data: {
        outcome: 'updated',
        version: '1.0.4',
        publication_sequence: 4,
        providers: 12,
        added: 1,
        skipped: [],
        backup: true,
      },
    });
    renderPage();

    fireEvent.click(await screen.findByTestId(INSTALL));

    expect(mockPost).toHaveBeenCalledWith('/llm-providers/refresh');
    expect(await screen.findByTestId('llm-refresh-msg')).toHaveTextContent(
      'Built-in models refreshed to catalog 1.0.4 — 12 providers, 1 added disabled.'
    );
    expect(screen.queryByTestId(BANNER)).not.toBeInTheDocument();
    expect(screen.getByTestId('llm-catalog-version')).toHaveTextContent('Model list 1.0.4');
  });

  it('keeps the banner and shows the error when the install fails', async () => {
    serve();
    confirmSpy.mockReturnValue(true);
    mockPost.mockRejectedValue(
      new Error('Request failed 502 - {"error":"The catalog manifest was refused."}')
    );
    renderPage();

    fireEvent.click(await screen.findByTestId(INSTALL));

    expect(await screen.findByTestId('llm-refresh-msg')).toHaveTextContent(
      'The catalog manifest was refused.'
    );
    expect(screen.getByTestId(INSTALL)).toBeInTheDocument();
  });
});
