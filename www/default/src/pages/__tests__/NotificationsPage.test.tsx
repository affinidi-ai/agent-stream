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

type Outcome = 'available' | 'installed' | 'held_back' | 'failed';

const SURFACES_LINK = 'notification-model-list-link';
const INSTALL_NOTICE = 'notification-model-list-install-notice';
const MODELS_PAGE_LINK = 'notification-models-page-link';

const MESSAGE = 'Model list 1.0.3, published 2026-11-19, was not installed.';

const notification = (outcome: Outcome, link?: string) => ({
  id: 'n-1',
  title: 'Model list 1.0.3',
  message: MESSAGE,
  notification_type: 'system',
  metadata: {
    action: 'llm_catalog_update',
    outcome,
    version: '1.0.3',
    publication_sequence: 3,
    ...(outcome === 'held_back' ? { reason: 'retirement' } : {}),
    ...(link !== undefined ? { link } : {}),
  },
  status: 'new',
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

describe('NotificationsPage model list update', () => {
  beforeEach(() => {
    jest.clearAllMocks();
  });

  describe.each([
    ['with llm_catalog.edit', { 'llm_catalog.edit': true }],
    ['without llm_catalog.edit', {}],
  ])('a user %s', (_label, permissions: Record<string, boolean>) => {
    beforeEach(() => {
      mockPermissions = permissions;
    });

    it.each<Outcome>(['installed', 'held_back', 'failed'])(
      'sees only the title and text for outcome %s',
      async outcome => {
        await openNotification(notification(outcome));

        expect(screen.getAllByText(MESSAGE).length).toBeGreaterThan(0);
        expect(screen.queryByTestId(SURFACES_LINK)).not.toBeInTheDocument();
        expect(screen.queryByTestId(INSTALL_NOTICE)).not.toBeInTheDocument();
        expect(mockPost).not.toHaveBeenCalled();
      }
    );

    it('sees a Go to LLM Surfaces link when the notification carries one', async () => {
      await openNotification(notification('installed', '/llm'));

      const link = screen.getByTestId(SURFACES_LINK);
      expect(link).toHaveTextContent('Go to LLM Surfaces');
      expect(link).toHaveAttribute('href', '/llm');
      const paragraph = screen.getByText(
        (_, element) =>
          element?.tagName === 'P' && element.textContent === `${MESSAGE} Go to LLM Surfaces`
      );
      expect(paragraph).toContainElement(link);
    });
  });

  it('points an llm_catalog.edit holder to the Models page to install an available list', async () => {
    mockPermissions = { 'llm_catalog.edit': true };
    await openNotification(notification('available'));

    expect(screen.getByTestId(INSTALL_NOTICE)).toHaveTextContent(
      'Review what this model list changes, then install it from the Models page.'
    );
    const link = screen.getByTestId(MODELS_PAGE_LINK);
    expect(link).toHaveTextContent('Install it');
    expect(link).toHaveAttribute('href', '/llm-providers?tab=built-in');
    expect(mockPost).not.toHaveBeenCalled();
  });

  it('shows no install notice for an available list to a user without llm_catalog.edit', async () => {
    mockPermissions = {};
    await openNotification(notification('available'));

    expect(screen.getAllByText(MESSAGE).length).toBeGreaterThan(0);
    expect(screen.queryByTestId(INSTALL_NOTICE)).not.toBeInTheDocument();
    expect(screen.queryByTestId(MODELS_PAGE_LINK)).not.toBeInTheDocument();
  });

  it.each(['//evil', 'https://x'])('renders no link for the off-dashboard link %s', async link => {
    mockPermissions = {};
    await openNotification(notification('installed', link));

    expect(screen.queryByTestId(SURFACES_LINK)).not.toBeInTheDocument();
    expect(screen.queryByText('Go to LLM Surfaces')).not.toBeInTheDocument();
  });
});

const LIFECYCLE_LINK = 'notification-model-lifecycle-link';

const lifecycleNotice = (configUrl?: string) => ({
  id: 'n-2',
  title: 'Surface Support uses a deprecated model',
  message: 'Surface Support uses gpt-old, which retires on 2027-01-15.',
  notification_type: 'system',
  metadata: {
    action: 'model_lifecycle',
    model: 'gpt-old',
    ...(configUrl !== undefined ? { config_url: configUrl } : {}),
  },
  status: 'new',
  created_at: '2026-11-30T00:00:00Z',
  updated_at: '2026-11-30T00:00:00Z',
});

const openLifecycleNotice = async (served: ReturnType<typeof lifecycleNotice>) => {
  mockGet.mockResolvedValue({ data: [served] });
  render(
    <MemoryRouter>
      <NotificationsPage />
    </MemoryRouter>
  );
  fireEvent.click(await screen.findByText(served.title));
};

describe('NotificationsPage model lifecycle notice', () => {
  beforeEach(() => {
    jest.clearAllMocks();
    mockPermissions = {};
  });

  it('links Open configuration to a dashboard config_url', async () => {
    await openLifecycleNotice(lifecycleNotice('/llm/p1?model_ref=%2Fjudge%2Fllm%2Fmodel'));

    const link = screen.getByTestId(LIFECYCLE_LINK);
    expect(link).toHaveTextContent('Open configuration');
    expect(link).toHaveAttribute('href', '/llm/p1?model_ref=%2Fjudge%2Fllm%2Fmodel');
  });

  it.each([undefined, '//evil.example/x', 'https://evil.example'])(
    'renders no Open configuration link for config_url %s',
    async configUrl => {
      await openLifecycleNotice(lifecycleNotice(configUrl));

      expect(screen.queryByTestId(LIFECYCLE_LINK)).not.toBeInTheDocument();
      expect(screen.queryByText('Open configuration')).not.toBeInTheDocument();
    }
  );
});
