import React from 'react';
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import '@testing-library/jest-dom';
import { MemoryRouter } from 'react-router-dom';
import LlmProvidersPage from '../LlmProvidersPage';
import {
  AUTO_INSTALL_POLLS,
  AUTO_INSTALL_POLL_MS,
  STALE_REVIEW_TEXT,
  STATUS_POLL_MS,
} from '../LlmProvidersPage/updateReview';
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

const STATUS_PATH = '/llm-providers/refresh';
const MODE_PATH = '/llm-providers/refresh/mode';
const REVIEW_PATH = '/llm-providers/refresh/review';
const MODE_STRIP = 'llm-update-mode';
const MANUAL = 'llm-update-mode-manual';
const AUTOMATIC = 'llm-update-mode-automatic';
const UPDATE_BUTTON = 'llm-update-available-button';
const DRAWER = 'llm-update-drawer';
const INSTALL = 'llm-refresh-update';
const CHANGES_BUTTON = 'llm-update-changes-button';

const PENDING = {
  version: '1.0.4',
  version_id: 'agent-stream:4',
  published_at: '2026-11-30T00:00:00Z',
};

const REVIEW = {
  version: '1.0.4',
  version_id: 'agent-stream:4',
  publication_sequence: 4,
  sha256: 'a'.repeat(64),
  new_model_count: 2,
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
      switched_on: false,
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
  removed_models: [
    {
      provider: 'openai',
      provider_name: 'OpenAI',
      value: 'o4-mini',
      name: 'o4-mini',
      status: 'deprecated' as const,
      retires_at: '2027-01-15T00:00:00Z',
    },
  ],
  affected_pipes: [
    {
      tenant_id: null,
      pipe_id: 's1',
      pipe_name: 'Support triage',
      references: [
        {
          model: 'o4-mini',
          kind: 'provider',
          path: '/pipe_type/provider/model',
          provider_type: 'openai',
          status: 'deprecated' as const,
          retires_at: '2027-01-15T00:00:00Z',
          config_url: '/llm/s1?model_ref=%2Fpipe_type%2Fprovider%2Fmodel',
        },
      ],
    },
  ],
};

interface ServeOptions {
  available?: boolean;
  installedVersion?: string | null;
  mode?: 'manual' | 'automatic';
  pending?: typeof PENDING | null;
}

const statusBody = ({
  available = true,
  installedVersion = '1.0.3',
  mode = 'manual',
  pending = PENDING,
}: ServeOptions = {}) => ({
  available,
  rollback_available: true,
  installed_version: installedVersion,
  last_checked_at: '2026-12-01T08:00:00Z',
  update_mode: mode,
  pending,
});

const serveResponse = (url: string, options: ServeOptions = {}) => {
  if (url === STATUS_PATH) {
    return Promise.resolve({ data: statusBody(options) });
  }
  if (url === REVIEW_PATH) {
    return Promise.resolve({ data: REVIEW });
  }
  if (url === '/llm-providers/custom') {
    return Promise.resolve({ data: { raw: '', providers: [] } });
  }
  return Promise.resolve({ data: { providers: [] } });
};

const serve = (options: ServeOptions = {}) => {
  mockGet.mockImplementation((url: string) => serveResponse(url, options));
};

const serveReview = (review: object) => {
  mockGet.mockImplementation((url: string) =>
    url === REVIEW_PATH ? Promise.resolve({ data: review }) : serveResponse(url)
  );
};

const renderPage = () =>
  render(
    <MemoryRouter>
      <LlmProvidersPage />
    </MemoryRouter>
  );

const reviewCalls = () => mockGet.mock.calls.filter(([url]) => url === REVIEW_PATH).length;

const openDrawer = async () => {
  fireEvent.click(await screen.findByTestId(UPDATE_BUTTON));
  await waitFor(() => expect(mockGet).toHaveBeenCalledWith(REVIEW_PATH));
  const drawer = await screen.findByTestId(DRAWER);
  await screen.findByTestId('llm-update-count');
  return drawer;
};

describe('LlmProvidersPage', () => {
  beforeEach(() => {
    jest.clearAllMocks();
    mockPermissions = { 'llm_catalog.edit': true, 'pipes.view': true };
  });

  describe('model list version', () => {
    it('shows the installed model list version and when it was last checked', async () => {
      serve({ pending: null });
      renderPage();

      expect(await screen.findByTestId('llm-catalog-version')).toHaveTextContent(
        'Model list 1.0.3 · checked'
      );
    });

    it('leaves the version out when the installed model list is unknown', async () => {
      serve({ installedVersion: null, pending: null });
      renderPage();

      const text = await screen.findByTestId('llm-catalog-version');
      expect(text).toHaveTextContent(/^Model list checked /);
      expect(text).not.toHaveTextContent('unknown');
    });
  });

  describe('update mode toggle', () => {
    it('shows the current mode to an llm_catalog.edit holder', async () => {
      serve({ pending: null });
      renderPage();

      expect(await screen.findByLabelText('Manual')).toBeChecked();
      expect(screen.getByLabelText('Automatic')).not.toBeChecked();
      expect(screen.getByTestId('llm-update-mode-description')).toHaveTextContent(
        'Choose how new model list updates are applied when they become available.'
      );
    });

    it('hides the toggle and the version from a user without llm_catalog.edit', async () => {
      mockPermissions = {};
      serve();
      renderPage();

      await waitFor(() => expect(mockGet).toHaveBeenCalledWith(STATUS_PATH));
      expect(screen.queryByTestId(MODE_STRIP)).not.toBeInTheDocument();
      expect(screen.queryByTestId('llm-catalog-version')).not.toBeInTheDocument();
      expect(screen.queryByTestId(UPDATE_BUTTON)).not.toBeInTheDocument();
      expect(mockGet).not.toHaveBeenCalledWith(REVIEW_PATH);
    });

    it('hides the toggle when no refresh source is configured', async () => {
      serve({ available: false, pending: null });
      renderPage();

      await waitFor(() => expect(mockGet).toHaveBeenCalledWith(STATUS_PATH));
      expect(screen.queryByTestId(MODE_STRIP)).not.toBeInTheDocument();
      expect(screen.queryByTestId(UPDATE_BUTTON)).not.toBeInTheDocument();
    });

    it('switches to automatic through the mode route and shows the new mode', async () => {
      serve({ pending: null });
      mockPut.mockResolvedValue({ data: statusBody({ mode: 'automatic', pending: null }) });
      renderPage();

      fireEvent.click(await screen.findByTestId(AUTOMATIC));

      expect(mockPut).toHaveBeenCalledWith(MODE_PATH, { update_mode: 'automatic' });
      await waitFor(() => expect(screen.getByTestId(AUTOMATIC)).toBeChecked());
    });

    it('switches back to manual', async () => {
      serve({ mode: 'automatic', pending: null });
      mockPut.mockResolvedValue({ data: statusBody({ mode: 'manual', pending: null }) });
      renderPage();

      fireEvent.click(await screen.findByTestId(MANUAL));

      expect(mockPut).toHaveBeenCalledWith(MODE_PATH, { update_mode: 'manual' });
      await waitFor(() => expect(screen.getByTestId(MANUAL)).toBeChecked());
    });

    describe('switch to automatic with a list pending', () => {
      beforeEach(() => jest.useFakeTimers());
      afterEach(() => jest.useRealTimers());

      const poll = async (times = 1) => {
        for (let i = 0; i < times; i += 1) {
          await act(async () => {
            jest.advanceTimersByTime(AUTO_INSTALL_POLL_MS);
          });
        }
      };

      it('follows the background install, then shows the installed list', async () => {
        let installed = false;
        mockGet.mockImplementation((url: string) =>
          serveResponse(
            url,
            installed ? { mode: 'automatic', installedVersion: '1.0.4', pending: null } : {}
          )
        );
        mockPut.mockResolvedValue({ data: statusBody({ mode: 'automatic' }) });
        renderPage();

        fireEvent.click(await screen.findByTestId(AUTOMATIC));

        expect(await screen.findByTestId('llm-auto-install-msg')).toHaveTextContent(
          'Installing model list 1.0.4…'
        );
        const providerCalls = mockGet.mock.calls.filter(([url]) => url === '/llm-providers').length;
        installed = true;
        await poll();

        await waitFor(() =>
          expect(screen.queryByTestId('llm-auto-install-msg')).not.toBeInTheDocument()
        );
        expect(screen.getByTestId('llm-catalog-version')).toHaveTextContent('Model list 1.0.4');
        expect(screen.queryByTestId('llm-auto-install-held')).not.toBeInTheDocument();
        expect(mockGet.mock.calls.filter(([url]) => url === '/llm-providers').length).toBe(
          providerCalls + 1
        );
      });

      it('says the list is not installed when it stays pending', async () => {
        mockGet.mockImplementation((url: string) =>
          serveResponse(
            url,
            url === STATUS_PATH && mockPut.mock.calls.length ? { mode: 'automatic' } : {}
          )
        );
        mockPut.mockResolvedValue({ data: statusBody({ mode: 'automatic' }) });
        renderPage();

        fireEvent.click(await screen.findByTestId(AUTOMATIC));
        await screen.findByTestId('llm-auto-install-msg');
        await poll(AUTO_INSTALL_POLLS);

        expect(await screen.findByTestId('llm-auto-install-held')).toHaveTextContent(
          'Model list 1.0.4 is not installed yet.'
        );
        expect(screen.queryByTestId('llm-auto-install-msg')).not.toBeInTheDocument();
      });

      it('does not follow an install when nothing is pending', async () => {
        serve({ pending: null });
        mockPut.mockResolvedValue({ data: statusBody({ mode: 'automatic', pending: null }) });
        renderPage();

        fireEvent.click(await screen.findByTestId(AUTOMATIC));
        await waitFor(() => expect(screen.getByTestId(AUTOMATIC)).toBeChecked());

        expect(screen.queryByTestId('llm-auto-install-msg')).not.toBeInTheDocument();
      });
    });

    it('keeps the mode and shows the error when the change fails', async () => {
      serve({ pending: null });
      mockPut.mockRejectedValue(new Error('Request failed 403 - {"error":"Forbidden."}'));
      renderPage();

      fireEvent.click(await screen.findByTestId(AUTOMATIC));

      expect(await screen.findByTestId('llm-update-mode-error')).toHaveTextContent('Forbidden.');
      expect(screen.getByTestId(MANUAL)).toBeChecked();
    });
  });

  describe('Update available', () => {
    it('shows the button with the pending version in manual mode', async () => {
      serve();
      renderPage();

      expect(await screen.findByTestId(UPDATE_BUTTON)).toHaveTextContent(
        `Update available · ${PENDING.version}`
      );
      expect(screen.queryByTestId(DRAWER)).not.toBeInTheDocument();
      expect(mockGet).not.toHaveBeenCalledWith(REVIEW_PATH);
    });

    describe('while the page stays open', () => {
      beforeEach(() => jest.useFakeTimers());
      afterEach(() => jest.useRealTimers());

      it('shows the button once a later status check finds a pending list', async () => {
        let pending: typeof PENDING | null = null;
        mockGet.mockImplementation((url: string) => serveResponse(url, { pending }));
        renderPage();
        await screen.findByTestId(MODE_STRIP);
        expect(screen.queryByTestId(UPDATE_BUTTON)).not.toBeInTheDocument();

        pending = PENDING;
        await act(async () => {
          jest.advanceTimersByTime(STATUS_POLL_MS);
        });

        expect(await screen.findByTestId(UPDATE_BUTTON)).toHaveTextContent(
          `Update available · ${PENDING.version}`
        );
      });

      it('reloads the providers once a status check finds a list installed elsewhere', async () => {
        let installedVersion = '1.0.3';
        mockGet.mockImplementation((url: string) =>
          serveResponse(url, { installedVersion, pending: null })
        );
        renderPage();
        await screen.findByTestId(MODE_STRIP);
        const providerCalls = () =>
          mockGet.mock.calls.filter(([url]) => url === '/llm-providers').length;
        const before = providerCalls();

        await act(async () => {
          jest.advanceTimersByTime(STATUS_POLL_MS);
        });
        expect(providerCalls()).toBe(before);

        installedVersion = '1.0.4';
        await act(async () => {
          jest.advanceTimersByTime(STATUS_POLL_MS);
        });

        await waitFor(() => expect(providerCalls()).toBe(before + 1));
        expect(screen.getByTestId('llm-catalog-version')).toHaveTextContent('Model list 1.0.4');
      });

      it.each([
        ['the first list is installed', null, '1.0.0'],
        ['the installed list is removed', '1.0.3', null],
      ])(
        'reloads the providers once a status check finds %s elsewhere',
        async (_case, from: string | null, to: string | null) => {
          let installedVersion = from;
          mockGet.mockImplementation((url: string) =>
            serveResponse(url, { installedVersion, pending: null })
          );
          renderPage();
          await screen.findByTestId(MODE_STRIP);
          const providerCalls = () =>
            mockGet.mock.calls.filter(([url]) => url === '/llm-providers').length;
          const before = providerCalls();

          await act(async () => {
            jest.advanceTimersByTime(STATUS_POLL_MS);
          });
          expect(providerCalls()).toBe(before);

          installedVersion = to;
          await act(async () => {
            jest.advanceTimersByTime(STATUS_POLL_MS);
          });

          await waitFor(() => expect(providerCalls()).toBe(before + 1));
        }
      );

      it('does not poll the status for a user without llm_catalog.edit', async () => {
        mockPermissions = {};
        serve();
        renderPage();
        await waitFor(() => expect(mockGet).toHaveBeenCalledWith(STATUS_PATH));
        const statusCalls = mockGet.mock.calls.filter(([url]) => url === STATUS_PATH).length;

        await act(async () => {
          jest.advanceTimersByTime(STATUS_POLL_MS * 2);
        });

        expect(mockGet.mock.calls.filter(([url]) => url === STATUS_PATH).length).toBe(statusCalls);
      });
    });

    it('hides the button and fetches no review in automatic mode', async () => {
      serve({ mode: 'automatic' });
      renderPage();

      await screen.findByTestId(MODE_STRIP);
      expect(screen.queryByTestId(UPDATE_BUTTON)).not.toBeInTheDocument();
      expect(screen.queryByTestId(DRAWER)).not.toBeInTheDocument();
      expect(mockGet).not.toHaveBeenCalledWith(REVIEW_PATH);
    });

    it('hides the button and fetches no review when nothing is pending', async () => {
      serve({ pending: null });
      renderPage();

      await screen.findByTestId(MODE_STRIP);
      expect(screen.queryByTestId(UPDATE_BUTTON)).not.toBeInTheDocument();
      expect(mockGet).not.toHaveBeenCalledWith(REVIEW_PATH);
    });

    it('hides the button once the mode switches to automatic', async () => {
      serve();
      mockPut.mockResolvedValue({ data: statusBody({ mode: 'automatic' }) });
      renderPage();

      await screen.findByTestId(UPDATE_BUTTON);
      fireEvent.click(screen.getByTestId(AUTOMATIC));

      await waitFor(() => expect(screen.queryByTestId(UPDATE_BUTTON)).not.toBeInTheDocument());
    });
  });

  describe('review drawer', () => {
    it('opens with the summary and the new models by provider', async () => {
      serve();
      renderPage();

      const drawer = await openDrawer();

      expect(drawer).toHaveTextContent('Model list 1.0.4 is ready to install');
      expect(drawer).toHaveTextContent('you have 1.0.3');
      expect(screen.getByTestId('llm-update-count')).toHaveTextContent('2');
      expect(screen.getByTestId('llm-update-new-provider-count')).toHaveTextContent('1');
      const openaiChips = within(screen.getByRole('list', { name: 'OpenAI new models' }));
      expect(openaiChips.getAllByRole('listitem').map(chip => chip.textContent)).toEqual([
        'gpt-5New',
        'gpt-5-miniNew',
      ]);
      expect(screen.getByTestId('llm-update-not-used')).toHaveTextContent(
        "1 new model for providers you don't use"
      );
      expect(screen.getByTestId('llm-update-provider-row-newco')).toHaveTextContent(
        'Arrives disabled'
      );
      const newcoChips = within(screen.getByRole('list', { name: 'NewCo new models' }));
      expect(newcoChips.getAllByRole('listitem').map(chip => chip.textContent)).toEqual(['x1New']);
      expect(screen.getByTestId(INSTALL)).toHaveTextContent('Install model list 1.0.4');
    });

    it('reloads the review each time the drawer opens', async () => {
      serve();
      renderPage();
      await openDrawer();
      expect(reviewCalls()).toBe(1);

      fireEvent.click(screen.getByTestId('llm-update-not-now-button'));
      await waitFor(() => expect(screen.queryByTestId(DRAWER)).not.toBeInTheDocument());
      await openDrawer();

      expect(reviewCalls()).toBe(2);
    });

    it('retries a failed review when the drawer is opened again', async () => {
      let failing = true;
      mockGet.mockImplementation((url: string) =>
        url === REVIEW_PATH && failing
          ? Promise.reject(new Error('Request failed 502 - {"error":"The source is down."}'))
          : serveResponse(url)
      );
      renderPage();
      fireEvent.click(await screen.findByTestId(UPDATE_BUTTON));
      expect(await screen.findByTestId('llm-update-review-error')).toHaveTextContent(
        'The source is down.'
      );
      expect(screen.getByTestId(INSTALL)).toBeDisabled();

      failing = false;
      fireEvent.click(screen.getByTestId('llm-update-not-now-button'));
      await waitFor(() => expect(screen.queryByTestId(DRAWER)).not.toBeInTheDocument());
      await openDrawer();

      expect(screen.queryByTestId('llm-update-review-error')).not.toBeInTheDocument();
      expect(screen.getByTestId(INSTALL)).toBeEnabled();
    });

    it('lists the models being removed and the Surfaces that use them', async () => {
      serve();
      renderPage();
      await openDrawer();

      expect(screen.getByTestId('llm-update-removed-count')).toHaveTextContent(
        '1model being removed'
      );
      expect(screen.getByTestId('llm-update-affected-count')).toHaveTextContent(
        '1Surface affected'
      );
      expect(screen.getByTestId('llm-update-removed-row-openai-o4-mini')).toHaveTextContent(
        'It will be removed on 15 Jan 2027.'
      );
      expect(screen.getByTestId('llm-update-affected-group-openai-o4-mini')).toHaveTextContent(
        'o4-mini · OpenAI · 15 Jan 2027 · 1 Surface'
      );
      expect(screen.getByTestId('llm-update-affected-row-s1')).toHaveTextContent('Support triage');
      expect(screen.getByTestId('llm-update-affected-open-s1')).toHaveAttribute(
        'href',
        '/llm/s1?model_ref=%2Fpipe_type%2Fprovider%2Fmodel&view=canvas'
      );
    });

    it('shows the first models of a long list and the rest on request', async () => {
      const many = Array.from({ length: 15 }, (_, i) => ({ value: `m${i}`, name: `M${i}` }));
      const removed = Array.from({ length: 7 }, (_, i) => ({
        ...REVIEW.removed_models[0],
        value: `old${i}`,
        name: `old${i}`,
        retires_at: `2027-0${i + 1}-15T00:00:00Z`,
      }));
      serveReview({
        ...REVIEW,
        providers: [{ ...REVIEW.providers[0], models: many }],
        removed_models: removed,
      });
      renderPage();
      await openDrawer();

      const chips = () =>
        within(screen.getByRole('list', { name: 'OpenAI new models' })).getAllByRole('listitem');
      expect(chips()).toHaveLength(13);
      const toggle = screen.getByTestId('llm-update-provider-toggle-openai');
      expect(toggle).toHaveTextContent('and 3 more');
      fireEvent.click(toggle);
      expect(chips()).toHaveLength(16);
      expect(toggle).toHaveTextContent('Show fewer');

      expect(screen.getByTestId('llm-update-removed-summary')).toHaveTextContent(
        '7 models are being removed. The earliest is 15 Jan 2027.'
      );
      expect(screen.queryByTestId('llm-update-removed-row-openai-old5')).not.toBeInTheDocument();
      fireEvent.click(screen.getByTestId('llm-update-removed-toggle'));
      expect(screen.getByTestId('llm-update-removed-row-openai-old6')).toBeInTheDocument();
    });

    it('lists a model the list omits as being removed by the install', async () => {
      const omitted = {
        provider: 'openai',
        provider_name: 'OpenAI',
        value: 'gone',
        name: 'Gone',
        status: 'retired' as const,
        omitted: true,
      };
      serveReview({ ...REVIEW, removed_models: [omitted, ...REVIEW.removed_models] });
      renderPage();
      await openDrawer();

      const row = screen.getByTestId('llm-update-removed-row-openai-gone');
      expect(row).toHaveTextContent('Not in list');
      expect(row).toHaveTextContent(
        'The list omits it, so installing the list removes it from the catalog.'
      );
      expect(screen.getByTestId('llm-update-removed-count')).toHaveTextContent('2');
      const listed = screen.getByTestId(
        `llm-update-removed-row-openai-${REVIEW.removed_models[0].value}`
      );
      expect(listed).not.toHaveTextContent('Not in list');
    });

    it('says no Surface is affected when none uses a model being removed', async () => {
      serveReview({ ...REVIEW, affected_pipes: [] });
      renderPage();
      await openDrawer();

      expect(screen.getByTestId('llm-update-affected-none')).toHaveTextContent(
        'No Surface you can view uses these models.'
      );
      expect(screen.getByTestId('llm-update-affected-count')).toHaveTextContent(
        '0Surfaces affected'
      );
    });

    it('says the review cannot list Surfaces for an editor without pipes.view', async () => {
      mockPermissions = { 'llm_catalog.edit': true };
      serveReview({ ...REVIEW, affected_pipes: [] });
      renderPage();
      await openDrawer();

      expect(screen.getByTestId('llm-update-affected-unavailable')).toHaveTextContent(
        "You can't view Surfaces"
      );
      expect(screen.queryByTestId('llm-update-affected-none')).not.toBeInTheDocument();
      expect(screen.getByTestId('llm-update-affected-count')).toHaveTextContent('–');
    });

    it('tags new models that are already deprecated or retired', async () => {
      serveReview({
        ...REVIEW,
        providers: [
          {
            ...REVIEW.providers[0],
            models: [
              { value: 'gpt-5', name: 'GPT-5', status: 'active' },
              { value: 'gpt-4.5', name: 'GPT-4.5', status: 'deprecated' },
              { value: 'gpt-4', name: 'GPT-4', status: 'retired' },
            ],
          },
        ],
      });
      renderPage();
      await openDrawer();

      const chips = within(screen.getByRole('list', { name: 'OpenAI new models' }));
      expect(chips.getAllByRole('listitem').map(chip => chip.textContent)).toEqual([
        'gpt-5New',
        'gpt-4.5New · Deprecated',
        'gpt-4New · Retired',
      ]);
    });

    it('closes the drawer from its close button', async () => {
      serve();
      renderPage();
      await openDrawer();

      fireEvent.click(screen.getByTestId('llm-update-drawer-close-button'));

      await waitFor(() => expect(screen.queryByTestId(DRAWER)).not.toBeInTheDocument());
    });

    it('shows no removal sections when the list removes nothing', async () => {
      serveReview({ ...REVIEW, removed_models: [], affected_pipes: [] });
      renderPage();
      await openDrawer();

      expect(screen.queryByTestId('llm-update-removed')).not.toBeInTheDocument();
      expect(screen.queryByTestId('llm-update-affected')).not.toBeInTheDocument();
    });

    it('drops a review of another list and reloads the status', async () => {
      serveReview({ ...REVIEW, version: '1.0.5', version_id: 'agent-stream:5' });
      renderPage();

      fireEvent.click(await screen.findByTestId(UPDATE_BUTTON));

      expect(await screen.findByTestId('llm-update-review-error')).toHaveTextContent(
        STALE_REVIEW_TEXT
      );
      expect(screen.getByTestId(INSTALL)).toBeDisabled();
      expect(screen.queryByTestId('llm-update-count')).not.toBeInTheDocument();
      await waitFor(() =>
        expect(mockGet.mock.calls.filter(([url]) => url === STATUS_PATH).length).toBe(2)
      );
    });

    it('closes with Not now without installing', async () => {
      serve();
      renderPage();
      await openDrawer();

      fireEvent.click(screen.getByTestId('llm-update-not-now-button'));

      await waitFor(() => expect(screen.queryByTestId(DRAWER)).not.toBeInTheDocument());
      expect(mockPost).not.toHaveBeenCalled();
      expect(screen.getByTestId(UPDATE_BUTTON)).toBeInTheDocument();
    });

    it('installs, refreshes the status, then shows What changed', async () => {
      let installed = false;
      mockGet.mockImplementation((url: string) =>
        serveResponse(url, installed ? { installedVersion: '1.0.4', pending: null } : {})
      );
      mockPost.mockImplementation(() => {
        installed = true;
        return Promise.resolve({
          data: {
            outcome: 'updated',
            version: '1.0.4',
            publication_sequence: 4,
            providers: 12,
            added: 1,
            skipped: [],
            refused: [],
            backup: true,
          },
        });
      });
      renderPage();
      await openDrawer();
      const statusCalls = mockGet.mock.calls.filter(([url]) => url === STATUS_PATH).length;

      fireEvent.click(screen.getByTestId(INSTALL));

      expect(mockPost).toHaveBeenCalledWith(STATUS_PATH, {
        version_id: PENDING.version_id,
        publication_sequence: REVIEW.publication_sequence,
        sha256: REVIEW.sha256,
      });
      expect(await screen.findByTestId('llm-refresh-msg')).toHaveTextContent(
        'Built-in models refreshed to catalog 1.0.4 — 12 providers, 1 added disabled.'
      );
      expect(screen.getByTestId('llm-refresh-dismiss-button')).toBeInTheDocument();
      await waitFor(() =>
        expect(mockGet.mock.calls.filter(([url]) => url === STATUS_PATH).length).toBeGreaterThan(
          statusCalls
        )
      );
      expect(screen.queryByTestId(UPDATE_BUTTON)).not.toBeInTheDocument();
      expect(screen.getByTestId('llm-catalog-version')).toHaveTextContent('Model list 1.0.4');
      await waitFor(() => expect(screen.queryByTestId(DRAWER)).not.toBeInTheDocument());

      fireEvent.click(screen.getByTestId(CHANGES_BUTTON));

      const drawer = await screen.findByTestId(DRAWER);
      expect(drawer).toHaveTextContent('What changed in model list 1.0.4');
      expect(drawer).toHaveTextContent('was 1.0.3');
      expect(screen.queryByTestId(INSTALL)).not.toBeInTheDocument();
    });

    it('keeps the drawer open and shows the error when the install fails', async () => {
      serve();
      mockPost.mockRejectedValue(
        new Error('Request failed 502 - {"error":"The catalog manifest was refused."}')
      );
      renderPage();
      await openDrawer();

      fireEvent.click(screen.getByTestId(INSTALL));

      expect(await screen.findByTestId('llm-install-error')).toHaveTextContent(
        'The catalog manifest was refused.'
      );
      expect(screen.getByTestId(DRAWER)).toBeInTheDocument();
      expect(screen.getByTestId(UPDATE_BUTTON)).toBeInTheDocument();
    });

    it('reloads the status when the source now serves another list', async () => {
      serve();
      mockPost.mockRejectedValue(
        new Error(
          'Request failed 409 - {"error":"the source now serves publication 5, not the pending one"}'
        )
      );
      renderPage();
      await openDrawer();
      const statusCalls = mockGet.mock.calls.filter(([url]) => url === STATUS_PATH).length;

      fireEvent.click(screen.getByTestId(INSTALL));

      expect(await screen.findByTestId('llm-install-error')).toHaveTextContent(
        'the source now serves publication 5, not the pending one'
      );
      await waitFor(() =>
        expect(mockGet.mock.calls.filter(([url]) => url === STATUS_PATH).length).toBe(
          statusCalls + 1
        )
      );
    });

    it('reviews other content republished under the same version_id after a refused install', async () => {
      const republished = { ...REVIEW, publication_sequence: 5, sha256: 'b'.repeat(64) };
      let refused = false;
      mockGet.mockImplementation((url: string) =>
        url === REVIEW_PATH
          ? Promise.resolve({ data: refused ? republished : REVIEW })
          : serveResponse(url)
      );
      mockPost.mockImplementationOnce(() => {
        refused = true;
        return Promise.reject(
          new Error('Request failed 409 - {"error":"the source now serves other content"}')
        );
      });
      renderPage();
      await openDrawer();

      fireEvent.click(screen.getByTestId(INSTALL));

      expect(await screen.findByTestId('llm-install-error')).toHaveTextContent(
        'the source now serves other content'
      );
      await waitFor(() => expect(reviewCalls()).toBe(2));
      await waitFor(() => expect(screen.getByTestId(INSTALL)).toBeEnabled());
      mockPost.mockReturnValue(new Promise(() => {}));
      fireEvent.click(screen.getByTestId(INSTALL));
      expect(mockPost).toHaveBeenLastCalledWith(STATUS_PATH, {
        version_id: PENDING.version_id,
        publication_sequence: 5,
        sha256: republished.sha256,
      });
    });
  });
});
