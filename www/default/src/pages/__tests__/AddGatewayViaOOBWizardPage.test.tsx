import React from 'react';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import '@testing-library/jest-dom';
import { MemoryRouter } from 'react-router-dom';
import AddGatewayViaOOBWizardPage from '../AddGatewayViaOOBWizardPage';
import { ApiError, apiClient } from '../../api';

jest.mock('../../api', () => ({
  ...jest.requireActual('../../api'),
  apiClient: { get: jest.fn(), post: jest.fn() },
}));

const mockNavigate = jest.fn();
jest.mock('react-router-dom', () => ({
  ...jest.requireActual('react-router-dom'),
  useNavigate: () => mockNavigate,
}));

jest.mock('../../components/gateway-add-via-oob/EnterDetailsStep', () => ({
  __esModule: true,
  default: ({
    onNext,
    didMethodLoading,
  }: {
    onNext: (name: string, description: string, didMethod: string) => void;
    didMethodLoading?: boolean;
  }) => (
    <button
      type="button"
      disabled={didMethodLoading}
      onClick={() => onNext('Remote Stream', 'A peer', 'peer')}
    >
      Enter details
    </button>
  ),
}));

jest.mock('../../components/gateway-add-via-oob/EnterOOBLinkStep', () => ({
  __esModule: true,
  default: ({ onNext }: { onNext: (link: string, secret: string) => void }) => (
    <button
      type="button"
      onClick={() => onNext('https://stream.example/oob?oob=abc', 'test-secret')}
    >
      Enter link
    </button>
  ),
}));

const mockGet = apiClient.get as jest.Mock;
const mockPost = apiClient.post as jest.Mock;

const TEMPORARY_DID = 'did:peer:2.test-temporary';
const PERMANENT_DID = 'did:peer:2.test-permanent';

const access = {
  mediator_did: 'did:web:mediator.example',
  mediator_name: 'Test Mediator',
  dids: [
    { role: 'temporary', did: TEMPORARY_DID, mediator_did: 'did:web:mediator.example' },
    { role: 'permanent', did: PERMANENT_DID, mediator_did: 'did:web:mediator.example' },
  ],
  expires_at: '2999-12-11T10:00:00Z',
};

const pausedGateway = {
  id: 'gw-1',
  name: 'Remote Stream',
  description: 'A peer',
  status: 'awaiting-mediator-access',
};
const pendingGateway = { ...pausedGateway, status: 'pending' };

const refusal = (did: string) =>
  new ApiError(
    'The mediator still refuses this DID. Ask its administrator to add it, then continue. (409)',
    409,
    JSON.stringify({ code: 'mediator_access_refused', role: 'permanent', did, mediator_did: 'x' })
  );

const renderWizard = (entry = '/') =>
  render(
    <MemoryRouter initialEntries={[entry]}>
      <AddGatewayViaOOBWizardPage />
    </MemoryRouter>
  );

const acceptTheLink = async () => {
  renderWizard();
  await waitFor(() => expect(screen.getByText('Enter details')).toBeEnabled());
  fireEvent.click(screen.getByText('Enter details'));
  fireEvent.click(screen.getByText('Enter link'));
};

const SLOW = { timeout: 8000 };

describe('AddGatewayViaOOBWizardPage mediator access', () => {
  beforeEach(() => {
    mockGet.mockReset();
    mockPost.mockReset();
    mockNavigate.mockReset();
    mockGet.mockResolvedValue({ data: {} });
  });

  it('accepts the link paused, continues at once, and never shows the step when the mediator admits it', async () => {
    mockPost.mockImplementation(async (path: string) =>
      path === '/gateways/connect-via-oob'
        ? { data: { gateway: pausedGateway, mediator_access: access } }
        : { data: { gateway: pendingGateway } }
    );
    await acceptTheLink();

    expect(await screen.findByText('Gateway connection is now pending', {}, SLOW)).toBeVisible();
    expect(mockPost).toHaveBeenNthCalledWith(
      1,
      '/gateways/connect-via-oob',
      expect.objectContaining({
        oob_url: 'https://stream.example/oob?oob=abc',
        secret: 'test-secret',
        did_method: 'peer',
        await_mediator_access: true,
      })
    );
    expect(mockPost).toHaveBeenNthCalledWith(2, '/gateways/gw-1/continue', {});
    expect(screen.queryByTestId('wizard-step-mediator-access')).toBeNull();
    expect(screen.queryByText('Mediator Access')).toBeNull();
  }, 15000);

  it('shows the step, without a refusal message, when the first try is refused', async () => {
    mockPost.mockImplementation(async (path: string) => {
      if (path === '/gateways/connect-via-oob') {
        return { data: { gateway: pausedGateway, mediator_access: access } };
      }
      throw refusal(PERMANENT_DID);
    });
    await acceptTheLink();

    await screen.findByTestId('wizard-step-mediator-access', {}, SLOW);
    expect(screen.getByText('Mediator Access')).toBeInTheDocument();
    expect(screen.getByTestId('mediator-access-did-temporary')).toHaveTextContent(
      'Temporary DID for the handshake'
    );
    expect(screen.getByTestId('mediator-access-did-permanent')).toHaveTextContent(
      'Permanent DID for this pairing'
    );
    expect(screen.queryByTestId('mediator-access-refused')).toBeNull();
  }, 15000);

  it('names the refused DID when Test Connection is refused again', async () => {
    mockPost.mockImplementation(async (path: string) => {
      if (path === '/gateways/connect-via-oob') {
        return { data: { gateway: pausedGateway, mediator_access: access } };
      }
      throw refusal(PERMANENT_DID);
    });
    await acceptTheLink();
    await screen.findByTestId('wizard-step-mediator-access', {}, SLOW);

    fireEvent.click(screen.getByTestId('mediator-access-continue-button'));

    expect(await screen.findByTestId('mediator-access-refused', {}, SLOW)).toHaveTextContent(
      'DIDComm Mediator Test Mediator still refuses the Permanent DID for this pairing'
    );
    expect(mockPost).toHaveBeenCalledTimes(3);
  }, 20000);

  it('shows Try Again after another failure, and tries the same gateway again', async () => {
    let fail = true;
    mockPost.mockImplementation(async (path: string) => {
      if (path === '/gateways/connect-via-oob') {
        return { data: { gateway: pausedGateway, mediator_access: access } };
      }
      if (fail)
        throw new ApiError('Could not check whether the mediator admits the DID (502)', 502);
      return { data: { gateway: pendingGateway } };
    });
    await acceptTheLink();

    expect(await screen.findByTestId('wizard-oob-connect-error', {}, SLOW)).toHaveTextContent(
      'Could not check whether the mediator admits the DID (502)'
    );
    expect(screen.queryByTestId('wizard-step-mediator-access')).toBeNull();
    expect(screen.queryByRole('button', { name: /Back/ })).toBeNull();

    fail = false;
    fireEvent.click(screen.getByRole('button', { name: /Try Again/ }));

    expect(await screen.findByText('Gateway connection is now pending', {}, SLOW)).toBeVisible();
    expect(mockPost).toHaveBeenCalledTimes(3);
    expect(mockPost).toHaveBeenLastCalledWith('/gateways/gw-1/continue', {});
  }, 20000);

  it('shows an error and stays on the link step when accepting the link fails', async () => {
    mockPost.mockRejectedValue(new ApiError('Invalid invitation (400)', 400));
    await acceptTheLink();

    expect(await screen.findByRole('alert')).toHaveTextContent('Invalid invitation (400)');
    expect(screen.getByText('Enter link')).toBeInTheDocument();
  });

  it('opens a resumed gateway on the step with the same DIDs, without calling Continue', async () => {
    mockGet.mockImplementation(async (path: string) =>
      path === '/gateways/gw-1/mediator-access'
        ? { data: access }
        : path === '/gateways/gw-1'
          ? { data: pausedGateway }
          : { data: {} }
    );
    renderWizard('/?resume=gw-1');

    await screen.findByTestId('wizard-step-mediator-access');
    expect(screen.getByTestId('mediator-access-did-temporary')).toHaveTextContent(
      'did:peer:2.test-temporary'
    );
    expect(screen.getByTestId('mediator-access-did-permanent')).toHaveTextContent(
      'did:peer:2.test-permanent'
    );
    expect(screen.queryByTestId('mediator-access-refused')).toBeNull();
    expect(mockPost).not.toHaveBeenCalled();

    mockPost.mockResolvedValue({ data: { gateway: pendingGateway } });
    fireEvent.click(screen.getByTestId('mediator-access-continue-button'));

    await waitFor(() => expect(mockPost).toHaveBeenCalledWith('/gateways/gw-1/continue', {}), SLOW);
    expect(await screen.findByText('Gateway connection is now pending', {}, SLOW)).toBeVisible();
  }, 15000);

  it('shows Back to Connections when the resumed gateway has expired', async () => {
    mockGet.mockImplementation(async (path: string) =>
      path.endsWith('/mediator-access')
        ? { data: { ...access, expires_at: '2020-01-02T10:00:00Z' } }
        : { data: pausedGateway }
    );
    renderWizard('/?resume=gw-1');

    expect(await screen.findByTestId('wizard-resume-unavailable-message')).toHaveTextContent(
      /^Its invitation expired on .*2020.*\. Delete this gateway on Connections and ask the inviting gateway for a new invitation\.$/
    );
    expect(mockPost).not.toHaveBeenCalled();

    fireEvent.click(screen.getByTestId('wizard-resume-back-button'));
    expect(mockNavigate).toHaveBeenCalledWith('/connections?tab=gateways');
  });

  it('shows Back to Connections when the resumed gateway cannot be loaded', async () => {
    mockGet.mockRejectedValue(new Error('Gateway not found (404)'));
    renderWizard('/?resume=gw-1');

    expect(await screen.findByTestId('wizard-resume-unavailable-message')).toHaveTextContent(
      'Gateway not found (404)'
    );
    expect(screen.getByRole('button', { name: /Back to Connections/ })).toBeInTheDocument();
    expect(mockPost).not.toHaveBeenCalled();
  });

  it('shows the fallback text when the load fails without a message', async () => {
    mockGet.mockRejectedValue({});
    renderWizard('/?resume=gw-1');

    expect(await screen.findByTestId('wizard-resume-unavailable-message')).toHaveTextContent(
      'Failed to load the gateway.'
    );
  });

  it('keeps Next disabled until the DID methods answer', async () => {
    let answer: (value: unknown) => void = () => {};
    mockGet.mockReturnValue(new Promise(resolve => (answer = resolve)));
    renderWizard();

    expect(screen.getByText('Enter details')).toBeDisabled();

    answer({ data: {} });
    await waitFor(() => expect(screen.getByText('Enter details')).toBeEnabled());
  });
});
