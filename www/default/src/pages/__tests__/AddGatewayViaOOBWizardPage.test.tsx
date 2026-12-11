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

const LINK = 'https://stream.example/oob?oob=abc';

const enterLink = (link = LINK) => {
  fireEvent.change(screen.getByLabelText(/Connection Point Link/), { target: { value: link } });
  fireEvent.change(screen.getByLabelText(/Connection Secret/), {
    target: { value: 'test-secret' },
  });
  fireEvent.click(screen.getByRole('button', { name: /Next/ }));
};

const enterDetails = async (name = 'Remote Stream') => {
  const next = await screen.findByTestId('wizard-next');
  await waitFor(() => expect(next).toBeEnabled());
  fireEvent.change(screen.getByLabelText(/Agent Stream Name/), { target: { value: name } });
  fireEvent.change(screen.getByLabelText(/Description/), { target: { value: 'A peer' } });
  fireEvent.click(next);
};

const acceptTheLink = async () => {
  renderWizard();
  enterLink();
  await enterDetails();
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
        oob_url: LINK,
        secret: 'test-secret',
        name: 'Remote Stream',
        description: 'A peer',
        did_method: 'web',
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

  it('shows an error and stays on the details step when accepting the link fails', async () => {
    mockPost.mockRejectedValue(new ApiError('Invalid invitation (400)', 400));
    await acceptTheLink();

    expect(await screen.findByRole('alert')).toHaveTextContent('Invalid invitation (400)');
    expect(screen.getByTestId('wizard-next')).toBeInTheDocument();
    expect(screen.getByLabelText(/Agent Stream Name/)).toHaveValue('Remote Stream');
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

  it('asks for the link first, then the details', () => {
    renderWizard();

    expect(screen.getByLabelText(/Connection Point Link/)).toBeInTheDocument();
    expect(screen.queryByLabelText(/Agent Stream Name/)).toBeNull();
    expect(mockPost).not.toHaveBeenCalled();

    enterLink();

    expect(screen.getByLabelText(/Agent Stream Name/)).toBeInTheDocument();
    expect(mockPost).not.toHaveBeenCalled();
  });

  it('keeps Next disabled until the DID methods answer', async () => {
    let answer: (value: unknown) => void = () => {};
    mockGet.mockReturnValue(new Promise(resolve => (answer = resolve)));
    renderWizard();
    enterLink();

    expect(screen.getByTestId('wizard-next')).toBeDisabled();

    answer({ data: {} });
    await waitFor(() => expect(screen.getByTestId('wizard-next')).toBeEnabled());
  });
});

describe('AddGatewayViaOOBWizardPage DID method', () => {
  const loopbackSupport = {
    did_host: 'localhost:8976',
    did_host_is_local: true,
    did_host_is_loopback: true,
    did_web_unresolvable: false,
    recommended: 'peer',
  };
  const publicSupport = {
    did_host: 'stream.example',
    did_host_is_local: false,
    did_host_is_loopback: false,
    did_web_unresolvable: false,
    recommended: 'web',
  };
  const HOSTED = 'https://mediator.example/oob?_oobid=abc';
  const LOCAL = 'http://localhost:7037/oob?_oobid=abc';

  const method = () => screen.getByTestId('wizard-oob-did-method-select') as HTMLSelectElement;
  const option = (name: string) => screen.getByRole('option', { name }) as HTMLOptionElement;

  // Opens the details step for `link`, picking `pick` there when given.
  const reachDetails = async (support: object, link: string, pick?: string) => {
    mockGet.mockResolvedValue({ data: support });
    mockPost.mockResolvedValue({ data: { gateway: pendingGateway } });
    renderWizard();
    enterLink(link);
    await waitFor(() => expect(screen.getByTestId('wizard-next')).toBeEnabled());
    if (pick) fireEvent.change(method(), { target: { value: pick } });
  };

  const expectSent = (didMethod: string) =>
    waitFor(() =>
      expect(mockPost).toHaveBeenCalledWith(
        '/gateways/connect-via-oob',
        expect.objectContaining({ did_method: didMethod })
      )
    );

  beforeEach(() => {
    mockGet.mockReset();
    mockPost.mockReset();
    mockNavigate.mockReset();
  });

  it('disables Web and WebVH with the reason for a hosted mediator on a loopback domain, and sends peer', async () => {
    await reachDetails(loopbackSupport, HOSTED);

    expect(screen.getByTestId('oob-inviter-mediator')).toHaveTextContent('mediator.example');
    expect(option('Web (did:web)').disabled).toBe(true);
    expect(option('WebVH (did:webvh)').disabled).toBe(true);
    expect(screen.getByTestId('did-method-local-host-reason')).toHaveTextContent(
      'This gateway runs on localhost:8976, so a mediator on another machine'
    );
    expect(method().value).toBe('peer');

    await enterDetails();
    await expectSent('peer');
  });

  it('enables WebVH for a mediator on the same machine and sends it', async () => {
    await reachDetails(loopbackSupport, LOCAL, 'webvh');

    expect(option('WebVH (did:webvh)').disabled).toBe(false);
    expect(screen.queryByTestId('did-method-local-host-reason')).toBeNull();

    await enterDetails();
    await expectSent('webvh');
  });

  it('changes nothing on a public DID domain', async () => {
    await reachDetails(publicSupport, HOSTED, 'webvh');

    expect(option('WebVH (did:webvh)').disabled).toBe(false);
    expect(screen.queryByTestId('did-method-local-host-reason')).toBeNull();

    await enterDetails();
    await expectSent('webvh');
  });

  it('keeps the link when going back, and re-disables WebVH when it is changed to a hosted one', async () => {
    await reachDetails(loopbackSupport, LOCAL, 'webvh');
    expect(method().value).toBe('webvh');

    fireEvent.click(screen.getByTestId('wizard-back'));
    expect(screen.getByLabelText(/Connection Point Link/)).toHaveValue(LOCAL);
    expect(screen.getByLabelText(/Connection Secret/)).toHaveValue('test-secret');

    enterLink(HOSTED);

    await waitFor(() => expect(option('WebVH (did:webvh)').disabled).toBe(true));
    expect(option('Web (did:web)').disabled).toBe(true);
    expect(method().value).toBe('peer');
    expect(screen.getByTestId('did-method-local-host-reason')).toBeInTheDocument();
    expect(mockPost).not.toHaveBeenCalled();

    await enterDetails();
    await expectSent('peer');
  });

  it('gives the user pick back when the link changes from a hosted to a local one', async () => {
    await reachDetails(loopbackSupport, LOCAL, 'webvh');
    fireEvent.click(screen.getByTestId('wizard-back'));
    enterLink(HOSTED);
    await waitFor(() => expect(option('WebVH (did:webvh)').disabled).toBe(true));

    fireEvent.click(screen.getByTestId('wizard-back'));
    enterLink(LOCAL);

    await waitFor(() => expect(option('WebVH (did:webvh)').disabled).toBe(false));
    expect(method().value).toBe('webvh');
  });

  it('keeps the user pick and clears the error when a connect fails and the link changes', async () => {
    await reachDetails(loopbackSupport, LOCAL, 'webvh');
    fireEvent.click(screen.getByTestId('wizard-back'));
    enterLink(HOSTED);
    await waitFor(() => expect(method().value).toBe('peer'));

    mockPost.mockRejectedValueOnce(new ApiError('Wrong secret (400)', 400));
    await enterDetails();
    expect(await screen.findByText('Wrong secret (400)')).toBeInTheDocument();
    expect(mockPost).toHaveBeenCalledWith(
      '/gateways/connect-via-oob',
      expect.objectContaining({ did_method: 'peer' })
    );

    fireEvent.click(screen.getByTestId('wizard-back'));
    expect(screen.queryByText('Wrong secret (400)')).toBeNull();
    enterLink(LOCAL);

    expect(screen.queryByText('Wrong secret (400)')).toBeNull();
    await waitFor(() => expect(method().value).toBe('webvh'));
  });
});
