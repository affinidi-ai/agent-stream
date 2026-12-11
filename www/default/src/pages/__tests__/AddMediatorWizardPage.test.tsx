import React from 'react';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import '@testing-library/jest-dom';
import { MemoryRouter } from 'react-router-dom';
import AddMediatorWizardPage from '../AddMediatorWizardPage';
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

jest.mock('../../components/mediator/EnterDidStep', () => ({
  __esModule: true,
  default: ({ onNext }: { onNext: (did: string) => void }) => (
    <button type="button" onClick={() => onNext('did:web:mediator.example')}>
      Submit the DID
    </button>
  ),
}));

jest.mock('../../components/mediator/ResolveStep', () => ({
  __esModule: true,
  default: ({ onResolved }: { onResolved: (document: unknown) => void }) => (
    <button type="button" onClick={() => onResolved({ id: 'did:web:mediator.example' })}>
      Submit the document
    </button>
  ),
}));

jest.mock('../../components/mediator/ConfirmStep', () => ({
  __esModule: true,
  default: ({ onConfirm }: { onConfirm: (name: string, description: string) => void }) => (
    <button type="button" onClick={() => onConfirm('Shared', '')}>
      Submit the details
    </button>
  ),
}));

const mockGet = apiClient.get as jest.Mock;
const mockPost = apiClient.post as jest.Mock;

const OUR_DID = 'did:peer:2.test-own-did-for-this-mediator';

const mediator = {
  id: 'med-1',
  name: 'Shared',
  description: '',
  did: 'did:web:mediator.example',
  our_did: OUR_DID,
  status: 'active',
  awaiting_mediator_access: false,
  created_at: '2026-12-01T00:00:00Z',
};

const refusal = () =>
  new ApiError(
    'The mediator still refuses this DID. Ask its administrator to add it, then continue. (409)',
    409,
    JSON.stringify({
      code: 'mediator_access_refused',
      role: 'mediator',
      did: OUR_DID,
      mediator_did: mediator.did,
    })
  );

const renderWizard = (entry = '/') =>
  render(
    <MemoryRouter initialEntries={[entry]}>
      <AddMediatorWizardPage />
    </MemoryRouter>
  );

const createMediator = async () => {
  renderWizard();
  fireEvent.click(screen.getByText('Submit the DID'));
  fireEvent.click(screen.getByText('Submit the document'));
  fireEvent.click(screen.getByText('Submit the details'));
};

const checkCalls = () =>
  mockPost.mock.calls.filter(([path]) => path === '/mediators/med-1/check-access');

beforeEach(() => {
  mockGet.mockReset();
  mockPost.mockReset();
  mockNavigate.mockReset();
});

describe('AddMediatorWizardPage mediator access', () => {
  it('saves the mediator, checks its own DID and goes on without a pause when admitted', async () => {
    mockPost.mockImplementation(async (path: string) =>
      path === '/mediators' ? { data: mediator } : { data: mediator }
    );

    await createMediator();

    expect(await screen.findByText('Mediator Added Successfully!')).toBeInTheDocument();
    expect(mockPost).toHaveBeenCalledWith(
      '/mediators',
      expect.objectContaining({ name: 'Shared' })
    );
    expect(checkCalls()).toHaveLength(1);
    expect(screen.queryByTestId('wizard-step-mediator-access')).toBeNull();
    expect(screen.queryByText('Mediator Access', { selector: '.wizard-step-label' })).toBeNull();
    expect(screen.queryByText(/Authentication Incompatible/)).toBeNull();
  });

  it('shows the DID to add, with no refusal message, when the first check is refused', async () => {
    mockPost.mockImplementation(async (path: string) => {
      if (path === '/mediators') return { data: mediator };
      throw refusal();
    });

    await createMediator();

    expect(await screen.findByTestId('wizard-step-mediator-access')).toBeInTheDocument();
    expect(screen.getByRole('heading', { level: 6 })).toHaveTextContent(
      "Add These DIDs to the DIDComm Mediator's Allow List"
    );
    expect(screen.getByTestId('mediator-access-did-mediator')).toHaveTextContent(
      "Agent Stream's DID for this mediator"
    );
    expect(screen.getByTestId('mediator-access-copy-button-mediator')).toBeInTheDocument();
    expect(screen.queryByTestId('mediator-access-refused')).toBeNull();
    expect(screen.queryByTestId('mediator-access-error')).toBeNull();
    expect(screen.queryByText(/Authentication Incompatible/)).toBeNull();
    expect(screen.queryByText(/cannot be reached/)).toBeNull();
    expect(
      screen.getByText('Mediator Access', { selector: '.wizard-step-label' })
    ).toBeInTheDocument();
  });

  it('finishes when Test Connection finds the DID admitted', async () => {
    let answers = 0;
    mockPost.mockImplementation(async (path: string) => {
      if (path === '/mediators') return { data: mediator };
      answers += 1;
      if (answers === 1) throw refusal();
      return { data: mediator };
    });

    await createMediator();
    fireEvent.click(await screen.findByTestId('mediator-access-continue-button'));

    expect(await screen.findByText('Mediator Added Successfully!')).toBeInTheDocument();
    expect(checkCalls()).toHaveLength(2);
  });

  it('names the DID when Test Connection is refused again', async () => {
    mockPost.mockImplementation(async (path: string) => {
      if (path === '/mediators') return { data: mediator };
      throw refusal();
    });

    await createMediator();
    fireEvent.click(await screen.findByTestId('mediator-access-continue-button'));

    const refused = await screen.findByTestId('mediator-access-refused');
    expect(refused).toHaveTextContent('still refuses');
    expect(refused).toHaveTextContent("Agent Stream's DID for this mediator");
    expect(screen.getByTestId('wizard-step-mediator-access')).toBeInTheDocument();
  });

  it('keeps the mediator and returns to Connections on Continue Later', async () => {
    mockPost.mockImplementation(async (path: string) => {
      if (path === '/mediators') return { data: mediator };
      throw refusal();
    });

    await createMediator();
    fireEvent.click(await screen.findByTestId('mediator-access-later-button'));

    expect(mockNavigate).toHaveBeenCalledWith('/connections?tab=mediators');
    expect(mockPost.mock.calls.filter(([path]) => path === '/mediators')).toHaveLength(1);
  });

  it('shows another failure as an error, not as the pause, and offers Try Again', async () => {
    let answers = 0;
    mockPost.mockImplementation(async (path: string) => {
      if (path === '/mediators') return { data: mediator };
      answers += 1;
      if (answers === 1) {
        throw new ApiError('Could not check whether the mediator admits the DID (502)', 502);
      }
      return { data: mediator };
    });

    await createMediator();

    expect(await screen.findByTestId('first-try-error')).toHaveTextContent(
      'Could not check whether the mediator admits the DID'
    );
    expect(screen.queryByTestId('wizard-step-mediator-access')).toBeNull();

    fireEvent.click(screen.getByTestId('first-try-retry-button'));
    expect(await screen.findByText('Mediator Added Successfully!')).toBeInTheDocument();
  });
});

describe('AddMediatorWizardPage resume', () => {
  it('opens the step at once with the same DID and checks only on Test Connection', async () => {
    mockGet.mockResolvedValue({ data: { ...mediator, awaiting_mediator_access: true } });
    mockPost.mockRejectedValue(refusal());

    renderWizard('/?resume=med-1');

    expect(await screen.findByTestId('wizard-step-mediator-access')).toBeInTheDocument();
    expect(mockGet).toHaveBeenCalledWith('/mediators/med-1');
    expect(screen.getByTestId('mediator-access-did-mediator')).toBeInTheDocument();
    expect(mockPost).not.toHaveBeenCalled();

    fireEvent.click(screen.getByTestId('mediator-access-continue-button'));
    await waitFor(() => expect(checkCalls()).toHaveLength(1));
    expect(await screen.findByTestId('mediator-access-refused')).toBeInTheDocument();
  });

  it('says so when the mediator is not waiting any more', async () => {
    mockGet.mockResolvedValue({ data: mediator });

    renderWizard('/?resume=med-1');

    expect(await screen.findByTestId('wizard-resume-unavailable')).toBeInTheDocument();
    expect(screen.queryByTestId('wizard-step-mediator-access')).toBeNull();
  });
});
