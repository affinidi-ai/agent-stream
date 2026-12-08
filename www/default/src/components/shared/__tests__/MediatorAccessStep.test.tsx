import React from 'react';
import { fireEvent, render, screen } from '@testing-library/react';
import '@testing-library/jest-dom';
import MediatorAccessStep from '../MediatorAccessStep';

const CP_DID = 'did:peer:2.test-connection-point-did-0123456789';
const PERMANENT_DID = 'did:peer:2.test-permanent-did-abcdefghij';

const sameMediator = [
  {
    role: 'connection_point',
    label: 'Connection Point DID',
    did: CP_DID,
    mediatorDid: 'did:web:mediator.example',
  },
  {
    role: 'permanent',
    label: 'Permanent DID for the paired gateway',
    did: PERMANENT_DID,
    mediatorDid: 'did:web:mediator.example',
  },
];

const renderStep = (
  mediatorName: string,
  props: Partial<React.ComponentProps<typeof MediatorAccessStep>> = {}
) =>
  render(
    <MediatorAccessStep
      dids={sameMediator}
      mediatorName={mediatorName}
      continuing={false}
      onContinue={jest.fn()}
      onLater={jest.fn()}
      {...props}
    />
  );

const writeText = jest.fn();

beforeEach(() => {
  writeText.mockReset();
  Object.assign(navigator, { clipboard: { writeText } });
});

describe('MediatorAccessStep', () => {
  it('shows the title and the hosted and self-hosted instructions', () => {
    renderStep('Shared');

    expect(screen.getByRole('heading')).toHaveTextContent(
      "Add These DIDs to the DIDComm Mediator's Allow List"
    );
    expect(screen.getByText(/in the Affinidi Portal, go to DIDComm Mediator/)).toBeInTheDocument();
    expect(
      screen.getByText(/ask its administrator to add each DID below to the allow list/)
    ).toBeInTheDocument();
  });

  it('names the mediator followed by "Mediator"', () => {
    renderStep('Shared');

    expect(screen.getByTestId('mediator-access-explanation')).toHaveTextContent(
      'This Shared Mediator most probably uses Explicit Allow, so it only accepts connections from DIDs on its ACL.'
    );
  });

  it('does not say "Mediator" twice when the name already ends in it', () => {
    renderStep('Explicit Allow Affinidi Mediator');

    expect(screen.getByTestId('mediator-access-explanation')).toHaveTextContent(
      'This Explicit Allow Affinidi Mediator most probably uses Explicit Allow,'
    );
    expect(screen.getByTestId('mediator-access-explanation')).not.toHaveTextContent(
      'Mediator Mediator'
    );
  });

  it('copies every DID as one bundle with one DID per line', () => {
    renderStep('Shared');

    expect(
      screen.getByText('All 2 DIDs in one copy, for the Affinidi Portal.')
    ).toBeInTheDocument();
    fireEvent.click(screen.getByTestId('mediator-access-copy-all'));

    expect(writeText).toHaveBeenCalledWith(`${CP_DID}\n${PERMANENT_DID}`);
  });

  it('copies each DID on its own, as text only', () => {
    renderStep('Shared');

    fireEvent.click(screen.getByTestId('mediator-access-copy-button-permanent'));

    expect(writeText).toHaveBeenCalledTimes(1);
    expect(writeText).toHaveBeenCalledWith(PERMANENT_DID);
    expect(screen.getByTestId('mediator-access-did-connection_point')).toHaveTextContent(
      'Connection Point DID'
    );
  });

  it('lists the DIDs per mediator, each with its own bundle, when they sit on two', () => {
    renderStep('Inviter Mediator', {
      dids: [
        {
          role: 'temporary',
          label: 'Temporary DID for the handshake',
          did: 'did:peer:2.handshake',
          mediatorDid: 'did:web:inviter.example',
          mediatorName: 'Inviter Mediator',
        },
        {
          role: 'permanent',
          label: 'Permanent DID for this pairing',
          did: 'did:peer:2.permanent',
          mediatorDid: 'did:web:own.example',
          mediatorName: 'Own Mediator',
        },
      ],
      refusal: { label: 'Permanent DID for this pairing', did: 'did:peer:2.permanent' },
    });

    expect(screen.getByTestId('mediator-access-explanation')).toHaveTextContent(
      'Add each DID to the DIDComm Mediator it is listed under.'
    );
    expect(screen.getByTestId('mediator-access-group-0')).toHaveTextContent(
      'On DIDComm Mediator Inviter Mediator'
    );
    expect(screen.getByTestId('mediator-access-group-1')).toHaveTextContent(
      'On DIDComm Mediator Own Mediator'
    );
    expect(screen.queryByTestId('mediator-access-copy-all')).not.toBeInTheDocument();
    fireEvent.click(screen.getByTestId('mediator-access-copy-all-1'));
    expect(writeText).toHaveBeenCalledWith('did:peer:2.permanent');
    expect(screen.getByTestId('mediator-access-refused')).toHaveTextContent(
      'DIDComm Mediator Own Mediator still refuses the Permanent DID for this pairing'
    );
  });

  it('shows no refusal until the mediator refuses a DID the user tested', () => {
    const { unmount } = renderStep('Shared');
    expect(screen.queryByTestId('mediator-access-refused')).not.toBeInTheDocument();
    unmount();

    renderStep('Shared', { refusal: { label: 'Connection Point DID', did: CP_DID } });
    expect(screen.getByTestId('mediator-access-refused')).toHaveTextContent(
      'DIDComm Mediator Shared still refuses the Connection Point DID'
    );
    expect(screen.getByTestId('mediator-access-refused')).toHaveTextContent(
      'Make sure it is allowed, then select Test Connection again.'
    );
  });

  it('shows another failure of Test Connection', () => {
    renderStep('Shared', { error: 'Could not check whether the mediator admits the DID (502)' });

    expect(screen.getByTestId('mediator-access-error')).toHaveTextContent(
      'Could not check whether the mediator admits the DID (502)'
    );
  });

  it('calls Continue Later and Test Connection', () => {
    const onLater = jest.fn();
    const onContinue = jest.fn();
    renderStep('Shared', { onLater, onContinue });

    fireEvent.click(screen.getByTestId('mediator-access-later-button'));
    fireEvent.click(screen.getByTestId('mediator-access-continue-button'));

    expect(onLater).toHaveBeenCalledTimes(1);
    expect(onContinue).toHaveBeenCalledTimes(1);
    expect(screen.getByTestId('mediator-access-later-button')).toHaveTextContent('Continue Later');
    expect(screen.getByTestId('mediator-access-continue-button')).toHaveTextContent(
      'Test Connection'
    );
  });

  it('disables Test Connection while it runs', () => {
    renderStep('Shared', { continuing: true });

    expect(screen.getByTestId('mediator-access-continue-button')).toBeDisabled();
  });

  it('words a single DID in the singular', () => {
    renderStep('Shared', { dids: [sameMediator[0]] });

    expect(screen.getByTestId('mediator-access-explanation')).toHaveTextContent(
      "the DID below isn't on it yet. Add it to let it connect."
    );
    expect(screen.getByText('The DID in one copy, for the Affinidi Portal.')).toBeInTheDocument();
    expect(screen.queryByTestId('mediator-access-one-way')).toBeNull();
    expect(screen.getByText(/Once the DID is allowed/)).toBeInTheDocument();
  });
});
