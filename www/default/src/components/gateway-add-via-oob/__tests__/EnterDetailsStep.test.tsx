import React from 'react';
import { fireEvent, render, screen } from '@testing-library/react';
import '@testing-library/jest-dom';
import EnterDetailsStep from '../EnterDetailsStep';
import type { DidMethodSupport } from '../../../utils/didMethods';

const loopback: DidMethodSupport = {
  did_host: '127.0.0.1:8448',
  did_host_is_local: true,
  did_host_is_loopback: true,
  did_web_unresolvable: false,
  recommended: 'peer',
};

const HOSTED = 'https://mediator.example/oob?_oobid=abc';
const LOCAL = 'http://localhost:7037/oob?_oobid=abc';

const mountStep = (props: Partial<React.ComponentProps<typeof EnterDetailsStep>> = {}) => {
  const onNext = jest.fn();
  const onBack = jest.fn();
  render(
    <EnterDetailsStep
      onNext={onNext}
      onBack={onBack}
      onCancel={jest.fn()}
      initialName="Remote"
      oobLink={HOSTED}
      {...props}
    />
  );
  return Object.assign(onNext, { onBack });
};

const option = (name: string) => screen.getByRole('option', { name }) as HTMLOptionElement;

const method = () => screen.getByTestId('wizard-oob-did-method-select') as HTMLSelectElement;

describe('Add Gateway EnterDetailsStep DID method', () => {
  it('waits for the DID methods: no default, and Next is disabled', () => {
    const onNext = mountStep({ didMethodLoading: true });

    expect(method().value).toBe('');
    expect(screen.getByTestId('wizard-next')).toBeDisabled();
    fireEvent.submit(method());
    expect(onNext).not.toHaveBeenCalled();
  });

  it('starts on the recommended method and submits it', () => {
    const onNext = mountStep({ didMethodSupport: loopback });

    expect(method().value).toBe('peer');
    fireEvent.click(screen.getByTestId('wizard-next'));

    expect(onNext).toHaveBeenCalledWith('Remote', '', 'peer', '');
  });

  it('starts on Web when the DID methods could not be read', () => {
    const onNext = mountStep({ didMethodSupport: null });

    expect(method().value).toBe('web');
    fireEvent.click(screen.getByTestId('wizard-next'));
    expect(onNext).toHaveBeenCalledWith('Remote', '', 'web', '');
  });

  it('shows the inviter mediator host read from the link', () => {
    mountStep({
      didMethodSupport: loopback,
      oobLink: 'https://mediator.example:8443/oob?_oobid=a',
    });

    expect(screen.getByTestId('oob-inviter-mediator')).toHaveTextContent(
      "Inviter's mediator: mediator.example:8443"
    );
  });

  it('disables Web and WebVH with the reason, and uses Peer, for a hosted mediator on a loopback domain', () => {
    const onNext = mountStep({ didMethodSupport: loopback, initialDidMethod: 'webvh' });

    expect(method().value).toBe('peer');
    expect(option('Web (did:web)').disabled).toBe(true);
    expect(option('WebVH (did:webvh)').disabled).toBe(true);
    expect(screen.getByTestId('did-method-local-host-reason')).toHaveTextContent(
      "This gateway runs on 127.0.0.1:8448, so a mediator on another machine can't fetch a did:web or did:webvh from it."
    );
    fireEvent.click(screen.getByTestId('wizard-next'));
    expect(onNext).toHaveBeenCalledWith('Remote', '', 'peer', 'webvh');
  });

  it('keeps WebVH for a mediator on the same machine, and submits it', () => {
    const onNext = mountStep({
      didMethodSupport: loopback,
      initialDidMethod: 'webvh',
      oobLink: LOCAL,
    });

    expect(method().value).toBe('webvh');
    expect(option('Web (did:web)').disabled).toBe(false);
    expect(option('WebVH (did:webvh)').disabled).toBe(false);
    expect(screen.queryByTestId('did-method-local-host-reason')).toBeNull();
    fireEvent.click(screen.getByTestId('wizard-next'));
    expect(onNext).toHaveBeenCalledWith('Remote', '', 'webvh', 'webvh');
  });

  it('leaves Web and WebVH enabled on a public DID domain', () => {
    const onNext = mountStep({
      didMethodSupport: {
        ...loopback,
        did_host: 'stream.example',
        did_host_is_local: false,
        did_host_is_loopback: false,
        recommended: 'web',
      },
      initialDidMethod: 'webvh',
    });

    expect(option('WebVH (did:webvh)').disabled).toBe(false);
    fireEvent.click(screen.getByTestId('wizard-next'));
    expect(onNext).toHaveBeenCalledWith('Remote', '', 'webvh', 'webvh');
  });

  it('hands over what was entered when going back', () => {
    const onNext = mountStep({ didMethodSupport: loopback, initialDidMethod: 'webvh' });

    fireEvent.click(screen.getByTestId('wizard-back'));

    expect(onNext.onBack).toHaveBeenCalledWith('Remote', '', 'webvh');
  });

  it('disables Web when the DID host is a localhost name', () => {
    mountStep({
      didMethodSupport: { ...loopback, did_host: 'localhost:8448', did_web_unresolvable: true },
      oobLink: LOCAL,
    });

    expect(method().value).toBe('peer');
    expect(
      (screen.getByRole('option', { name: 'Web (did:web)' }) as HTMLOptionElement).disabled
    ).toBe(true);
    expect(screen.getByTestId('did-method-web-reason')).toBeInTheDocument();
  });
});
