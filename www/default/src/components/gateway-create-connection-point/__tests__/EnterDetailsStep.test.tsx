import React from 'react';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import '@testing-library/jest-dom';
import EnterDetailsStep from '../EnterDetailsStep';
import { apiClient } from '../../../api';
import type { DidMethodSupport } from '../../../utils/didMethods';

jest.mock('../../../api', () => ({ apiClient: { get: jest.fn() } }));

const loopback: DidMethodSupport = {
  did_host: 'localhost:8183',
  did_host_is_local: true,
  did_host_is_loopback: true,
  did_web_unresolvable: true,
  recommended: 'peer',
};
const publicHost: DidMethodSupport = {
  did_host: 'stream.example',
  did_host_is_local: false,
  did_host_is_loopback: false,
  did_web_unresolvable: false,
  recommended: 'web',
};

const mountStep = (props: Partial<React.ComponentProps<typeof EnterDetailsStep>> = {}) => {
  const onCreate = jest.fn();
  render(
    <EnterDetailsStep
      onCreate={onCreate}
      onBack={jest.fn()}
      onCancel={jest.fn()}
      initialName="Test point"
      initialSecret="test-secret"
      {...props}
    />
  );
  return onCreate;
};

const method = () => screen.getByTestId('connection-point-did-method-select') as HTMLSelectElement;
const next = () => screen.getByTestId('wizard-next');

describe('connection point EnterDetailsStep DID method', () => {
  beforeEach(() => {
    (apiClient.get as jest.Mock).mockResolvedValue({
      data: [{ id: 'gw-1', name: 'Self', gateway_type: 'self' }],
    });
  });

  it('waits for the DID methods: no default, and Next is disabled', async () => {
    const onCreate = mountStep({ didMethodLoading: true });
    await waitFor(() => expect(next()).toBeDisabled());

    expect(method().value).toBe('');
    expect(
      screen.getByRole('option', { name: 'Checking which DID methods work here...' })
    ).toBeInTheDocument();
    fireEvent.submit(method());
    expect(onCreate).not.toHaveBeenCalled();
  });

  it('starts on the recommended method and submits it', async () => {
    const onCreate = mountStep({
      didMethodSupport: loopback,
      mediatorEndpointIsLocal: true,
      mediatorEndpointIsLoopback: true,
    });
    await screen.findByRole('option', { name: 'Self' });

    expect(method().value).toBe('peer');
    expect(next()).toBeEnabled();
    fireEvent.click(next());

    expect(onCreate).toHaveBeenCalledWith(
      'gw-1',
      'Test point',
      '',
      'test-secret',
      expect.any(Number),
      'peer'
    );
  });

  it('starts on Web for a public DID domain', async () => {
    mountStep({ didMethodSupport: publicHost });
    await screen.findByRole('option', { name: 'Self' });

    expect(method().value).toBe('web');
  });

  it('falls back to Web when the DID methods could not be read', async () => {
    mountStep({ didMethodSupport: null, didMethodLoading: false });
    await screen.findByRole('option', { name: 'Self' });

    expect(method().value).toBe('web');
    expect(next()).toBeEnabled();
  });

  it('disables Web and WebVH, with the reason, for a hosted mediator on a loopback domain', async () => {
    mountStep({
      didMethodSupport: { ...loopback, did_web_unresolvable: false },
      mediatorEndpointIsLocal: false,
      mediatorEndpointIsLoopback: false,
    });
    await screen.findByRole('option', { name: 'Self' });

    expect(
      (screen.getByRole('option', { name: 'Web (did:web)' }) as HTMLOptionElement).disabled
    ).toBe(true);
    expect(
      (screen.getByRole('option', { name: 'WebVH (did:webvh)' }) as HTMLOptionElement).disabled
    ).toBe(true);
    expect(screen.getByTestId('did-method-local-host-reason')).toHaveTextContent(
      "This gateway runs on localhost:8183, so a mediator on another machine can't fetch a did:web or did:webvh from it."
    );
  });

  it('switches a previously picked Web or WebVH to Peer when it can no longer work', async () => {
    const onCreate = mountStep({
      didMethodSupport: loopback,
      mediatorEndpointIsLocal: false,
      mediatorEndpointIsLoopback: false,
      initialDidMethod: 'webvh',
    });
    await screen.findByRole('option', { name: 'Self' });

    expect(method().value).toBe('peer');
    expect(method().getAttribute('aria-describedby')).toContain('didMethod-local-host-reason');
    fireEvent.click(next());
    expect(onCreate.mock.calls[0][5]).toBe('peer');
  });

  it('disables only Web, with its reason, on a localhost name with a local mediator', async () => {
    mountStep({
      didMethodSupport: loopback,
      mediatorEndpointIsLocal: true,
      mediatorEndpointIsLoopback: true,
      initialDidMethod: 'web',
    });
    await screen.findByRole('option', { name: 'Self' });

    expect(method().value).toBe('peer');
    expect(screen.getByTestId('did-method-web-reason')).toHaveTextContent(
      'a did:web is always fetched over HTTPS'
    );
    expect(
      (screen.getByRole('option', { name: 'WebVH (did:webvh)' }) as HTMLOptionElement).disabled
    ).toBe(false);
  });
});
