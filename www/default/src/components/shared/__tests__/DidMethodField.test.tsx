import React from 'react';
import { fireEvent, render, screen } from '@testing-library/react';
import '@testing-library/jest-dom';
import DidMethodField from '../DidMethodField';
import type { DidMethodSupport } from '../../../utils/didMethods';

const loopback: DidMethodSupport = {
  did_host: 'localhost:8183',
  did_host_is_local: true,
  did_host_is_loopback: true,
  did_web_unresolvable: true,
  recommended: 'peer',
};
const loopbackAddress: DidMethodSupport = {
  ...loopback,
  did_host: '127.0.0.1:8183',
  did_web_unresolvable: false,
};
const privateHost: DidMethodSupport = {
  did_host: '192.168.1.20:8183',
  did_host_is_local: true,
  did_host_is_loopback: false,
  did_web_unresolvable: false,
  recommended: 'peer',
};
const publicHost: DidMethodSupport = {
  did_host: 'stream.example',
  did_host_is_local: false,
  did_host_is_loopback: false,
  did_web_unresolvable: false,
  recommended: 'web',
};

const renderField = (props: Partial<React.ComponentProps<typeof DidMethodField>> = {}) =>
  render(
    <DidMethodField
      value="peer"
      onChange={jest.fn()}
      support={publicHost}
      help="Which method to use."
      testId="did-method"
      {...props}
    />
  );

const option = (name: string) => screen.getByRole('option', { name }) as HTMLOptionElement;

describe('DidMethodField', () => {
  it('offers the three methods, all enabled, on a public domain', () => {
    renderField({ value: 'web', mediatorIsLocal: false, mediatorIsLoopback: false });

    expect(option('Web (did:web)').disabled).toBe(false);
    expect(option('WebVH (did:webvh)').disabled).toBe(false);
    expect(option('Peer (did:peer)').disabled).toBe(false);
    expect(screen.queryByTestId('did-method-local-host-reason')).toBeNull();
  });

  it('disables Web and WebVH, and says why, for a hosted mediator on a loopback domain', () => {
    renderField({ support: loopbackAddress, mediatorIsLocal: false, mediatorIsLoopback: false });

    expect(option('Web (did:web)').disabled).toBe(true);
    expect(option('WebVH (did:webvh)').disabled).toBe(true);
    expect(option('Peer (did:peer)').disabled).toBe(false);
    expect(screen.getByTestId('did-method-local-host-reason')).toHaveTextContent(
      "This gateway runs on 127.0.0.1:8183, so a mediator on another machine can't fetch a did:web or did:webvh from it. Use did:peer, or run the gateway on a public domain."
    );
    const describedBy = screen.getByTestId('did-method').getAttribute('aria-describedby') ?? '';
    expect(describedBy.split(' ')).toContain('didMethod-local-host-reason');
  });

  it('disables Web and WebVH for a mediator on the private network on a loopback domain', () => {
    // Another machine on the LAN can't reach this machine's loopback.
    renderField({
      support: loopbackAddress,
      mediatorIsLocal: true,
      mediatorIsLoopback: false,
      value: 'webvh',
    });

    expect(option('Web (did:web)').disabled).toBe(true);
    expect(option('WebVH (did:webvh)').disabled).toBe(true);
    expect(screen.getByTestId('did-method-local-host-reason')).toBeInTheDocument();
  });

  it('keeps WebVH enabled for a local mediator on a loopback domain', () => {
    renderField({
      support: loopbackAddress,
      mediatorIsLocal: true,
      mediatorIsLoopback: true,
      value: 'webvh',
    });

    expect(option('WebVH (did:webvh)').disabled).toBe(false);
    expect(option('Web (did:web)').disabled).toBe(false);
  });

  it('disables only Web on a localhost name with a local mediator, and says why', () => {
    renderField({ support: loopback, mediatorIsLocal: true, mediatorIsLoopback: true });

    expect(option('Web (did:web)').disabled).toBe(true);
    expect(option('WebVH (did:webvh)').disabled).toBe(false);
    expect(screen.getByTestId('did-method-web-reason')).toHaveTextContent(
      'This gateway serves its DIDs on localhost:8183 over plain HTTP, but a did:web is always fetched over HTTPS, so no mediator can resolve it. Use did:peer or did:webvh.'
    );
  });

  it('gives the softer hint for a private domain only while Web or WebVH is selected', () => {
    const { rerender } = renderField({
      support: privateHost,
      mediatorIsLocal: false,
      mediatorIsLoopback: false,
      value: 'web',
    });

    expect(option('Web (did:web)').disabled).toBe(false);
    expect(screen.getByTestId('did-method-local-host-reason')).toHaveTextContent(
      "This gateway's DIDs are on 192.168.1.20:8183, a local-network address a hosted mediator usually can't reach. Use did:peer unless the mediator is on the same network."
    );

    rerender(
      <DidMethodField
        value="peer"
        onChange={jest.fn()}
        support={privateHost}
        mediatorIsLocal={false}
        mediatorIsLoopback={false}
        help="Which method to use."
      />
    );
    expect(screen.queryByTestId('did-method-local-host-reason')).toBeNull();
  });

  it('shows a placeholder while it loads, with nothing selected', () => {
    renderField({ value: '', support: null, loading: true });

    expect(option('Checking which DID methods work here...').disabled).toBe(true);
    expect(screen.getByTestId('did-method')).toHaveAttribute('aria-busy', 'true');
    expect((screen.getByTestId('did-method') as HTMLSelectElement).value).toBe('');
  });

  it('shows a plain placeholder when nothing is selected and nothing is loading', () => {
    renderField({ value: '', support: null });

    expect(option('Select a DID method')).toBeInTheDocument();
  });

  it('reports the method the user picks', () => {
    const onChange = jest.fn();
    renderField({ onChange });

    fireEvent.change(screen.getByTestId('did-method'), { target: { value: 'webvh' } });

    expect(onChange).toHaveBeenCalledWith('webvh');
  });
});
