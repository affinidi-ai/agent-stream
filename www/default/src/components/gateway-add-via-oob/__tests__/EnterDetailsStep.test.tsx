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

const mountStep = (props: Partial<React.ComponentProps<typeof EnterDetailsStep>> = {}) => {
  const onNext = jest.fn();
  render(<EnterDetailsStep onNext={onNext} onCancel={jest.fn()} initialName="Remote" {...props} />);
  return onNext;
};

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

    expect(onNext).toHaveBeenCalledWith('Remote', '', 'peer');
  });

  it('starts on Web when the DID methods could not be read', () => {
    const onNext = mountStep({ didMethodSupport: null });

    expect(method().value).toBe('web');
    fireEvent.click(screen.getByTestId('wizard-next'));
    expect(onNext).toHaveBeenCalledWith('Remote', '', 'web');
  });

  it('keeps Web and WebVH enabled, with the hint, since the inviter mediator is not known', () => {
    mountStep({ didMethodSupport: loopback, initialDidMethod: 'webvh' });

    expect(method().value).toBe('webvh');
    expect(
      (screen.getByRole('option', { name: 'Web (did:web)' }) as HTMLOptionElement).disabled
    ).toBe(false);
    expect(
      (screen.getByRole('option', { name: 'WebVH (did:webvh)' }) as HTMLOptionElement).disabled
    ).toBe(false);
    expect(screen.getByTestId('did-method-local-host-reason')).toBeInTheDocument();
  });

  it('disables Web when the DID host is a localhost name', () => {
    mountStep({
      didMethodSupport: { ...loopback, did_host: 'localhost:8448', did_web_unresolvable: true },
    });

    expect(method().value).toBe('peer');
    expect(
      (screen.getByRole('option', { name: 'Web (did:web)' }) as HTMLOptionElement).disabled
    ).toBe(true);
    expect(screen.getByTestId('did-method-web-reason')).toBeInTheDocument();
  });
});
