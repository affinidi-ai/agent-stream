import React from 'react';
import { fireEvent, render, screen } from '@testing-library/react';
import '@testing-library/jest-dom';
import EnterOOBLinkStep from '../EnterOOBLinkStep';

const HOSTED = 'https://mediator.example/oob?_oobid=abc';
const NOTICE =
  "The inviter's mediator at mediator.example is hosted. This connection uses did:peer.";

const renderStep = (props: Partial<React.ComponentProps<typeof EnterOOBLinkStep>> = {}) => {
  const onLinkChange = jest.fn();
  render(
    <EnterOOBLinkStep
      onNext={jest.fn()}
      onCancel={jest.fn()}
      onLinkChange={onLinkChange}
      {...props}
    />
  );
  return { onLinkChange, input: screen.getByLabelText(/Connection Point Link/) };
};

describe('EnterOOBLinkStep DID method notice', () => {
  it('reports a pasted link and renders the notice it is given in a status region', () => {
    const { onLinkChange, input } = renderStep({ didMethodNotice: NOTICE });

    fireEvent.paste(input, { clipboardData: { getData: () => HOSTED } });

    expect(onLinkChange).toHaveBeenCalledWith(HOSTED);
    const region = screen.getByTestId('oob-did-method-switch');
    expect(region).toHaveAttribute('role', 'status');
    expect(region).toHaveTextContent(NOTICE);
  });

  it('reports a typed link when the field loses focus', () => {
    const { onLinkChange, input } = renderStep();

    fireEvent.change(input, { target: { value: HOSTED } });
    expect(onLinkChange).not.toHaveBeenCalled();
    fireEvent.blur(input);

    expect(onLinkChange).toHaveBeenCalledWith(HOSTED);
  });

  it('renders no notice when none is passed', () => {
    renderStep();

    expect(screen.getByTestId('oob-did-method-switch')).toBeEmptyDOMElement();
  });

  it('does not report a link while it is partial or invalid', () => {
    const { onLinkChange, input } = renderStep();

    for (const partial of ['h', 'https://', 'not a url']) {
      fireEvent.change(input, { target: { value: partial } });
      fireEvent.blur(input);
      fireEvent.paste(input, { clipboardData: { getData: () => partial } });
    }

    expect(onLinkChange).not.toHaveBeenCalled();
  });
});
