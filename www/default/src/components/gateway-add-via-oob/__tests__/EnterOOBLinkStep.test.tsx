import React from 'react';
import { fireEvent, render, screen } from '@testing-library/react';
import '@testing-library/jest-dom';
import EnterOOBLinkStep from '../EnterOOBLinkStep';

const LINK = 'https://mediator.example/oob?_oobid=abc';

const renderStep = (props: Partial<React.ComponentProps<typeof EnterOOBLinkStep>> = {}) => {
  const onNext = jest.fn();
  render(<EnterOOBLinkStep onNext={onNext} onCancel={jest.fn()} {...props} />);
  return {
    onNext,
    link: screen.getByLabelText(/Connection Point Link/),
    secret: screen.getByLabelText(/Connection Secret/),
  };
};

describe('EnterOOBLinkStep', () => {
  it('passes a valid link and its secret on', () => {
    const { onNext, link, secret } = renderStep();

    fireEvent.change(link, { target: { value: LINK } });
    fireEvent.change(secret, { target: { value: 'shh' } });
    fireEvent.click(screen.getByRole('button', { name: /Next/ }));

    expect(onNext).toHaveBeenCalledWith(LINK, 'shh');
  });

  it('starts from the link and secret it was given', () => {
    const { link, secret } = renderStep({ initialLink: LINK, initialSecret: 'shh' });

    expect(link).toHaveValue(LINK);
    expect(secret).toHaveValue('shh');
  });

  it('refuses something that is not a link', () => {
    const { onNext, link, secret } = renderStep();

    fireEvent.change(link, { target: { value: 'not a url' } });
    fireEvent.change(secret, { target: { value: 'shh' } });
    fireEvent.submit(link);

    expect(onNext).not.toHaveBeenCalled();
    expect(screen.getAllByRole('alert')).toHaveLength(2);
  });

  it('asks for the secret', () => {
    const { onNext, link } = renderStep({ initialLink: LINK });

    fireEvent.submit(link);

    expect(onNext).not.toHaveBeenCalled();
    expect(screen.getAllByRole('alert')[0]).toHaveTextContent('Connection secret is required');
  });

  it('has no DID method notice and no Back button, since it is the first step', () => {
    renderStep();

    expect(screen.queryByTestId('oob-did-method-switch')).toBeNull();
    expect(screen.queryByRole('button', { name: /Back/ })).toBeNull();
  });
});
