import React from 'react';
import { render, screen } from '@testing-library/react';
import '@testing-library/jest-dom';
import OverviewTab, { GatewayFormStatus } from '../OverviewTab';

const renderTab = (status: GatewayFormStatus, isSelfGateway = false) =>
  render(
    <OverviewTab
      form={{
        name: 'Remote',
        description: '',
        did: 'did:peer:2.test',
        gateway_type: isSelfGateway ? 'self' : 'remote',
        status,
      }}
      setForm={jest.fn()}
      isEditMode
      isSelfGateway={isSelfGateway}
      saving={false}
      handleSubmit={jest.fn()}
      handleDelete={jest.fn()}
      onNavigate={jest.fn()}
    />
  );

const enabled = () => screen.getByLabelText(/Gateway Enabled/) as HTMLInputElement;

describe('OverviewTab Gateway Enabled', () => {
  it('is locked, with the status label, while the gateway waits for mediator access', () => {
    renderTab('awaiting-mediator-access');

    expect(enabled()).toBeDisabled();
    expect(enabled().checked).toBe(false);
    expect(screen.getByTestId('gateway-editor-mediator-access-status')).toHaveTextContent(
      'Waiting for mediator access'
    );
  });

  it('is locked while the gateway is pending', () => {
    renderTab('pending');

    expect(enabled()).toBeDisabled();
    expect(screen.queryByTestId('gateway-editor-mediator-access-status')).toBeNull();
  });

  it('can be changed on an active or disabled gateway', () => {
    const { unmount } = renderTab('active');
    expect(enabled()).toBeEnabled();
    expect(enabled().checked).toBe(true);
    unmount();

    renderTab('disabled');
    expect(enabled()).toBeEnabled();
    expect(enabled().checked).toBe(false);
  });

  it('stays locked on the self gateway', () => {
    renderTab('active', true);

    expect(enabled()).toBeDisabled();
  });
});
