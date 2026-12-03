import React from 'react';
import { fireEvent, render, screen } from '@testing-library/react';
import { IdeCatalogPanel } from '../panels';

function renderPanel(config: Record<string, unknown>) {
  const updateField = jest.fn();
  const updateFields = jest.fn();
  render(
    <IdeCatalogPanel
      node={{
        id: 'ide-catalog',
        type: 'ide-catalog',
        label: 'Catalogue',
        configured: true,
        config,
      }}
      config={config}
      updateField={updateField}
      updateFields={updateFields}
      allNodes={[]}
    />
  );
  return {
    updateField,
    updateFields,
    passthrough: screen.getByTestId('ide-catalog-anthropic-passthrough-toggle') as HTMLInputElement,
    forwarding: screen.getByTestId(
      'ide-catalog-forward-caller-credential-toggle'
    ) as HTMLInputElement,
  };
}

describe('IdeCatalogPanel — Anthropic pass-through', () => {
  it('disables and unchecks credential forwarding while pass-through is off', () => {
    const { forwarding } = renderPanel({
      anthropic_passthrough: false,
      forward_caller_credential: true,
    });

    expect(forwarding.disabled).toBe(true);
    expect(forwarding.checked).toBe(false);
    expect(screen.queryByTestId('ide-catalog-forward-caller-credential-warning')).toBeNull();
  });

  it('warns that a member host receives the callers credentials while forwarding is on', () => {
    renderPanel({ anthropic_passthrough: true, forward_caller_credential: true });

    expect(
      screen.getByTestId('ide-catalog-forward-caller-credential-warning').textContent
    ).toContain('point it at a host of their own');
  });

  it('offers credential forwarding once pass-through is on', () => {
    const { forwarding, updateField } = renderPanel({ anthropic_passthrough: true });

    expect(forwarding.disabled).toBe(false);
    expect(forwarding.checked).toBe(false);
    expect(screen.queryByTestId('ide-catalog-forward-caller-credential-warning')).toBeNull();
    fireEvent.click(forwarding);
    expect(updateField).toHaveBeenCalledWith('forward_caller_credential', true);
  });

  it('turning pass-through off also turns credential forwarding off', () => {
    const { passthrough, updateFields } = renderPanel({
      anthropic_passthrough: true,
      forward_caller_credential: true,
    });

    fireEvent.click(passthrough);

    expect(updateFields).toHaveBeenCalledWith({
      anthropic_passthrough: false,
      forward_caller_credential: false,
    });
  });

  it('turning pass-through on leaves credential forwarding as it was', () => {
    const { passthrough, updateFields } = renderPanel({ anthropic_passthrough: false });

    fireEvent.click(passthrough);

    expect(updateFields).toHaveBeenCalledWith({ anthropic_passthrough: true });
  });
});
