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

describe('IdeCatalogPanel — project attribution', () => {
  const projectToggles = () => ({
    attribution: screen.getByTestId('ide-catalog-project-attribution-toggle') as HTMLInputElement,
    required: screen.getByTestId('ide-catalog-project-required-toggle') as HTMLInputElement,
  });

  it('disables and unchecks the required switch while project attribution is off', () => {
    renderPanel({ project_attribution: false, project_required: true });
    const { required } = projectToggles();

    expect(required.disabled).toBe(true);
    expect(required.checked).toBe(false);
    expect(screen.queryByTestId('ide-catalog-project-attribution-warning')).toBeNull();
  });

  it('warns that other Teams do not cap a request once project attribution is on', () => {
    const { updateField } = renderPanel({ project_attribution: true });
    const { required } = projectToggles();

    expect(required.disabled).toBe(false);
    expect(screen.getByTestId('ide-catalog-project-attribution-warning').textContent).toContain(
      'other Teams neither see nor cap it'
    );

    fireEvent.click(required);
    expect(updateField).toHaveBeenCalledWith('project_required', true);
  });

  it('turning project attribution off also clears the required switch', () => {
    const { updateFields } = renderPanel({ project_attribution: true, project_required: true });

    fireEvent.click(projectToggles().attribution);

    expect(updateFields).toHaveBeenCalledWith({
      project_attribution: false,
      project_required: false,
    });
  });

  it('turning project attribution on leaves the required switch as it was', () => {
    const { updateFields } = renderPanel({ project_attribution: false });

    fireEvent.click(projectToggles().attribution);

    expect(updateFields).toHaveBeenCalledWith({ project_attribution: true });
  });
});
