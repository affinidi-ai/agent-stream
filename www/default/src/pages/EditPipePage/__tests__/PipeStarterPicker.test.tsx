import React from 'react';
import { render, screen } from '@testing-library/react';
import PipeStarterPicker from '../PipeStarterPicker';

function renderPicker(surfaceKind?: 'llm' | 'ide') {
  return render(
    <PipeStarterPicker
      templates={[]}
      loading={false}
      error={null}
      applyingStarterId={null}
      expandedId={null}
      onToggleExpand={jest.fn()}
      onApply={jest.fn()}
      onCancel={jest.fn()}
      onStartBlank={jest.fn()}
      surfaceKind={surfaceKind}
    />
  );
}

describe('PipeStarterPicker', () => {
  it('names an LLM Surface by default', () => {
    renderPicker();
    expect(screen.getByText(/Create new LLM Surface/)).toBeInTheDocument();
    expect(
      screen.getByRole('dialog', { name: 'Pick a starter template for this LLM Surface' })
    ).toBeInTheDocument();
    expect(screen.queryByText(/IDE Surface/)).not.toBeInTheDocument();
  });

  it('names an IDE Surface when creating one', () => {
    renderPicker('ide');
    expect(screen.getByText(/Create new IDE Surface/)).toBeInTheDocument();
    expect(
      screen.getByRole('dialog', { name: 'Pick a starter template for this IDE Surface' })
    ).toBeInTheDocument();
    expect(screen.queryByText(/LLM Surface/)).not.toBeInTheDocument();
  });
});
