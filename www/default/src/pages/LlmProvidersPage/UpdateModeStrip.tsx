import React from 'react';
import type { UpdateMode } from './updateReview';

interface Props {
  mode: UpdateMode;
  saving: boolean;
  onChange: (mode: UpdateMode) => void;
}

export const MODE_DESCRIPTION: Record<UpdateMode, string> = {
  manual:
    'Manual: the daily check tells you when a new model list is published. Nothing installs until you review it. Surfaces keep their configured models either way.',
  automatic:
    'Automatic: a new model list installs after the daily check. A list that retires a model in use within 14 days is held back for you to review. Surfaces keep their configured models either way.',
};

const OPTIONS: { mode: UpdateMode; label: string }[] = [
  { mode: 'manual', label: 'Manual' },
  { mode: 'automatic', label: 'Automatic' },
];

/** The "Model list updates" strip above the built-in providers table. */
const UpdateModeStrip: React.FC<Props> = ({ mode, saving, onChange }) => (
  <div
    className="d-flex flex-wrap align-items-center justify-content-between gap-3 border rounded p-3 mb-3"
    data-testid="llm-update-mode"
  >
    <div className="flex-grow-1" style={{ flexBasis: '26rem', minWidth: 0 }}>
      <div className="fw-semibold">Model list updates</div>
      <small className="text-muted" data-testid="llm-update-mode-description">
        {MODE_DESCRIPTION[mode]}
      </small>
    </div>
    <div role="radiogroup" aria-label="Model list updates">
      {OPTIONS.map(option => (
        <div
          key={option.mode}
          className="form-check form-check-inline d-inline-flex align-items-center gap-2 ps-0"
        >
          <input
            type="radio"
            className="form-check-input m-0"
            id={`llm-update-mode-${option.mode}`}
            name="llm-update-mode"
            checked={mode === option.mode}
            disabled={saving}
            onChange={() => onChange(option.mode)}
            data-testid={`llm-update-mode-${option.mode}`}
          />
          <label className="form-check-label" htmlFor={`llm-update-mode-${option.mode}`}>
            {option.label}
          </label>
        </div>
      ))}
    </div>
  </div>
);

export default UpdateModeStrip;
