/**
 * Per-model enable/disable and lifecycle for the LLM provider catalog. A model
 * is selectable unless it is explicitly disabled (`enabled === false`) or
 * `retired`; a missing flag means enabled and a missing status means active, so
 * existing catalog entries stay visible without editing each one.
 */

export type ModelStatus = 'active' | 'deprecated' | 'retired';

export interface ModelLifecycleFields {
  status?: ModelStatus;
  deprecated_at?: string;
  retires_at?: string;
  replacement?: string;
}

export interface SelectableModel extends ModelLifecycleFields {
  value: string;
  enabled?: boolean;
}

export const isModelEnabled = (model: SelectableModel): boolean => model.enabled !== false;

/** Offered for a new selection: enabled and not retired. */
export const isModelSelectable = (model: SelectableModel): boolean =>
  isModelEnabled(model) && model.status !== 'retired';

/**
 * Models to offer in a picker: every selectable model plus the currently-selected
 * one, so a pipe already bound to a now-disabled or retired model keeps showing
 * its selection instead of silently blanking it.
 */
export const selectableModels = <M extends SelectableModel>(
  models: M[],
  currentValue: string
): M[] => models.filter(model => isModelSelectable(model) || model.value === currentValue);

/** Value of the first selectable model, for defaulting when the provider changes. */
export const firstEnabledModelValue = (models: SelectableModel[]): string =>
  models.find(isModelSelectable)?.value ?? '';

/** Calendar date (UTC, `YYYY-MM-DD`) of an RFC 3339 timestamp; the input when unparsable. */
export const lifecycleDate = (timestamp: string): string => {
  const date = new Date(timestamp);
  return Number.isNaN(date.getTime()) ? timestamp : date.toISOString().slice(0, 10);
};

/** Lifecycle note shown next to a model name, or `''` for an active model. */
export const modelLifecycleNote = (model: ModelLifecycleFields): string => {
  if (model.status === 'retired') return 'retired';
  if (model.status !== 'deprecated') return '';
  return model.retires_at
    ? `deprecated, retires on ${lifecycleDate(model.retires_at)}`
    : 'deprecated';
};

/** Picker option text: the model name plus its lifecycle note. */
export const modelOptionLabel = (model: ModelLifecycleFields & { name: string }): string => {
  const note = modelLifecycleNote(model);
  return note ? `${model.name} (${note})` : model.name;
};
