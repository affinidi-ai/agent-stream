/**
 * Per-model enable/disable and lifecycle for the LLM provider catalog. A model
 * is selectable unless it is explicitly disabled (`enabled === false`) or
 * retired (`status: 'retired'` or `retires_at` passed); a missing flag means
 * enabled and a missing status means active, so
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

/** Epoch milliseconds of an RFC 3339 timestamp; `Infinity` when absent or unparsable. */
export const lifecycleTime = (timestamp?: string): number => {
  const time = timestamp ? new Date(timestamp).getTime() : NaN;
  return Number.isNaN(time) ? Number.POSITIVE_INFINITY : time;
};

/** Whether requests to the model are refused at `now`, as the backend decides. */
export const isModelRetired = (model: ModelLifecycleFields, now: number = Date.now()): boolean =>
  model.status === 'retired' || lifecycleTime(model.retires_at) <= now;

/** Offered for a new selection: enabled and not retired at `now`. */
export const isModelSelectable = (model: SelectableModel, now: number = Date.now()): boolean =>
  isModelEnabled(model) && !isModelRetired(model, now);

/**
 * Models to offer in a picker: every selectable model plus the currently-selected
 * one, so a pipe already bound to a now-disabled or retired model keeps showing
 * its selection instead of silently blanking it.
 */
export const selectableModels = <M extends SelectableModel>(
  models: M[],
  currentValue: string,
  now: number = Date.now()
): M[] => models.filter(model => isModelSelectable(model, now) || model.value === currentValue);

/** Value of the first selectable model, for defaulting when the provider changes. */
export const firstEnabledModelValue = (
  models: SelectableModel[],
  now: number = Date.now()
): string => models.find(model => isModelSelectable(model, now))?.value ?? '';

/** Calendar date (UTC, `YYYY-MM-DD`) of an RFC 3339 timestamp; the input when unparsable. */
export const lifecycleDate = (timestamp: string): string => {
  const date = new Date(timestamp);
  return Number.isNaN(date.getTime()) ? timestamp : date.toISOString().slice(0, 10);
};

/** Lifecycle note shown next to a model name at `now`, or `''` for an active model. */
export const modelLifecycleNote = (
  model: ModelLifecycleFields,
  now: number = Date.now()
): string => {
  if (isModelRetired(model, now)) return 'retired';
  if (model.status !== 'deprecated') return '';
  return model.retires_at
    ? `deprecated, retires on ${lifecycleDate(model.retires_at)}`
    : 'deprecated';
};

/** Picker option text: the model name plus its lifecycle note at `now`. */
export const modelOptionLabel = (
  model: ModelLifecycleFields & { name: string },
  now: number = Date.now()
): string => {
  const note = modelLifecycleNote(model, now);
  return note ? `${model.name} (${note})` : model.name;
};
