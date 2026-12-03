import {
  firstEnabledModelValue,
  isModelEnabled,
  isModelSelectable,
  modelOptionLabel,
  selectableModels,
} from './modelVisibility';

describe('modelVisibility', () => {
  describe('isModelEnabled', () => {
    it('treats a missing flag as enabled', () => {
      expect(isModelEnabled({ value: 'gpt-4o' })).toBe(true);
    });

    it('treats enabled: true as enabled', () => {
      expect(isModelEnabled({ value: 'gpt-4o', enabled: true })).toBe(true);
    });

    it('treats enabled: false as disabled', () => {
      expect(isModelEnabled({ value: 'gpt-4o', enabled: false })).toBe(false);
    });
  });

  describe('selectableModels', () => {
    const models = [{ value: 'a' }, { value: 'b', enabled: false }, { value: 'c', enabled: true }];

    it('hides disabled models', () => {
      expect(selectableModels(models, '').map(m => m.value)).toEqual(['a', 'c']);
    });

    it('keeps the current selection visible even when it is disabled', () => {
      expect(selectableModels(models, 'b').map(m => m.value)).toEqual(['a', 'b', 'c']);
    });

    it('does not duplicate the current selection when it is enabled', () => {
      expect(selectableModels(models, 'c').map(m => m.value)).toEqual(['a', 'c']);
    });
  });

  describe('firstEnabledModelValue', () => {
    it('returns the first enabled model value, skipping disabled ones', () => {
      expect(firstEnabledModelValue([{ value: 'a', enabled: false }, { value: 'b' }])).toBe('b');
    });

    it('returns an empty string when every model is disabled', () => {
      expect(firstEnabledModelValue([{ value: 'a', enabled: false }])).toBe('');
    });

    it('returns an empty string for an empty list', () => {
      expect(firstEnabledModelValue([])).toBe('');
    });

    it('skips a retired model', () => {
      expect(firstEnabledModelValue([{ value: 'a', status: 'retired' }, { value: 'b' }])).toBe('b');
    });
  });

  describe('lifecycle', () => {
    const retiresAt = '2027-01-15T00:00:00Z';
    const BEFORE_RETIREMENT = Date.parse('2026-12-01T00:00:00Z');
    const AFTER_RETIREMENT = Date.parse(retiresAt);
    const models = [
      { value: 'old', status: 'retired' as const, retires_at: retiresAt },
      { value: 'mid', status: 'deprecated' as const, retires_at: retiresAt },
      { value: 'new', status: 'active' as const },
    ];

    it('keeps a deprecated model selectable and hides a retired one', () => {
      expect(models.map(model => isModelSelectable(model, BEFORE_RETIREMENT))).toEqual([
        false,
        true,
        true,
      ]);
      expect(selectableModels(models, '', BEFORE_RETIREMENT).map(m => m.value)).toEqual([
        'mid',
        'new',
      ]);
    });

    it('hides a deprecated model once its retirement date has passed', () => {
      expect(isModelSelectable(models[1], AFTER_RETIREMENT)).toBe(false);
      expect(selectableModels(models, '', AFTER_RETIREMENT).map(m => m.value)).toEqual(['new']);
      expect(firstEnabledModelValue(models, AFTER_RETIREMENT)).toBe('new');
    });

    it('keeps a deprecated model with a future retirement date selectable', () => {
      expect(isModelSelectable(models[1], BEFORE_RETIREMENT)).toBe(true);
      expect(firstEnabledModelValue(models, BEFORE_RETIREMENT)).toBe('mid');
    });

    it('keeps a retired model visible on a configuration that already uses it', () => {
      expect(selectableModels(models, 'old', BEFORE_RETIREMENT).map(m => m.value)).toEqual([
        'old',
        'mid',
        'new',
      ]);
    });

    it('keeps a past-retirement model visible on a configuration that already uses it', () => {
      expect(selectableModels(models, 'mid', AFTER_RETIREMENT).map(m => m.value)).toEqual([
        'mid',
        'new',
      ]);
    });

    it('labels a deprecated model with its retirement date', () => {
      expect(
        modelOptionLabel(
          { name: 'Mid', status: 'deprecated', retires_at: retiresAt },
          BEFORE_RETIREMENT
        )
      ).toBe('Mid (deprecated, retires on 2027-01-15)');
    });

    it('labels a deprecated model retired once its retirement date has passed', () => {
      expect(
        modelOptionLabel(
          { name: 'Mid', status: 'deprecated', retires_at: retiresAt },
          AFTER_RETIREMENT
        )
      ).toBe('Mid (retired)');
    });

    it('labels a deprecated model without a date and a retired model', () => {
      expect(modelOptionLabel({ name: 'Mid', status: 'deprecated' })).toBe('Mid (deprecated)');
      expect(
        modelOptionLabel(
          { name: 'Old', status: 'retired', retires_at: retiresAt },
          BEFORE_RETIREMENT
        )
      ).toBe('Old (retired)');
    });

    it('leaves an active or status-less model name unchanged', () => {
      expect(modelOptionLabel({ name: 'New', status: 'active' })).toBe('New');
      expect(modelOptionLabel({ name: 'New' })).toBe('New');
    });
  });
});
