import { approvedProvider, awaitsApproval } from '../helpers';

describe('provider approval', () => {
  it('awaits approval only for a refresh-added provider that is not enabled', () => {
    expect(awaitsApproval({ added_by_refresh: true, enabled: false })).toBe(true);
    expect(awaitsApproval({ added_by_refresh: true })).toBe(true);
    expect(awaitsApproval({ added_by_refresh: true, enabled: true })).toBe(false);
    expect(awaitsApproval({ enabled: false })).toBe(false);
    expect(awaitsApproval({ added_by_refresh: 'true', enabled: false })).toBe(false);
  });

  it('enables the provider and each model and keeps every other field', () => {
    const raw = {
      enum_value: 'acme',
      name: 'Acme',
      enabled: false,
      added_by_refresh: true,
      default_base_url: 'https://api.acme.example',
      models: [
        { value: 'acme-1', enabled: false, cost_per_1k_input: 1 },
        { value: 'acme-2', enabled: false },
      ],
    };
    expect(approvedProvider(raw)).toEqual({
      ...raw,
      enabled: true,
      models: [
        { value: 'acme-1', enabled: true, cost_per_1k_input: 1 },
        { value: 'acme-2', enabled: true },
      ],
    });
    expect(raw.models[0].enabled).toBe(false);
  });
});
