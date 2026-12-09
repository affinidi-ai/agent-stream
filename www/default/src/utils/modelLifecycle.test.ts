import {
  groupByRemovedModel,
  isDashboardPath,
  isModelLifecycleNotification,
  lifecycleBadgeText,
  lifecycleNoticeLink,
  lifecycleSummary,
  lifecycleVariant,
  modelRefDestination,
  modelRefTarget,
  nodeLifecycleBadges,
  nodeLifecycleModels,
  removalAttentionText,
  removalDateText,
  removalPanelText,
  removalPhrase,
  removalStripText,
  saveLifecycleWarning,
  variantKeepsBase,
  type LifecycleReference,
} from './modelLifecycle';

const ref = (path: string, extra: Partial<LifecycleReference> = {}): LifecycleReference => ({
  model: 'gpt-old',
  kind: 'provider',
  path,
  status: 'deprecated',
  retires_at: '2027-01-15T00:00:00Z',
  replacement: 'gpt-new',
  config_url: `/llm/p1?model_ref=${encodeURIComponent(path)}`,
  ...extra,
});

const BEFORE_RETIREMENT = Date.parse('2026-12-01T00:00:00Z');
const AFTER_RETIREMENT = Date.parse('2027-01-15T00:00:00Z');

describe('modelLifecycle', () => {
  describe('saveLifecycleWarning', () => {
    const pipes = [
      {
        tenant_id: null,
        pipe_id: 'p1',
        pipe_name: 'Support',
        references: [ref('/pipe_type/provider/model'), ref('/judge/llm/model')],
      },
    ];

    it('names each deprecated model of the saved Surface once', () => {
      expect(saveLifecycleWarning(pipes, 'p1', BEFORE_RETIREMENT)).toBe(
        'This Surface uses a deprecated model: gpt-old (deprecated, retires on 2027-01-15). Requests fail from the retirement date.'
      );
    });

    it('calls a model retired once its retirement date has passed', () => {
      expect(saveLifecycleWarning(pipes, 'p1', AFTER_RETIREMENT)).toBe(
        'This Surface uses a retired model: gpt-old (retired). Requests to a retired model fail.'
      );
    });

    it('is null for a Surface without deprecated models', () => {
      expect(saveLifecycleWarning(pipes, 'other')).toBeNull();
      expect(saveLifecycleWarning([], 'p1')).toBeNull();
    });
  });

  describe('lifecycle notifications', () => {
    it('recognises only system model lifecycle notices', () => {
      expect(
        isModelLifecycleNotification({
          notification_type: 'system',
          metadata: { action: 'model_lifecycle' },
        })
      ).toBe(true);
      expect(
        isModelLifecycleNotification({
          notification_type: 'general',
          metadata: { action: 'model_lifecycle' },
        })
      ).toBe(false);
      expect(
        isModelLifecycleNotification({
          notification_type: 'system',
          metadata: { action: 'llm_catalog_update' },
        })
      ).toBe(false);
    });

    it('links only to a dashboard path', () => {
      expect(lifecycleNoticeLink({ config_url: '/llm/p1?model_ref=%2Fjudge' })).toBe(
        '/llm/p1?model_ref=%2Fjudge'
      );
      expect(lifecycleNoticeLink({ config_url: '//evil.example/x' })).toBeNull();
      expect(lifecycleNoticeLink({ config_url: 'https://evil.example' })).toBeNull();
      expect(lifecycleNoticeLink({})).toBeNull();
      expect(lifecycleNoticeLink(null)).toBeNull();
    });
  });

  describe('modelRefTarget', () => {
    it.each([
      ['/pipe_type/provider/model', 'pipe-upstream'],
      ['/failover/targets/0/llm/model', 'pipe-upstream'],
      ['/load_balancing/targets/1/llm/model', 'pipe-upstream'],
      ['/routing_rules/0/target/llm/model', 'pipe-router'],
      ['/judge/llm/model', 'pipe-judge'],
      ['/jury/jurors/2/llm/model', 'pipe-juror-2'],
      ['/decider/candidates/1/llm/model', 'pipe-candidate-1'],
      ['/decider/llm/model', 'pipe-decider'],
      ['/decider/mirror/merger/model', 'pipe-decider'],
      ['/prompt_guard/llm_pii/0/model', 'pipe-prompt-guard-request'],
      ['/cache/embedder/model', '__surface__'],
    ])('maps %s to %s on the base', (path, nodeId) => {
      expect(modelRefTarget(path)).toEqual({ variantIndex: null, nodeId });
    });

    it('reads the Variant index from an override path', () => {
      expect(modelRefTarget('/variants/3/overrides/jury/jurors/0/llm/model')).toEqual({
        variantIndex: 3,
        nodeId: 'pipe-juror-0',
      });
    });

    it('returns null for an unknown or IDE Catalogue path', () => {
      expect(modelRefTarget('/pipe_type/config/members/0')).toBeNull();
      expect(modelRefTarget('/unknown/model')).toBeNull();
      expect(modelRefTarget('')).toBeNull();
    });
  });

  describe('nodeLifecycleBadges', () => {
    const references = [
      ref('/pipe_type/provider/model'),
      ref('/judge/llm/model', { status: 'retired' }),
      ref('/cache/embedder/model'),
      ref('/variants/0/overrides/pipe_type/provider/model'),
    ];

    it('badges the base nodes only, skipping Surface settings', () => {
      expect(nodeLifecycleBadges(references, null, undefined, BEFORE_RETIREMENT)).toEqual({
        'pipe-upstream': 'Deprecated model',
        'pipe-judge': 'Retired model',
      });
    });

    it('badges the nodes of the active Variant and the base nodes it keeps', () => {
      const ownUpstream = { complete: true, pipe_type: {} };
      expect(nodeLifecycleBadges(references, 0, ownUpstream, BEFORE_RETIREMENT)).toEqual({
        'pipe-upstream': 'Deprecated model',
      });
      expect(nodeLifecycleBadges(references, 1, ownUpstream, BEFORE_RETIREMENT)).toEqual({});
      expect(nodeLifecycleBadges(references, 1, {}, BEFORE_RETIREMENT)).toEqual({
        'pipe-upstream': 'Deprecated model',
        'pipe-judge': 'Retired model',
      });
    });
  });

  describe('variantKeepsBase', () => {
    it('keeps the base upstream unless the Variant sets its own', () => {
      expect(variantKeepsBase('/pipe_type/provider/model', undefined)).toBe(true);
      expect(variantKeepsBase('/pipe_type/provider/model', { judge: {} })).toBe(true);
      expect(variantKeepsBase('/pipe_type/provider/model', { complete: true })).toBe(true);
      expect(variantKeepsBase('/pipe_type/provider/model', { pipe_type: {} })).toBe(false);
    });

    it('keeps a base guard only for a sparse Variant that leaves it unset', () => {
      expect(variantKeepsBase('/judge/llm/model', {})).toBe(true);
      expect(variantKeepsBase('/judge/llm/model', { judge: {} })).toBe(false);
      expect(variantKeepsBase('/jury/jurors/0/llm/model', { complete: true })).toBe(false);
      expect(variantKeepsBase('/prompt_guard/llm_pii/0/model', { complete: true })).toBe(false);
    });

    it('always keeps blocks a Variant cannot override', () => {
      const frozen = { complete: true, pipe_type: {}, judge: {}, jury: {} };
      expect(variantKeepsBase('/failover/targets/0/llm/model', frozen)).toBe(true);
      expect(variantKeepsBase('/routing_rules/0/target/llm/model', frozen)).toBe(true);
      expect(variantKeepsBase('/decider/llm/model', frozen)).toBe(true);
    });
  });

  describe('modelRefDestination', () => {
    const saved = [{ id: 'v-a' }, { id: 'v-b' }];

    it('opens the base for a base path', () => {
      expect(modelRefDestination('/judge/llm/model', saved, [])).toEqual({
        variantId: null,
        nodeId: 'pipe-judge',
      });
    });

    it('finds a saved Variant by its saved position', () => {
      expect(
        modelRefDestination('/variants/1/overrides/pipe_type/provider/model', saved, ['v-b', 'v-a'])
      ).toEqual({ variantId: 'v-b', nodeId: 'pipe-upstream' });
    });

    it('opens nothing for a Variant deleted before saving or never saved', () => {
      const path = '/variants/1/overrides/pipe_type/provider/model';
      expect(modelRefDestination(path, saved, ['v-a'])).toBeNull();
      expect(
        modelRefDestination('/variants/5/overrides/judge/llm/model', saved, ['v-a'])
      ).toBeNull();
    });

    it('opens nothing for a path with no builder node', () => {
      expect(modelRefDestination('/unknown/model', saved, ['v-a', 'v-b'])).toBeNull();
    });
  });

  describe('lifecycleVariant', () => {
    const saved = [
      { id: 'v-a', overrides: { pipe_type: {} } },
      { id: 'v-b', overrides: { judge: {} } },
    ];

    it('returns base for no Variant', () => {
      expect(lifecycleVariant(saved, null)).toEqual({ variantIndex: null });
    });

    it('finds a saved Variant by id, not by its current position', () => {
      expect(lifecycleVariant(saved, 'v-b')).toEqual({
        variantIndex: 1,
        overrides: { judge: {} },
      });
      expect(lifecycleVariant([saved[1]], 'v-a').variantIndex).toBe(-1);
    });

    it('treats an unsaved Variant as a complete snapshot with its own upstream', () => {
      const unsaved = lifecycleVariant(saved, 'v-new');
      const references = [
        ref('/pipe_type/provider/model'),
        ref('/judge/llm/model'),
        ref('/failover/targets/0/llm/model'),
        ref('/variants/0/overrides/pipe_type/provider/model'),
      ];
      expect(
        nodeLifecycleBadges(references, unsaved.variantIndex, unsaved.overrides, BEFORE_RETIREMENT)
      ).toEqual({ 'pipe-upstream': 'Deprecated model' });
      expect(
        Object.keys(nodeLifecycleModels(references, unsaved.variantIndex, unsaved.overrides))
      ).toEqual(['pipe-upstream']);
      expect(
        nodeLifecycleModels(
          [ref('/variants/0/overrides/judge/llm/model')],
          unsaved.variantIndex,
          unsaved.overrides
        )
      ).toEqual({});
    });
  });

  it('accepts only rooted dashboard paths as links', () => {
    expect(isDashboardPath('/llm/p1?model_ref=%2Fjudge')).toBe(true);
    expect(isDashboardPath('//evil.example/x')).toBe(false);
    expect(isDashboardPath('/\\evil.example')).toBe(false);
    expect(isDashboardPath('https://evil.example')).toBe(false);
  });

  it('prefers retired in badge text', () => {
    expect(lifecycleBadgeText([{ status: 'deprecated' }, { status: 'retired' }])).toBe(
      'Retired model'
    );
    expect(lifecycleBadgeText([{ status: 'deprecated' }])).toBe('Deprecated model');
  });

  it('badges a deprecated model retired once its retirement date has passed', () => {
    const deprecated = { status: 'deprecated' as const, retires_at: '2027-01-15T00:00:00Z' };
    expect(lifecycleBadgeText([deprecated], BEFORE_RETIREMENT)).toBe('Deprecated model');
    expect(lifecycleBadgeText([deprecated], AFTER_RETIREMENT)).toBe('Retired model');
  });

  it('summarises a reference with its date, never its replacement', () => {
    const future = { retires_at: '2099-01-15T00:00:00Z' };
    expect(lifecycleSummary(ref('/judge/llm/model', future))).toBe(
      'gpt-old (deprecated, retires on 2099-01-15)'
    );
    expect(lifecycleSummary(ref('/judge/llm/model', { ...future, replacement: undefined }))).toBe(
      'gpt-old (deprecated, retires on 2099-01-15)'
    );
  });

  it('summarises a reference past its retirement date as retired', () => {
    expect(lifecycleSummary(ref('/judge/llm/model', { retires_at: '2020-01-01T00:00:00Z' }))).toBe(
      'gpt-old (retired)'
    );
  });

  describe('model removal strip', () => {
    const NOW = Date.parse('2026-12-01T00:00:00Z');
    const pipe = (id: string, references: LifecycleReference[]) => ({
      tenant_id: null,
      pipe_id: id,
      pipe_name: `Surface ${id}`,
      references,
    });

    it('formats the removal date as day, short month and year', () => {
      expect(removalDateText('2027-01-15T00:00:00Z')).toBe('15 Jan 2027');
      expect(removalDateText('not a date')).toBe('not a date');
    });

    it('says will be removed for a future date and was removed for a past one', () => {
      expect(removalPhrase({ retires_at: '2027-01-15T00:00:00Z' }, NOW)).toBe(
        'will be removed on 15 Jan 2027'
      );
      expect(removalPhrase({ retires_at: '2026-06-01T00:00:00Z' }, NOW)).toBe(
        'was removed on 1 Jun 2026'
      );
      expect(removalPhrase({ status: 'retired' }, NOW)).toBe('has been removed');
    });

    it('groups Surfaces by model, earliest removal first, counting each Surface once', () => {
      const groups = groupByRemovedModel([
        pipe('a', [
          ref('/pipe_type/provider/model'),
          ref('/judge/llm/model'),
          ref('/jury/jurors/0/llm/model', { model: 'o3', retires_at: '2027-03-31T00:00:00Z' }),
        ]),
        pipe('b', [ref('/pipe_type/provider/model')]),
      ]);
      expect(groups.map(g => [g.model, g.pipes.map(p => p.id)])).toEqual([
        ['gpt-old', ['a', 'b']],
        ['o3', ['a']],
      ]);
    });

    it('keeps the same model at two providers apart when grouping by provider', () => {
      const affected = [
        pipe('a', [ref('/pipe_type/provider/model', { provider_type: 'openai' })]),
        pipe('b', [
          ref('/pipe_type/provider/model', {
            provider_type: 'azure_openai',
            retires_at: '2027-03-31T00:00:00Z',
          }),
        ]),
      ];

      expect(
        groupByRemovedModel(affected, NOW, true).map(g => [g.provider_type, g.retires_at, g.pipes])
      ).toEqual([
        ['openai', '2027-01-15T00:00:00Z', [{ id: 'a', name: 'Surface a' }]],
        ['azure_openai', '2027-03-31T00:00:00Z', [{ id: 'b', name: 'Surface b' }]],
      ]);
      expect(groupByRemovedModel(affected, NOW)).toHaveLength(1);
    });

    it('marks a group retired once its retirement date has passed', () => {
      const affected = [pipe('a', [ref('/pipe_type/provider/model')])];
      expect(groupByRemovedModel(affected, NOW)[0].status).toBe('deprecated');
      expect(groupByRemovedModel(affected, AFTER_RETIREMENT)[0].status).toBe('retired');
    });

    it('names the model and its date when one model is being removed', () => {
      const groups = groupByRemovedModel([
        pipe('a', [ref('/pipe_type/provider/model')]),
        pipe('b', [ref('/pipe_type/provider/model')]),
      ]);
      expect(removalStripText(groups, NOW)).toBe(
        '2 of your Surfaces use gpt-old, which will be removed on 15 Jan 2027. Replace the model in each one before then.'
      );
    });

    it('counts the models and gives the earliest date when several are being removed', () => {
      const groups = groupByRemovedModel([
        pipe('a', [ref('/pipe_type/provider/model')]),
        pipe('b', [
          ref('/pipe_type/provider/model', { model: 'o3', retires_at: '2027-03-31T00:00:00Z' }),
        ]),
      ]);
      expect(removalStripText(groups, NOW)).toBe(
        '2 of your Surfaces use 2 models that are being removed. The earliest is 15 Jan 2027. Replace the model in each one before its removal date.'
      );
    });

    it('is null when no Surface needs attention', () => {
      expect(removalStripText([], NOW)).toBeNull();
    });
  });

  describe('canvas and panel removal text', () => {
    const NOW = Date.parse('2026-12-01T00:00:00Z');
    const saved = {
      model: 'o4-mini',
      status: 'deprecated' as const,
      retires_at: '2027-01-15T00:00:00Z',
    };

    it('keeps the earliest removal per node on the requested Variant only', () => {
      const references = [
        ref('/pipe_type/provider/model', { model: 'o4-mini', retires_at: '2027-03-31T00:00:00Z' }),
        ref('/pipe_type/provider/model', { model: 'o3', retires_at: '2027-01-15T00:00:00Z' }),
        ref('/judge/llm/model'),
        ref('/variants/0/overrides/pipe_type/provider/model', { model: 'gpt-x' }),
        ref('/cache/embedder/model'),
      ];
      expect(nodeLifecycleModels(references, null)).toEqual({
        'pipe-upstream': { model: 'o3', status: 'deprecated', retires_at: '2027-01-15T00:00:00Z' },
        'pipe-judge': {
          model: 'gpt-old',
          status: 'deprecated',
          retires_at: '2027-01-15T00:00:00Z',
        },
      });
      expect(
        Object.keys(nodeLifecycleModels(references, 0, { complete: true, pipe_type: {} }))
      ).toEqual(['pipe-upstream']);
      expect(nodeLifecycleModels([], null)).toEqual({});
    });

    it('shows a sparse Variant the base model its LLM inherits', () => {
      const references = [
        ref('/pipe_type/provider/model', { model: 'o3' }),
        ref('/judge/llm/model'),
      ];
      expect(nodeLifecycleModels(references, 0, { judge: {} })).toEqual({
        'pipe-upstream': { model: 'o3', status: 'deprecated', retires_at: '2027-01-15T00:00:00Z' },
      });
      expect(nodeLifecycleModels(references, 0, { pipe_type: {}, judge: {} })).toEqual({});
    });

    it('marks an inherited failover or load-balancing target as a backup', () => {
      const references = [
        ref('/failover/targets/0/llm/model', { model: 'o3' }),
        ref('/variants/0/overrides/pipe_type/provider/model', {
          model: 'gpt-x',
          retires_at: '2027-03-31T00:00:00Z',
        }),
      ];
      expect(nodeLifecycleModels(references, 0, { complete: true, pipe_type: {} })).toEqual({
        'pipe-upstream': {
          model: 'o3',
          status: 'deprecated',
          retires_at: '2027-01-15T00:00:00Z',
          backup: true,
        },
      });
      expect(
        nodeLifecycleModels([ref('/load_balancing/targets/1/llm/model')], null)['pipe-upstream']
          .backup
      ).toBe(true);
      expect(
        nodeLifecycleModels([ref('/pipe_type/provider/model')], null)['pipe-upstream'].backup
      ).toBeUndefined();
    });

    it('words the popover and panel for a backup target, not the main model', () => {
      const backup = { ...saved, backup: true };
      expect(removalAttentionText(backup, 'LLM', NOW)).toEqual({
        title: 'Model being removed',
        lead: 'This LLM uses ',
        emphasis: 'o4-mini',
        detail:
          ', a failover or load-balancing target, which will be removed on 15 Jan 2027. From then on, every request to this Surface fails. Open the LLM to replace it in failover or load balancing.',
      });
      expect(removalPanelText(backup, 'o3', { status: 'active' }, NOW)).toEqual({
        title: 'o4-mini will be removed on 15 Jan 2027',
        detail: 'Replace it in failover or load balancing, then save.',
      });
    });

    it('words the popover for a retired backup target', () => {
      const retired = removalAttentionText(
        { ...saved, status: 'retired', retires_at: '2026-06-01T00:00:00Z', backup: true },
        'LLM',
        NOW
      );
      expect(retired.title).toBe('Model removed');
      expect(retired.lead).toBe('This LLM uses ');
      expect(retired.detail).toContain('a failover or load-balancing target, which ');
      expect(retired.detail).toContain('. Every request to this Surface fails. ');
      expect(retired.detail).not.toContain('From then on');
    });

    it('words the popover for a future and a past removal', () => {
      expect(removalAttentionText(saved, 'LLM', NOW)).toEqual({
        title: 'Model being removed',
        lead: 'This LLM uses ',
        emphasis: 'o4-mini',
        detail:
          ', which will be removed on 15 Jan 2027. After that, this Surface stops working. Open the LLM to choose another model.',
      });
      const past = removalAttentionText(
        { ...saved, status: 'retired', retires_at: '2026-06-01T00:00:00Z' },
        'LLM',
        NOW
      );
      expect(past.title).toBe('Model removed');
      expect(past.detail).toBe(
        ', which was removed on 1 Jun 2026. Requests to it fail. Open the LLM to choose another model.'
      );
    });

    it('tells the builder what to do for the model picked in the panel', () => {
      expect(removalPanelText(saved, 'o4-mini', saved, NOW)).toEqual({
        title: 'o4-mini will be removed on 15 Jan 2027',
        detail: 'Choose another model in Model below, then save.',
      });
      expect(removalPanelText(saved, '', undefined, NOW).detail).toBe(
        'Choose another model in Model below, then save.'
      );
      expect(removalPanelText(saved, 'o3', { status: 'active' }, NOW)).toEqual({
        title: 'o4-mini will be removed on 15 Jan 2027',
        emphasis: 'o3',
        detail: ' selected. Save the Surface to apply it.',
      });
      expect(removalPanelText(saved, 'gpt-old', { status: 'deprecated' }, NOW)).toEqual({
        title: 'o4-mini will be removed on 15 Jan 2027',
        emphasis: 'gpt-old',
        detail: ' is also being removed. Choose another model.',
      });
    });
  });
});
