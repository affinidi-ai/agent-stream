import { ideSurfaceIds, withoutIdeSurfaces } from '../ideSurfaceStats';

describe('ideSurfaceIds', () => {
  it('picks the IDE Surfaces out of the Surface list', () => {
    const ids = ideSurfaceIds([
      { id: 'llm-a', pipe_type: { type: 'llm' } },
      { id: 'ide-1', pipe_type: { type: 'ide_catalog' } },
      { id: 'hook', pipe_type: { type: 'webhook' } },
      { id: 'untyped' },
    ]);
    expect(Array.from(ids)).toEqual(['ide-1']);
  });
});

describe('withoutIdeSurfaces', () => {
  const stats = [
    { pipe_id: 'llm-a', total_requests: 3 },
    { pipe_id: 'ide-1', total_requests: 3 },
    { pipe_id: 'llm-b', total_requests: 2 },
  ];

  it('leaves out an IDE Surface entry and keeps the LLM Surface entries', () => {
    const counted = withoutIdeSurfaces(stats, new Set(['ide-1']));
    expect(counted.map(s => s.pipe_id)).toEqual(['llm-a', 'llm-b']);
    expect(counted.reduce((sum, s) => sum + s.total_requests, 0)).toBe(5);
  });

  it('keeps every entry when no IDE Surface is known', () => {
    expect(withoutIdeSurfaces(stats, new Set())).toEqual(stats);
  });
});
