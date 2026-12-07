import { act, renderHook, waitFor } from '@testing-library/react';
import { apiClient } from '../../api';
import {
  ideSurfaceIds,
  isIdeSurface,
  useIdeSurfaceIds,
  usePipeList,
  withoutIdeSurfaces,
} from '../ideSurfaceStats';

jest.mock('../../api', () => ({
  apiClient: { get: jest.fn() },
}));

const mockGet = apiClient.get as jest.Mock;

const PIPES = [
  { id: 'llm-a', pipe_type: { type: 'llm' } },
  { id: 'ide-1', pipe_type: { type: 'ide_catalog' } },
  { id: 'hook', pipe_type: { type: 'webhook' } },
  { id: 'untyped' },
];

describe('isIdeSurface', () => {
  it('is true for an IDE Surface only', () => {
    expect(PIPES.map(isIdeSurface)).toEqual([false, true, false, false]);
  });
});

describe('ideSurfaceIds', () => {
  it('picks the IDE Surfaces out of the Surface list', () => {
    expect(Array.from(ideSurfaceIds(PIPES))).toEqual(['ide-1']);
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
    expect(counted?.map(s => s.pipe_id)).toEqual(['llm-a', 'llm-b']);
    expect(counted?.reduce((sum, s) => sum + s.total_requests, 0)).toBe(5);
  });

  it('keeps every entry when the appliance has no IDE Surface', () => {
    expect(withoutIdeSurfaces(stats, new Set())).toEqual(stats);
  });

  it('gives no entries to total while the IDE Surfaces are unknown', () => {
    expect(withoutIdeSurfaces(stats, null)).toBeNull();
  });
});

describe('usePipeList and useIdeSurfaceIds', () => {
  beforeEach(() => mockGet.mockReset());

  it('are null while the Surface list loads', () => {
    mockGet.mockReturnValue(new Promise(() => {}));
    expect(renderHook(() => usePipeList()).result.current).toBeNull();
    expect(renderHook(() => useIdeSurfaceIds()).result.current).toBeNull();
  });

  it('give the Surface list and its IDE Surface ids once loaded', async () => {
    mockGet.mockResolvedValue({ data: PIPES });
    const pipes = renderHook(() => usePipeList()).result;
    const ids = renderHook(() => useIdeSurfaceIds()).result;

    await waitFor(() => expect(pipes.current).toEqual(PIPES));
    await waitFor(() => expect(ids.current && Array.from(ids.current)).toEqual(['ide-1']));
    expect(mockGet).toHaveBeenCalledWith('/pipes');
  });

  it('stay null when the Surface list cannot be read', async () => {
    mockGet.mockRejectedValue(new Error('Forbidden'));
    const { result } = renderHook(() => useIdeSurfaceIds());

    await act(() => new Promise<void>(resolve => setTimeout(resolve, 0)));
    expect(mockGet).toHaveBeenCalledTimes(1);
    expect(result.current).toBeNull();
  });
});
