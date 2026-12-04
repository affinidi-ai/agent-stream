import { useEffect, useMemo, useState } from 'react';
import { apiClient } from '../api';

export interface PipeListItem {
  id: string;
  name?: string;
  pipe_type?: { type?: string };
}

export const isIdeSurface = (pipe: PipeListItem): boolean => pipe.pipe_type?.type === 'ide_catalog';

/** The ids of the IDE Surfaces in a `/pipes` list. */
export const ideSurfaceIds = (pipes: readonly PipeListItem[]): Set<string> =>
  new Set(pipes.filter(isIdeSurface).map(p => p.id));

/** The `pipe_stats` entries a total across all Surfaces sums. An IDE Surface's
 * entry repeats the calls its Catalogue members already hold, so it is left out.
 * `null` while the IDE Surfaces are unknown, so no total counts those calls twice. */
export const withoutIdeSurfaces = <T extends { pipe_id: string }>(
  stats: readonly T[],
  ideIds: ReadonlySet<string> | null
): T[] | null => (ideIds ? stats.filter(s => !ideIds.has(s.pipe_id)) : null);

/** The appliance's Surfaces, from `/pipes`. `null` until loaded, and on error. */
export function usePipeList(): readonly PipeListItem[] | null {
  const [pipes, setPipes] = useState<readonly PipeListItem[] | null>(null);

  useEffect(() => {
    let cancelled = false;
    apiClient
      .get<PipeListItem[]>('/pipes')
      .then(({ data }) => {
        if (!cancelled) setPipes(Array.isArray(data) ? data : []);
      })
      .catch(() => {
        if (!cancelled) setPipes(null);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  return pipes;
}

/** The ids of the appliance's IDE Surfaces. `null` until the Surface list loads, and
 * when it cannot be read. */
export function useIdeSurfaceIds(): ReadonlySet<string> | null {
  const pipes = usePipeList();
  return useMemo(() => (pipes ? ideSurfaceIds(pipes) : null), [pipes]);
}
