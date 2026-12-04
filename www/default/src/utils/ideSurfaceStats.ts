import { useEffect, useState } from 'react';
import { apiClient } from '../api';

interface PipeListItem {
  id: string;
  pipe_type?: { type?: string };
}

/** The ids of the IDE Surfaces in a `/pipes` list. */
export const ideSurfaceIds = (pipes: readonly PipeListItem[]): Set<string> =>
  new Set(pipes.filter(p => p.pipe_type?.type === 'ide_catalog').map(p => p.id));

/** The `pipe_stats` entries a total across all Surfaces sums. An IDE Surface's
 * entry repeats the calls its member LLM Surfaces already hold, so it is left out. */
export const withoutIdeSurfaces = <T extends { pipe_id: string }>(
  stats: readonly T[],
  ideIds: ReadonlySet<string>
): T[] => stats.filter(s => !ideIds.has(s.pipe_id));

/** The ids of the appliance's IDE Surfaces, from `/pipes`. Empty until loaded,
 * and on error. */
export function useIdeSurfaceIds(): ReadonlySet<string> {
  const [ids, setIds] = useState<ReadonlySet<string>>(() => new Set());

  useEffect(() => {
    let cancelled = false;
    apiClient
      .get<PipeListItem[]>('/pipes')
      .then(({ data }) => {
        if (!cancelled) setIds(ideSurfaceIds(data ?? []));
      })
      .catch(() => {
        if (!cancelled) setIds(new Set());
      });
    return () => {
      cancelled = true;
    };
  }, []);

  return ids;
}
