import { useCallback, useEffect, useState } from 'react';
import {
  fetchModelLifecycleUsage,
  type AffectedPipe,
  type LifecycleReference,
} from '../../../utils/modelLifecycle';

/**
 * References of one saved Surface to deprecated or retired models, reloadable
 * after a switch, or set from a usage list already fetched (after a save).
 */
export function useModelLifecycle(pipeId: string | undefined) {
  const [references, setReferences] = useState<LifecycleReference[]>([]);

  const apply = useCallback(
    (pipes: AffectedPipe[]) => {
      const usable = pipeId && pipeId !== 'new';
      setReferences(usable ? (pipes.find(pipe => pipe.pipe_id === pipeId)?.references ?? []) : []);
    },
    [pipeId]
  );

  const refresh = useCallback(async () => {
    apply(pipeId && pipeId !== 'new' ? await fetchModelLifecycleUsage() : []);
  }, [apply, pipeId]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  return { references, refresh, apply };
}
