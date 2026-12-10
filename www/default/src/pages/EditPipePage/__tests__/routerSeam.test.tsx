import { act, renderHook } from '@testing-library/react';
import { usePipeBuilder } from '../hooks/usePipeBuilder';
import { useCanvasBindings } from '../hooks/useCanvasBindings';
import { buildPipeForCanvas } from '../pipeMappingHelpers';
import { EMPTY_PIPE_FORM } from '../types';
import type { PipeFormData } from '../types';

const noop = () => {};

const chain = (router: boolean | null) => ({
  version: 1,
  nodes: [
    { id: 'pipe-source', type: 'pipe-source', parentId: null },
    ...(router === null
      ? []
      : [
          {
            id: 'pipe-router',
            type: 'pipe-router',
            parentId: 'pipe-source',
            config: { enabled: router },
          },
        ]),
    {
      id: 'pipe-upstream',
      type: 'pipe-upstream',
      parentId: router === null ? 'pipe-source' : 'pipe-router',
    },
    { id: 'pipe-response', type: 'pipe-response', parentId: 'pipe-upstream' },
  ],
});

const projection = (router: boolean | null) =>
  buildPipeForCanvas({ ...EMPTY_PIPE_FORM, canvas: chain(router) } as PipeFormData, '', '', true);

const renderBuilder = (router: boolean | null) => {
  const onRouterChange = jest.fn();
  const handlers = {
    onSourceChange: noop,
    onUpstreamChange: noop,
    onRateLimitChange: noop,
    onOpaPolicyChange: noop,
    onPromptGuardChange: noop,
    onJudgeChange: noop,
    onJuryChange: noop,
    onDeciderChange: noop,
    onExpertWitnessesChange: noop,
    onUsageLimitsChange: noop,
    onRouterChange,
  };
  const { result, rerender } = renderHook(
    ({ p, ready }: { p: any; ready: boolean }) => usePipeBuilder(p, handlers, undefined, ready),
    { initialProps: { p: buildPipeForCanvas({ ...EMPTY_PIPE_FORM }, '', ''), ready: false } }
  );
  rerender({ p: projection(router), ready: true });
  return { result, onRouterChange };
};

describe('canvas Router seam', () => {
  it('does not report the load or a Variant reseed as a Router edit', () => {
    const { result, onRouterChange } = renderBuilder(true);
    expect(result.current.hydrated).toBe(true);
    expect(result.current.builder.state.nodes.some(n => n.type === 'pipe-router')).toBe(true);

    act(() => result.current.reseedFromCanvas(projection(null)));
    act(() => result.current.reseedFromCanvas(projection(false)));

    expect(onRouterChange).not.toHaveBeenCalled();
  });

  it('reports a canvas delete as absent and an undo as present again', () => {
    const { result, onRouterChange } = renderBuilder(true);

    act(() => result.current.builder.handleNodeRemove('pipe-router'));
    expect(onRouterChange).toHaveBeenLastCalledWith({ present: false, enabled: true });

    act(() => result.current.builder.undo());
    expect(onRouterChange).toHaveBeenLastCalledWith({ present: true, enabled: true });
  });

  it('reports a canvas toggle off', () => {
    const { result, onRouterChange } = renderBuilder(true);

    act(() => result.current.builder.handleNodeUpdate('pipe-router', { enabled: false }));

    expect(onRouterChange).toHaveBeenLastCalledWith({ present: true, enabled: false });
  });

  it('reports a canvas add', () => {
    const { result, onRouterChange } = renderBuilder(null);

    act(() =>
      result.current.builder.handleNodeAdd({
        id: 'pipe-router',
        type: 'pipe-router',
        parentId: 'pipe-source',
        config: { enabled: true },
      } as any)
    );

    expect(onRouterChange).toHaveBeenLastCalledWith({ present: true, enabled: true });
  });
});

describe('handleCanvasRouterChange', () => {
  const bind = () => {
    let form: PipeFormData = { ...EMPTY_PIPE_FORM, routing_enabled: true };
    const setFormData = jest.fn((next: React.SetStateAction<PipeFormData>) => {
      form = typeof next === 'function' ? next(form) : next;
    });
    const setIsModified = jest.fn();
    const { result } = renderHook(() =>
      useCanvasBindings(form, '', '', setFormData, noop, noop, setIsModified, [])
    );
    return { result, setIsModified, read: () => form };
  };

  it.each([
    [{ present: false, enabled: true }, false],
    [{ present: true, enabled: false }, false],
    [{ present: true, enabled: true }, true],
  ])('sets routing_enabled from %o to %s and marks the form modified', (change, expected) => {
    const { result, setIsModified, read } = bind();

    act(() => result.current.handleCanvasRouterChange(change));

    expect(read().routing_enabled).toBe(expected);
    expect(setIsModified).toHaveBeenCalledWith(true);
  });
});
