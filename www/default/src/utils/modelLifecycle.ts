import { apiClient } from '../api';
import {
  isModelRetired as isRetired,
  lifecycleTime as timeOf,
  modelLifecycleNote,
  type ModelLifecycleFields,
} from './modelVisibility';

/** One reference to a deprecated or retired model, from `GET /v1/pipes-model-lifecycle`. */
export interface LifecycleReference extends ModelLifecycleFields {
  model: string;
  kind: string;
  /** JSON Pointer into the stored Surface config. */
  path: string;
  variant?: string;
  provider_type?: string;
  member_model_id?: string;
  /** Dashboard link that opens the configuration holding the reference. */
  config_url: string;
}

export interface AffectedPipe {
  tenant_id: string | null;
  pipe_id: string;
  pipe_name: string;
  references: LifecycleReference[];
}

/** Surfaces the caller may list that use a deprecated or retired model; `[]` on failure. */
export async function fetchModelLifecycleUsage(): Promise<AffectedPipe[]> {
  try {
    const response = await apiClient.fetch('/api/v1/pipes-model-lifecycle');
    if (!response.ok) return [];
    const body = (await response.json()) as { pipes?: AffectedPipe[] };
    return Array.isArray(body.pipes) ? body.pipes : [];
  } catch {
    return [];
  }
}

/** Whether a server-supplied link stays inside the dashboard (a rooted path, not `//host`). */
export const isDashboardPath = (url: string): boolean =>
  url.startsWith('/') && !url.startsWith('//') && !url.includes('\\');

/** Short badge text for a set of references: retired wins over deprecated. */
export const lifecycleBadgeText = (
  references: ModelLifecycleFields[],
  now: number = Date.now()
): string => (references.some(r => isRetired(r, now)) ? 'Retired model' : 'Deprecated model');

const summaryAt = (reference: LifecycleReference, now: number): string => {
  const note = modelLifecycleNote(reference, now);
  return `${reference.model} (${note || reference.status || 'deprecated'})`;
};

/** One line per reference: `<model> (<lifecycle note>)`. It never suggests a replacement. */
export const lifecycleSummary = (reference: LifecycleReference): string =>
  summaryAt(reference, Date.now());

/** Removal date as `15 Jan 2027` (UTC); the input when unparsable. */
export const removalDateText = (timestamp: string): string => {
  const date = new Date(timestamp);
  return Number.isNaN(date.getTime())
    ? timestamp
    : date.toLocaleDateString('en-GB', {
        day: 'numeric',
        month: 'short',
        year: 'numeric',
        timeZone: 'UTC',
      });
};

/** Earliest `retires_at` among the references, or `undefined` when none carries one. */
export const earliestRetirement = (references: ModelLifecycleFields[]): string | undefined =>
  references
    .map(reference => reference.retires_at)
    .filter((at): at is string => Boolean(at))
    .sort((a, b) => timeOf(a) - timeOf(b))[0];

/** One deprecated or retired model and the Surfaces that use it. */
export interface RemovalGroup extends ModelLifecycleFields {
  model: string;
  /** The provider, when grouped by provider. */
  provider_type?: string;
  pipes: { id: string; name: string }[];
}

/**
 * Group Surfaces by the model being removed, earliest removal first. With
 * `byProvider`, the same model ID at two providers makes two groups.
 */
export function groupByRemovedModel(
  affected: AffectedPipe[],
  now: number = Date.now(),
  byProvider = false
): RemovalGroup[] {
  const groups = new Map<string, RemovalGroup>();
  for (const pipe of affected) {
    for (const reference of pipe.references) {
      const key = byProvider
        ? JSON.stringify([reference.provider_type ?? '', reference.model])
        : reference.model;
      let group = groups.get(key);
      if (!group) {
        group = {
          model: reference.model,
          ...(byProvider && reference.provider_type
            ? { provider_type: reference.provider_type }
            : {}),
          status: reference.status,
          retires_at: reference.retires_at,
          pipes: [],
        };
        groups.set(key, group);
      }
      if (isRetired(reference, now)) group.status = 'retired';
      group.retires_at = earliestRetirement([group, reference]);
      if (!group.pipes.some(p => p.id === pipe.pipe_id)) {
        group.pipes.push({ id: pipe.pipe_id, name: pipe.pipe_name });
      }
    }
  }
  return [...groups.values()].sort(
    (a, b) =>
      timeOf(a.retires_at) - timeOf(b.retires_at) ||
      a.model.localeCompare(b.model) ||
      (a.provider_type ?? '').localeCompare(b.provider_type ?? '')
  );
}

/** `will be removed on 15 Jan 2027`, `was removed on …`, or a dateless fallback. */
export const removalPhrase = (model: ModelLifecycleFields, now: number = Date.now()): string => {
  if (model.retires_at) {
    const date = removalDateText(model.retires_at);
    return timeOf(model.retires_at) > now ? `will be removed on ${date}` : `was removed on ${date}`;
  }
  return model.status === 'retired' ? 'has been removed' : 'is being removed';
};

const surfacesText = (count: number): string =>
  count === 1 ? '1 of your Surfaces' : `${count} of your Surfaces`;

/**
 * Warning strip text for the Surfaces list, or `null` when no Surface needs
 * attention. One model: names it and its date; several: counts them and gives
 * the earliest date.
 */
export function removalStripText(groups: RemovalGroup[], now: number = Date.now()): string | null {
  const count = new Set(groups.flatMap(group => group.pipes.map(pipe => pipe.id))).size;
  if (count === 0) return null;
  const verb = count === 1 ? 'uses' : 'use';
  if (groups.length === 1) {
    const [group] = groups;
    const future = Boolean(group.retires_at) && timeOf(group.retires_at) > now;
    return `${surfacesText(count)} ${verb} ${group.model}, which ${removalPhrase(group, now)}. Replace the model in each one${future ? ' before then' : ''}.`;
  }
  const earliest = earliestRetirement(groups);
  return `${surfacesText(count)} ${verb} ${groups.length} models that are being removed.${earliest ? ` The earliest is ${removalDateText(earliest)}.` : ''} Replace the model in each one before its removal date.`;
}

/**
 * Warning shown after a Surface is saved while it uses deprecated or retired
 * models, one entry per model; `null` when it uses none.
 */
export function saveLifecycleWarning(
  pipes: AffectedPipe[],
  pipeId: string,
  now: number = Date.now()
): string | null {
  const references = pipes.find(pipe => pipe.pipe_id === pipeId)?.references ?? [];
  if (references.length === 0) return null;
  const models = [...new Set(references.map(reference => summaryAt(reference, now)))];
  const retired = references.some(reference => isRetired(reference, now));
  const label = retired ? 'retired' : 'deprecated';
  const consequence = retired
    ? 'Requests to a retired model fail.'
    : 'Requests fail from the retirement date.';
  return `This Surface uses ${models.length === 1 ? `a ${label} model` : `${label} models`}: ${models.join(', ')}. ${consequence}`;
}

/** Whether a notification is a staged model lifecycle notice. */
export const isModelLifecycleNotification = (notification: {
  notification_type?: string;
  metadata?: Record<string, unknown> | null;
}): boolean =>
  notification.notification_type === 'system' &&
  notification.metadata?.action === 'model_lifecycle';

/** The notice's configuration link when it stays inside the dashboard, else `null`. */
export const lifecycleNoticeLink = (metadata?: Record<string, unknown> | null): string | null => {
  const url = metadata?.config_url;
  return typeof url === 'string' && isDashboardPath(url) ? url : null;
};

export interface ModelRefTarget {
  /** Index into the stored `variants` array, `null` for the base configuration. */
  variantIndex: number | null;
  /** Builder node whose editor holds the configuration (`__surface__` for Surface settings). */
  nodeId: string;
}

const VARIANT_PREFIX = /^\/variants\/(\d+)\/overrides(\/.*)$/;
const INDEX = /^\d+$/;

/** Builder node (and Variant) that edits the configuration at a JSON Pointer. */
export function modelRefTarget(path: string): ModelRefTarget | null {
  const variant = VARIANT_PREFIX.exec(path);
  const variantIndex = variant ? Number(variant[1]) : null;
  const [first, second, third] = (variant ? variant[2] : path).split('/').slice(1);
  const nodeId = (() => {
    switch (first) {
      case 'pipe_type':
        return second === 'provider' ? 'pipe-upstream' : null;
      case 'failover':
      case 'load_balancing':
        return 'pipe-upstream';
      case 'routing_rules':
        return 'pipe-router';
      case 'judge':
        return 'pipe-judge';
      case 'jury':
        return second === 'jurors' && INDEX.test(third ?? '') ? `pipe-juror-${third}` : 'pipe-jury';
      case 'decider':
        return second === 'candidates' && INDEX.test(third ?? '')
          ? `pipe-candidate-${third}`
          : 'pipe-decider';
      case 'prompt_guard':
        return 'pipe-prompt-guard-request';
      case 'cache':
        return '__surface__';
      default:
        return null;
    }
  })();
  return nodeId ? { variantIndex, nodeId } : null;
}

/** The saved overrides of a Variant that decide which base configuration it keeps. */
export interface VariantOverrides {
  complete?: boolean;
  pipe_type?: unknown;
  prompt_guard?: unknown;
  judge?: unknown;
  jury?: unknown;
  cache?: unknown;
}

const VARIANT_REPLACED_FIELDS = ['prompt_guard', 'judge', 'jury', 'cache'] as const;

/**
 * Whether a Variant with `overrides` still uses the base configuration at
 * `path`, as the backend resolves it: `pipe_type` is inherited unless the
 * Variant sets one, the guards and cache unless the Variant sets them or is a
 * complete snapshot, and every other block is never overridden.
 */
export function variantKeepsBase(path: string, overrides: VariantOverrides | undefined): boolean {
  if (!overrides) return true;
  const field = path.split('/')[1];
  if (field === 'pipe_type') return overrides.pipe_type == null;
  const replaced = VARIANT_REPLACED_FIELDS.find(name => name === field);
  return replaced ? !overrides.complete && overrides[replaced] == null : true;
}

/** A Variant as last saved: its id and its saved overrides. */
export interface SavedVariant {
  id: string;
  overrides?: VariantOverrides;
}

/**
 * The Variant (`null` = base) and builder node a `model_ref` path opens. A
 * Variant path is matched by saved position to that Variant's id. `null` when
 * the path names no node, or a Variant that is not saved or was deleted in the
 * editor (`editorVariantIds`) since the last save.
 */
export function modelRefDestination(
  path: string,
  savedVariants: SavedVariant[],
  editorVariantIds: string[]
): { variantId: string | null; nodeId: string } | null {
  const target = modelRefTarget(path);
  if (!target) return null;
  if (target.variantIndex === null) return { variantId: null, nodeId: target.nodeId };
  const variantId = savedVariants[target.variantIndex]?.id;
  if (!variantId || !editorVariantIds.includes(variantId)) return null;
  return { variantId, nodeId: target.nodeId };
}

/** How the dashboard saves every Variant: a complete snapshot with its own upstream. */
const UNSAVED_VARIANT_OVERRIDES: VariantOverrides = { complete: true, pipe_type: {} };

/**
 * The saved position and overrides of Variant `variantId` (`null` = base),
 * matched by id so a Variant deleted or reordered before saving never takes
 * another Variant's references. An unsaved Variant has no references of its
 * own (`variantIndex` -1) and keeps the base blocks a complete snapshot keeps.
 */
export function lifecycleVariant(
  savedVariants: SavedVariant[],
  variantId: string | null
): { variantIndex: number | null; overrides?: VariantOverrides } {
  if (variantId === null) return { variantIndex: null };
  const variantIndex = savedVariants.findIndex(variant => variant.id === variantId);
  return variantIndex >= 0
    ? { variantIndex, overrides: savedVariants[variantIndex].overrides }
    : { variantIndex: -1, overrides: UNSAVED_VARIANT_OVERRIDES };
}

/**
 * The references used on one Variant (`null` = base), by builder node: its own,
 * and for a Variant the base ones it keeps. Surface settings are left out.
 */
function referencesByNode(
  references: LifecycleReference[],
  variantIndex: number | null,
  overrides: VariantOverrides | undefined
): Array<{ nodeId: string; reference: LifecycleReference }> {
  return references.flatMap(reference => {
    const target = modelRefTarget(reference.path);
    if (!target || target.nodeId === '__surface__') return [];
    const used =
      target.variantIndex === variantIndex ||
      (variantIndex !== null &&
        target.variantIndex === null &&
        variantKeepsBase(reference.path, overrides));
    return used ? [{ nodeId: target.nodeId, reference }] : [];
  });
}

/**
 * Badge text per builder node for the references used on one Variant
 * (`null` = base), given that Variant's saved `overrides`.
 */
export function nodeLifecycleBadges(
  references: LifecycleReference[],
  variantIndex: number | null,
  overrides?: VariantOverrides,
  now: number = Date.now()
): Record<string, string> {
  const byNode: Record<string, LifecycleReference[]> = {};
  for (const { nodeId, reference } of referencesByNode(references, variantIndex, overrides)) {
    (byNode[nodeId] ??= []).push(reference);
  }
  return Object.fromEntries(
    Object.entries(byNode).map(([nodeId, refs]) => [nodeId, lifecycleBadgeText(refs, now)])
  );
}

/**
 * The model one builder node uses that is being removed, with its lifecycle.
 * `backup` marks a failover or load-balancing target rather than the node's
 * own model.
 */
export interface NodeLifecycleModel extends ModelLifecycleFields {
  model: string;
  backup?: boolean;
}

const BACKUP_BLOCKS = new Set(['failover', 'load_balancing']);

const isBackupPath = (path: string): boolean =>
  BACKUP_BLOCKS.has((VARIANT_PREFIX.exec(path)?.[2] ?? path).split('/')[1]);

/**
 * Per builder node used on one Variant (`null` = base), given that Variant's
 * saved `overrides`, the reference removed earliest.
 */
export function nodeLifecycleModels(
  references: LifecycleReference[],
  variantIndex: number | null,
  overrides?: VariantOverrides
): Record<string, NodeLifecycleModel> {
  const byNode: Record<string, NodeLifecycleModel> = {};
  for (const { nodeId, reference } of referencesByNode(references, variantIndex, overrides)) {
    const current = byNode[nodeId];
    if (current && timeOf(current.retires_at) <= timeOf(reference.retires_at)) continue;
    byNode[nodeId] = {
      model: reference.model,
      status: reference.status,
      retires_at: reference.retires_at,
      ...(isBackupPath(reference.path) && { backup: true }),
    };
  }
  return byNode;
}

/** Popover text for a canvas node that uses a model being removed. */
export function removalAttentionText(
  model: NodeLifecycleModel,
  nodeLabel: string,
  now: number = Date.now()
): { title: string; lead: string; emphasis: string; detail: string } {
  const past = isRetired(model, now);
  if (model.backup) {
    return {
      title: past ? 'Model removed' : 'Model being removed',
      lead: `This ${nodeLabel} uses `,
      emphasis: model.model,
      // A retired failover or load-balancing target refuses every request to
      // the Surface, not only those routed to it.
      detail: `, a failover or load-balancing target, which ${removalPhrase(model, now)}. ${
        past
          ? 'Every request to this Surface fails.'
          : 'From then on, every request to this Surface fails.'
      } Open the ${nodeLabel} to replace it in failover or load balancing.`,
    };
  }
  return {
    title: past ? 'Model removed' : 'Model being removed',
    lead: `This ${nodeLabel} uses `,
    emphasis: model.model,
    detail: `, which ${removalPhrase(model, now)}. ${
      past ? 'Requests to it fail.' : 'After that, this Surface stops working.'
    } Open the ${nodeLabel} to choose another model.`,
  };
}

const isRemoved = (model?: ModelLifecycleFields): boolean =>
  model?.status === 'deprecated' || model?.status === 'retired';

/**
 * Warning for a node panel whose saved model is being removed: the headline,
 * and what to do given the model currently picked (`selected`, with its
 * catalog lifecycle).
 */
export function removalPanelText(
  saved: NodeLifecycleModel,
  selected: string,
  selectedLifecycle?: ModelLifecycleFields,
  now: number = Date.now()
): { title: string; emphasis?: string; detail: string } {
  const title = `${saved.model} ${removalPhrase(saved, now)}`;
  if (saved.backup) {
    return { title, detail: 'Replace it in failover or load balancing, then save.' };
  }
  if (!selected || selected === saved.model) {
    return { title, detail: 'Choose another model in Model below, then save.' };
  }
  return isRemoved(selectedLifecycle)
    ? { title, emphasis: selected, detail: ' is also being removed. Choose another model.' }
    : { title, emphasis: selected, detail: ' selected. Save the Surface to apply it.' };
}
