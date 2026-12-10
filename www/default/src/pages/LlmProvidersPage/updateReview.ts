import { timeAgo } from '../../utils/stringUtils';
import type { AffectedPipe } from '../../utils/modelLifecycle';
import type { ModelLifecycleFields } from '../../utils/modelVisibility';

export type UpdateMode = 'manual' | 'automatic';

export interface PendingPublication {
  version: string;
  version_id: string;
  published_at: string;
}

export interface RefreshStatus {
  available: boolean;
  rollback_available: boolean;
  installed_version: string | null;
  last_checked_at: string | null;
  update_mode: UpdateMode;
  pending: PendingPublication | null;
}

export interface ReviewModel extends ModelLifecycleFields {
  value: string;
  name: string;
}

export interface ReviewProvider {
  enum_value: string;
  name: string;
  installed: boolean;
  switched_on: boolean;
  models: ReviewModel[];
}

export interface RemovedModel extends ModelLifecycleFields {
  provider: string;
  provider_name: string;
  value: string;
  name: string;
  /** The list omits the model, so installing it removes the model from the catalog. */
  omitted?: boolean;
}

export interface UpdateReview {
  version: string;
  version_id: string;
  publication_sequence: number;
  sha256: string;
  new_model_count: number;
  providers: ReviewProvider[];
  removed_models?: RemovedModel[];
  affected_pipes?: AffectedPipe[];
}

/** Status polls after a switch to automatic, and the gap between them. */
export const AUTO_INSTALL_POLLS = 10;
export const AUTO_INSTALL_POLL_MS = 3000;
/** How often an open Models page reloads the refresh status to pick up a new pending list. */
export const STATUS_POLL_MS = 60_000;

export const STALE_REVIEW_TEXT =
  'The waiting model list changed while you were reviewing it. Its review reloads shortly.';

/** A publication waits for a catalog editor only in manual mode. */
export const showUpdateButton = (status: RefreshStatus | null): boolean =>
  status !== null && status.available && status.update_mode === 'manual' && status.pending !== null;

/** `Model list 1.0.3 · checked 2 hours ago`; without a known version, `Model list checked …`. */
export const catalogVersionText = (status: RefreshStatus): string => {
  const checked = status.last_checked_at
    ? `checked ${timeAgo(status.last_checked_at)}`
    : 'not checked yet';
  return status.installed_version
    ? `Model list ${status.installed_version} · ${checked}`
    : `Model list ${checked}`;
};
