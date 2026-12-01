import { timeAgo } from '../../utils/stringUtils';
import type { AffectedPipe } from '../../utils/modelLifecycle';
import type { ModelLifecycleFields } from '../../utils/modelVisibility';

export interface RefreshStatus {
  available: boolean;
  update_available: boolean;
  rollback_available: boolean;
  installed_version: string | null;
  last_checked_at: string | null;
  waiting: { version: string; version_id: string; published_at: string } | null;
  later: boolean;
}

export interface ReviewProvider {
  enum_value: string;
  name: string;
  installed: boolean;
  switched_on: boolean;
  models: { value: string; name: string }[];
}

export interface RemovedModel extends ModelLifecycleFields {
  provider: string;
  provider_name: string;
  value: string;
  name: string;
}

export interface UpdateReview {
  version: string;
  version_id: string;
  new_model_count: number;
  providers: ReviewProvider[];
  removed_models?: RemovedModel[];
  affected_pipes?: AffectedPipe[];
}

export const showUpdateButton = (status: RefreshStatus | null): boolean =>
  status !== null && status.update_available && status.waiting !== null;

/** `Model list 1.0.3 · checked 2 hours ago`; without a known version, `Model list checked …`. */
export const catalogVersionText = (status: RefreshStatus): string => {
  const checked = status.last_checked_at
    ? `checked ${timeAgo(status.last_checked_at)}`
    : 'not checked yet';
  return status.installed_version
    ? `Model list ${status.installed_version} · ${checked}`
    : `Model list ${checked}`;
};
