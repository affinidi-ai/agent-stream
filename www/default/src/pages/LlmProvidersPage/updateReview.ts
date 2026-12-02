import { timeAgo } from '../../utils/stringUtils';

export interface RefreshStatus {
  available: boolean;
  rollback_available: boolean;
  installed_version: string | null;
  last_checked_at: string | null;
}

/** `Model list 1.0.3 · checked 2 hours ago`; without a known version, `Model list checked …`. */
export const catalogVersionText = (status: RefreshStatus): string => {
  const checked = status.last_checked_at
    ? `checked ${timeAgo(status.last_checked_at)}`
    : 'not checked yet';
  return status.installed_version
    ? `Model list ${status.installed_version} · ${checked}`
    : `Model list ${checked}`;
};
