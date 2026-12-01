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

export interface UpdateReview {
  version: string;
  version_id: string;
  new_model_count: number;
  providers: ReviewProvider[];
}

type ProviderDocument = Record<string, unknown> & { models?: Record<string, unknown>[] };

export const showUpdateBanner = (status: RefreshStatus | null): boolean =>
  status !== null && status.update_available && status.waiting !== null && !status.later;

export const newModelsText = (count: number): string =>
  count === 1
    ? '1 new model from providers you have switched on.'
    : `${count} new models from providers you have switched on.`;

export const catalogVersionText = (status: RefreshStatus): string => {
  const version = status.installed_version
    ? `Model list ${status.installed_version}`
    : 'Model list version unknown';
  const checked = status.last_checked_at
    ? `last checked ${new Date(status.last_checked_at).toLocaleString()}`
    : 'not checked yet';
  return `${version} · ${checked}`;
};

export const switchedOn = (provider: ProviderDocument): ProviderDocument => ({
  ...provider,
  enabled: true,
  models: (provider.models ?? []).map(model => ({ ...model, enabled: true })),
});

export const switchOnConfirm = (name: string): string =>
  `Switch on ${name}?\n\nThe provider and every one of its models become available to choose in flows.`;
