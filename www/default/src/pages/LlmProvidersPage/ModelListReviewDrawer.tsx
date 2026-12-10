import React, { useState } from 'react';
import { Offcanvas } from 'react-bootstrap';
import { Link } from 'react-router-dom';
import { AppButton } from '../../components/shared/AppButton';
import {
  groupByRemovedModel,
  isDashboardPath,
  removalDateText,
  removalPhrase,
  type AffectedPipe,
  type RemovalGroup,
} from '../../utils/modelLifecycle';
import { isModelRetired } from '../../utils/modelVisibility';
import { INSTALL_NOTE } from './refreshMessage';
import type {
  RefreshStatus,
  RemovedModel,
  ReviewModel,
  ReviewProvider,
  UpdateReview,
} from './updateReview';
import './ModelListReviewDrawer.css';

interface Props {
  show: boolean;
  status: RefreshStatus | null;
  review: UpdateReview | null;
  reviewError: string | null;
  installError: string | null;
  installed: boolean;
  previousVersion: string | null;
  installing: boolean;
  surfacesVisible: boolean;
  onInstall: () => void;
  onHide: () => void;
}

const newModelTag = (model: ReviewModel): string => {
  if (isModelRetired(model)) return 'New · Retired';
  if (model.status === 'deprecated') return 'New · Deprecated';
  return 'New';
};

const publishedText = (iso: string): string =>
  new Date(iso).toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' });

const modelCount = (providers: ReviewProvider[]): number =>
  providers.reduce((total, provider) => total + provider.models.length, 0);

/** Chips shown per provider before "and N more". */
export const CHIP_LIMIT = 12;
/** Removed models listed before "Show all". */
export const REMOVED_LIMIT = 5;

const ModelChips: React.FC<{ provider: ReviewProvider }> = ({ provider }) => {
  const [showAll, setShowAll] = useState(false);
  const hidden = provider.models.length - CHIP_LIMIT;
  const models = showAll || hidden <= 0 ? provider.models : provider.models.slice(0, CHIP_LIMIT);
  return (
    <ul className="llm-update-chips" aria-label={`${provider.name} new models`}>
      {models.map(model => (
        <li key={model.value} className="llm-update-chip" title={model.name}>
          {model.value}
          <span className="llm-update-chip-tag">{newModelTag(model)}</span>
        </li>
      ))}
      {hidden > 0 && (
        <li>
          <button
            type="button"
            className="llm-update-chip-more"
            aria-expanded={showAll}
            onClick={() => setShowAll(value => !value)}
            data-testid={`llm-update-provider-toggle-${provider.enum_value}`}
          >
            {showAll ? 'Show fewer' : `and ${hidden} more`}
          </button>
        </li>
      )}
    </ul>
  );
};

const ProviderGroup: React.FC<{ provider: ReviewProvider }> = ({ provider }) => (
  <div className="llm-update-group" data-testid={`llm-update-provider-row-${provider.enum_value}`}>
    <div className="llm-update-group-header">
      <span>{provider.name}</span>
      <span className="badge rounded-pill text-bg-primary">+{provider.models.length}</span>
    </div>
    <ModelChips provider={provider} />
  </div>
);

const SummaryTile: React.FC<{ value: number | string; label: string; testId: string }> = ({
  value,
  label,
  testId,
}) => (
  <div className="col-6 col-sm-3">
    <div className="border rounded p-2 h-100" data-testid={testId}>
      <div className="fs-4 fw-bold lh-1">{value}</div>
      <small className="text-muted">{label}</small>
    </div>
  </div>
);

const earliestRemoval = (removed: RemovedModel[]): string | undefined =>
  removed
    .map(model => model.retires_at)
    .filter((date): date is string => Boolean(date))
    .sort()[0];

const removedBadge = (model: RemovedModel): string => {
  if (model.omitted) return 'Not in list';
  return model.status === 'retired' ? 'Retired' : 'Deprecated';
};

const removedText = (model: RemovedModel, installed: boolean): string => {
  if (!model.omitted) return `It ${removalPhrase(model)}.`;
  return installed
    ? 'The list omits it, so the install removed it from the catalog.'
    : 'The list omits it, so installing the list removes it from the catalog.';
};

const RemovedSection: React.FC<{ removed: RemovedModel[]; installed: boolean }> = ({
  removed,
  installed,
}) => {
  const [showAll, setShowAll] = useState(false);
  const earliest = earliestRemoval(removed);
  const shown = showAll ? removed : removed.slice(0, REMOVED_LIMIT);
  return (
    <section data-testid="llm-update-removed">
      <h6 className="text-uppercase small fw-bold text-muted">Being removed</h6>
      {removed.length > 1 && (
        <p className="small fw-semibold mb-2" data-testid="llm-update-removed-summary">
          {removed.length} models are being removed.
          {earliest ? ` The earliest is ${removalDateText(earliest)}.` : ''}
        </p>
      )}
      <ul className="list-group">
        {shown.map(model => (
          <li
            key={`${model.provider}/${model.value}`}
            className="list-group-item"
            data-testid={`llm-update-removed-row-${model.provider}-${model.value}`}
          >
            <div className="d-flex justify-content-between align-items-center gap-2">
              <span>
                <code>{model.value}</code>{' '}
                <small className="text-muted">· {model.provider_name}</small>
              </span>
              <span className="badge text-bg-warning">{removedBadge(model)}</span>
            </div>
            <small className="text-muted">{removedText(model, installed)}</small>
          </li>
        ))}
      </ul>
      {removed.length > REMOVED_LIMIT && (
        <button
          type="button"
          className="btn btn-link btn-sm p-0 mt-1"
          aria-expanded={showAll}
          onClick={() => setShowAll(value => !value)}
          data-testid="llm-update-removed-toggle"
        >
          {showAll ? 'Show fewer' : `Show all ${removed.length}`}
        </button>
      )}
      <p className="small text-muted mt-2 mb-0">
        Requests to a model fail from its removal date. Surfaces keep the model until someone
        changes it.
      </p>
    </section>
  );
};

/** The Surface canvas, on the variant that uses the model, without opening its config. */
const canvasUrlFor = (affected: AffectedPipe[], pipeId: string, group: RemovalGroup): string => {
  const reference = affected
    .find(pipe => pipe.pipe_id === pipeId)
    ?.references.find(
      r =>
        r.model === group.model && (!group.provider_type || r.provider_type === group.provider_type)
    );
  if (!reference || !isDashboardPath(reference.config_url)) {
    return `/llm/${encodeURIComponent(pipeId)}`;
  }
  const separator = reference.config_url.includes('?') ? '&' : '?';
  return `${reference.config_url}${separator}view=canvas`;
};

const groupKey = (group: RemovalGroup): string =>
  group.provider_type ? `${group.provider_type}-${group.model}` : group.model;

const AffectedSection: React.FC<{
  affected: AffectedPipe[];
  removed: RemovedModel[];
  surfacesVisible: boolean;
  onOpen: () => void;
}> = ({ affected, removed, surfacesVisible, onOpen }) => {
  const groups = groupByRemovedModel(affected, Date.now(), true);
  const providerName = (provider: string): string =>
    removed.find(model => model.provider === provider)?.provider_name ?? provider;
  return (
    <section data-testid="llm-update-affected">
      <h6 className="text-uppercase small fw-bold text-muted">Affected Surfaces</h6>
      <p className="small text-muted mb-2">
        Surface owners are notified once the list is installed. Nothing here stops the install.
      </p>
      {!surfacesVisible && (
        <p className="small mb-0" data-testid="llm-update-affected-unavailable">
          You can&apos;t view Surfaces, so this review can&apos;t show which Surfaces use these
          models.
        </p>
      )}
      {surfacesVisible && groups.length === 0 && (
        <p className="small mb-0" data-testid="llm-update-affected-none">
          No Surface you can view uses these models.
        </p>
      )}
      {groups.map(group => (
        <details
          key={groupKey(group)}
          open={groups.length === 1}
          className="mb-2"
          data-testid={`llm-update-affected-group-${groupKey(group)}`}
        >
          <summary
            className="small fw-semibold text-primary"
            data-testid={`llm-update-affected-toggle-${groupKey(group)}`}
          >
            <code>{group.model}</code>
            {group.provider_type ? ` · ${providerName(group.provider_type)}` : ''}
            {group.retires_at ? ` · ${removalDateText(group.retires_at)}` : ''} ·{' '}
            {group.pipes.length} {group.pipes.length === 1 ? 'Surface' : 'Surfaces'}
          </summary>
          <ul className="list-group mt-2">
            {group.pipes.map(pipe => (
              <li
                key={pipe.id}
                className="list-group-item d-flex justify-content-between align-items-center"
                data-testid={`llm-update-affected-row-${pipe.id}`}
              >
                <strong>{pipe.name}</strong>
                <Link
                  to={canvasUrlFor(affected, pipe.id, group)}
                  className="btn btn-link btn-sm p-0"
                  onClick={onOpen}
                  data-testid={`llm-update-affected-open-${pipe.id}`}
                >
                  Open
                </Link>
              </li>
            ))}
          </ul>
        </details>
      ))}
    </section>
  );
};

const ModelListReviewDrawer: React.FC<Props> = ({
  show,
  status,
  review,
  reviewError,
  installError,
  installed,
  previousVersion,
  installing,
  surfacesVisible,
  onInstall,
  onHide,
}) => {
  const providers = review?.providers ?? [];
  const switchedOn = providers.filter(provider => provider.switched_on);
  const notUsed = providers.filter(provider => provider.installed && !provider.switched_on);
  const newProviders = providers.filter(provider => !provider.installed);
  const removed = review?.removed_models ?? [];
  const affected = review?.affected_pipes ?? [];
  const version = installed ? review?.version : status?.pending?.version;

  const title = installed
    ? `What changed in model list ${version}`
    : `Model list ${version} is ready to install`;
  const subtitle = installed
    ? `Installed just now · was ${previousVersion ?? 'unknown'}`
    : `Published ${status?.pending ? publishedText(status.pending.published_at) : 'recently'} · you have ${status?.installed_version ?? 'an unknown version'}`;

  return (
    <Offcanvas
      show={show}
      onHide={onHide}
      placement="end"
      style={{ width: 'min(720px, 100vw)' }}
      aria-labelledby="llm-update-drawer-title"
      data-testid="llm-update-drawer"
    >
      <Offcanvas.Header>
        <div>
          <Offcanvas.Title id="llm-update-drawer-title" as="h5">
            <i className="fas fa-layer-group me-2 text-primary" aria-hidden="true"></i>
            {title}
          </Offcanvas.Title>
          <small className="text-muted">{subtitle}</small>
        </div>
        <button
          type="button"
          className="btn-close"
          aria-label="Close"
          onClick={onHide}
          data-testid="llm-update-drawer-close-button"
        />
      </Offcanvas.Header>

      <Offcanvas.Body className="d-flex flex-column gap-3" data-testid="llm-update-review">
        {installError && (
          <div className="alert alert-danger mb-0" data-testid="llm-install-error">
            <i className="fas fa-exclamation-triangle me-2"></i>
            {installError}
          </div>
        )}
        {reviewError && (
          <div className="text-danger small" data-testid="llm-update-review-error">
            {reviewError}
          </div>
        )}
        {!review && !reviewError && (
          <div className="text-center py-4">
            <div className="spinner-border text-primary" role="status" />
          </div>
        )}

        {review && (
          <>
            <div className="row g-2">
              <SummaryTile
                value={review.new_model_count}
                label="new models for your providers"
                testId="llm-update-count"
              />
              <SummaryTile
                value={newProviders.length}
                label={newProviders.length === 1 ? 'new provider' : 'new providers'}
                testId="llm-update-new-provider-count"
              />
              <SummaryTile
                value={removed.length}
                label={removed.length === 1 ? 'model being removed' : 'models being removed'}
                testId="llm-update-removed-count"
              />
              <SummaryTile
                value={surfacesVisible ? affected.length : '–'}
                label={affected.length === 1 ? 'Surface affected' : 'Surfaces affected'}
                testId="llm-update-affected-count"
              />
            </div>

            {providers.length === 0 && removed.length === 0 && (
              <p className="mb-0 small">This model list adds no models.</p>
            )}

            {(switchedOn.length > 0 || notUsed.length > 0) && (
              <section>
                <h6 className="text-uppercase small fw-bold text-muted">New models</h6>
                {switchedOn.length > 0 && (
                  <div className="mb-2">
                    {switchedOn.map(provider => (
                      <ProviderGroup key={provider.enum_value} provider={provider} />
                    ))}
                  </div>
                )}
                {notUsed.length > 0 && (
                  <details data-testid="llm-update-not-used">
                    <summary
                      className="small fw-semibold text-primary"
                      data-testid="llm-update-not-used-toggle"
                    >
                      {modelCount(notUsed)} new {modelCount(notUsed) === 1 ? 'model' : 'models'} for
                      providers you don&apos;t use
                    </summary>
                    <div className="mt-2">
                      {notUsed.map(provider => (
                        <ProviderGroup key={provider.enum_value} provider={provider} />
                      ))}
                    </div>
                  </details>
                )}
              </section>
            )}

            {newProviders.length > 0 && (
              <section>
                <h6 className="text-uppercase small fw-bold text-muted">
                  {newProviders.length === 1 ? 'New provider' : 'New providers'}
                </h6>
                <ul className="list-group">
                  {newProviders.map(provider => (
                    <li
                      key={provider.enum_value}
                      className="list-group-item"
                      data-testid={`llm-update-provider-row-${provider.enum_value}`}
                    >
                      <div className="d-flex justify-content-between align-items-center mb-1">
                        <span className="fw-bold">{provider.name}</span>
                        <span className="badge text-bg-info">
                          {provider.models.length}{' '}
                          {provider.models.length === 1 ? 'model' : 'models'}
                        </span>
                      </div>
                      <ModelChips provider={provider} />
                      <small className="text-muted">
                        Arrives disabled. An admin can enable it from its provider page.
                      </small>
                    </li>
                  ))}
                </ul>
              </section>
            )}

            {removed.length > 0 && <RemovedSection removed={removed} installed={installed} />}
            {removed.length > 0 && (
              <AffectedSection
                affected={affected}
                removed={removed}
                surfacesVisible={surfacesVisible}
                onOpen={onHide}
              />
            )}
          </>
        )}
      </Offcanvas.Body>

      <div className="border-top p-3 d-flex flex-wrap align-items-center gap-2">
        <small className="text-muted flex-grow-1" style={{ flexBasis: '12rem' }}>
          {installed ? `Model list ${version} is installed.` : INSTALL_NOTE}
        </small>
        <span className="d-flex gap-2 ms-auto">
          {installed ? (
            <AppButton variant="primary" onClick={onHide} data-testid="llm-update-done-button">
              Done
            </AppButton>
          ) : (
            <>
              <AppButton
                variant="outline-secondary"
                onClick={onHide}
                disabled={installing}
                data-testid="llm-update-not-now-button"
              >
                Not now
              </AppButton>
              <AppButton
                variant="primary"
                onClick={onInstall}
                loading={installing}
                loadingLabel="Installing…"
                disabled={!review}
                data-testid="llm-refresh-update"
              >
                <i className="fas fa-circle-check me-2" aria-hidden="true"></i>
                Install model list {version}
              </AppButton>
            </>
          )}
        </span>
      </div>
    </Offcanvas>
  );
};

export default ModelListReviewDrawer;
