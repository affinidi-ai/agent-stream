import React, { useState } from 'react';
import { AppButton } from '../../components/shared/AppButton';
import {
  catalogVersionText,
  newModelsText,
  type RefreshStatus,
  type ReviewProvider,
  type UpdateReview,
} from './updateReview';

interface Props {
  status: RefreshStatus;
  review: UpdateReview | null;
  reviewError: string | null;
  installing: boolean;
  puttingOff: boolean;
  switchingOn: string | null;
  onInstall: () => void;
  onLater: () => void;
  onSwitchOn: (provider: ReviewProvider) => void;
}

const ProviderRow: React.FC<{
  provider: ReviewProvider;
  switchingOn: string | null;
  onSwitchOn: (provider: ReviewProvider) => void;
}> = ({ provider, switchingOn, onSwitchOn }) => (
  <li
    className="list-group-item d-flex justify-content-between align-items-start"
    data-testid={`llm-update-provider-row-${provider.enum_value}`}
  >
    <div>
      <div className="fw-bold">{provider.name}</div>
      <small className="text-muted">{provider.models.map(model => model.name).join(', ')}</small>
    </div>
    {!provider.switched_on &&
      (provider.installed ? (
        <AppButton
          variant="outline-primary"
          size="sm"
          onClick={() => onSwitchOn(provider)}
          loading={switchingOn === provider.enum_value}
          loadingLabel="Switching on…"
          disabled={switchingOn !== null}
          data-testid={`llm-update-switch-on-button-${provider.enum_value}`}
        >
          Switch on
        </AppButton>
      ) : (
        <small className="text-muted">Added switched off when you install</small>
      ))}
  </li>
);

const ModelListUpdateBanner: React.FC<Props> = ({
  status,
  review,
  reviewError,
  installing,
  puttingOff,
  switchingOn,
  onInstall,
  onLater,
  onSwitchOn,
}) => {
  const [open, setOpen] = useState(false);
  const switchedOn = review?.providers.filter(provider => provider.switched_on) ?? [];
  const switchedOff = review?.providers.filter(provider => !provider.switched_on) ?? [];

  return (
    <div className="alert alert-info" data-testid="llm-update-banner">
      <div className="d-flex justify-content-between align-items-center flex-wrap gap-2">
        <span>
          <i className="fas fa-cloud-arrow-down me-2" aria-hidden="true"></i>
          Model list {status.waiting?.version} is available.{' '}
          {review && (
            <span data-testid="llm-update-count">{newModelsText(review.new_model_count)}</span>
          )}
        </span>
        <span className="d-flex gap-2">
          <AppButton
            variant="outline-primary"
            size="sm"
            onClick={() => setOpen(value => !value)}
            data-testid="llm-update-review-button"
            aria-expanded={open}
          >
            {open ? 'Hide review' : 'Review'}
          </AppButton>
          <AppButton
            variant="outline-secondary"
            size="sm"
            onClick={onLater}
            loading={puttingOff}
            loadingLabel="Hiding…"
            data-testid="llm-update-later-button"
            title="Hide this banner until a newer model list is published"
          >
            Later
          </AppButton>
          <AppButton
            variant="primary"
            size="sm"
            onClick={onInstall}
            loading={installing}
            loadingLabel="Installing…"
            data-testid="llm-refresh-update"
            title="Install the published built-in model list"
          >
            Install
          </AppButton>
        </span>
      </div>
      {open && (
        <div className="mt-3" data-testid="llm-update-review">
          <p className="mb-2 small">
            {catalogVersionText(status)}. New models are optional: flows keep the models they use
            until you change them.
          </p>
          {reviewError && (
            <div className="text-danger small" data-testid="llm-update-review-error">
              {reviewError}
            </div>
          )}
          {review && review.providers.length === 0 && (
            <p className="mb-0 small">This model list adds no models.</p>
          )}
          {switchedOn.length > 0 && (
            <>
              <h6 className="mt-2">New models from providers you have switched on</h6>
              <ul className="list-group mb-2">
                {switchedOn.map(provider => (
                  <ProviderRow
                    key={provider.enum_value}
                    provider={provider}
                    switchingOn={switchingOn}
                    onSwitchOn={onSwitchOn}
                  />
                ))}
              </ul>
            </>
          )}
          {switchedOff.length > 0 && (
            <>
              <h6 className="mt-2">Providers switched off</h6>
              <p className="small mb-2">
                Their new models are not counted and stay switched off until you switch the provider
                on.
              </p>
              <ul className="list-group">
                {switchedOff.map(provider => (
                  <ProviderRow
                    key={provider.enum_value}
                    provider={provider}
                    switchingOn={switchingOn}
                    onSwitchOn={onSwitchOn}
                  />
                ))}
              </ul>
            </>
          )}
        </div>
      )}
    </div>
  );
};

export default ModelListUpdateBanner;
