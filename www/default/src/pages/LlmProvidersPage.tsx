import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Tab, Tabs } from 'react-bootstrap';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { apiClient } from '../api';
import SearchInput from '../components/shared/SearchInput';
import { Badge } from '../components/shared/Badge';
import { AppButton } from '../components/shared/AppButton';
import type { LlmProviderSummary } from './EditLlmProviderPage/types';
import ProviderTable from './LlmProvidersPage/ProviderTable';
import CustomCatalogTab from './LlmProvidersPage/CustomCatalogTab';
import ModelListReviewDrawer from './LlmProvidersPage/ModelListReviewDrawer';
import UpdateModeStrip from './LlmProvidersPage/UpdateModeStrip';
import { usePermissions } from '../context/PermissionsContext';
import {
  apiErrorText,
  refreshMessage,
  type RefreshResponse,
} from './LlmProvidersPage/refreshMessage';
import {
  AUTO_INSTALL_POLLS,
  AUTO_INSTALL_POLL_MS,
  STALE_REVIEW_TEXT,
  STATUS_POLL_MS,
  catalogVersionText,
  showUpdateButton,
  type PendingPublication,
  type RefreshStatus,
  type UpdateMode,
  type UpdateReview,
} from './LlmProvidersPage/updateReview';

const PAGE = 'llm-providers';

type TabKey = 'built-in' | 'custom' | 'json';
const VALID_TABS: TabKey[] = ['built-in', 'custom', 'json'];

const LlmProvidersPage: React.FC = () => {
  const navigate = useNavigate();
  const { hasPermission } = usePermissions();
  const canUpdate = hasPermission('llm_catalog.edit');
  const [searchParams, setSearchParams] = useSearchParams();
  const tabFromUrl = searchParams.get('tab') as TabKey | null;
  const initialTab: TabKey =
    tabFromUrl && VALID_TABS.includes(tabFromUrl) ? tabFromUrl : 'built-in';
  const [activeTab, setActiveTab] = useState<TabKey>(initialTab);

  const [providers, setProviders] = useState<LlmProviderSummary[]>([]);
  const [customProviders, setCustomProviders] = useState<LlmProviderSummary[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [searchTerm, setSearchTerm] = useState('');
  const [builtInFiltered, setBuiltInFiltered] = useState(0);
  const [customFiltered, setCustomFiltered] = useState(0);

  const [status, setStatus] = useState<RefreshStatus | null>(null);
  const [modeSaving, setModeSaving] = useState(false);
  const [modeError, setModeError] = useState<string | null>(null);
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [updating, setUpdating] = useState(false);
  const [review, setReview] = useState<UpdateReview | null>(null);
  const [reviewError, setReviewError] = useState<string | null>(null);
  const [installError, setInstallError] = useState<string | null>(null);
  /** Bumped after a failed install, so the review reloads even when the `version_id` stays. */
  const [reviewRound, setReviewRound] = useState(0);
  const [installedReview, setInstalledReview] = useState<UpdateReview | null>(null);
  const [previousVersion, setPreviousVersion] = useState<string | null>(null);
  const [refreshMsg, setRefreshMsg] = useState<string | null>(null);
  const [autoInstall, setAutoInstall] = useState<PendingPublication | null>(null);
  const [autoInstallHeld, setAutoInstallHeld] = useState<string | null>(null);
  const updateShown = canUpdate && showUpdateButton(status);
  const showChanges = !updateShown && installedReview !== null;
  const loadProviders = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiClient.get<{ providers: LlmProviderSummary[] }>('/llm-providers');
      setProviders(res.data.providers ?? []);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load providers');
    } finally {
      setLoading(false);
    }
  }, []);

  const loadCustomProviders = useCallback(async () => {
    try {
      const res = await apiClient.get<{ providers: LlmProviderSummary[] }>('/llm-providers/custom');
      setCustomProviders(res.data.providers ?? []);
    } catch {
      // A missing/invalid custom file is non-fatal — the tab simply shows empty.
      setCustomProviders([]);
    }
  }, []);

  const loadRefreshStatus = useCallback(async () => {
    try {
      const res = await apiClient.get<RefreshStatus>('/llm-providers/refresh');
      setStatus(res.data);
    } catch {
      setStatus(null);
    }
  }, []);

  /** The pending publication the page last saw; a review for any other one is dropped. */
  const pendingRef = useRef<string | null>(null);
  /**
   * The installed version the page last saw (`null`: none installed; `undefined`: no status
   * seen yet); another one means a list was installed or rolled back elsewhere.
   */
  const installedRef = useRef<string | null | undefined>(undefined);

  const loadReview = useCallback(
    async (versionId: string) => {
      setReviewError(null);
      try {
        const res = await apiClient.get<UpdateReview>('/llm-providers/refresh/review');
        if (pendingRef.current !== versionId) return;
        if (res.data.version_id !== versionId) {
          setReview(null);
          setReviewError(STALE_REVIEW_TEXT);
          loadRefreshStatus();
          return;
        }
        setReview(res.data);
      } catch (e) {
        if (pendingRef.current !== versionId) return;
        setReview(null);
        setReviewError(
          e instanceof Error ? apiErrorText(e.message) : 'Failed to review the model list'
        );
      }
    },
    [loadRefreshStatus]
  );

  useEffect(() => {
    loadProviders();
    loadCustomProviders();
    loadRefreshStatus();
  }, [loadProviders, loadCustomProviders, loadRefreshStatus]);

  useEffect(() => {
    if (!canUpdate || autoInstall) return;
    const timer = window.setInterval(loadRefreshStatus, STATUS_POLL_MS);
    return () => window.clearInterval(timer);
  }, [canUpdate, autoInstall, loadRefreshStatus]);

  // A list installed outside this page (the daily check, another editor): reload the
  // providers and drop the review of this page's last install, which no longer applies.
  const installedVersion = status ? (status.installed_version ?? null) : undefined;
  useEffect(() => {
    if (installedVersion === undefined) return;
    const seen = installedRef.current;
    installedRef.current = installedVersion;
    if (seen === undefined || seen === installedVersion) return;
    setInstalledReview(null);
    setPreviousVersion(null);
    loadProviders();
  }, [installedVersion, loadProviders]);

  const pendingVersionId = status?.pending?.version_id ?? null;
  useEffect(() => {
    pendingRef.current = pendingVersionId;
    setReview(null);
    if (drawerOpen && updateShown && pendingVersionId) {
      loadReview(pendingVersionId);
    }
  }, [drawerOpen, updateShown, pendingVersionId, reviewRound, loadReview]);

  // After a switch to automatic, the backend installs the pending list in the background:
  // follow it until the list is installed or held back, then reload the providers.
  useEffect(() => {
    if (!autoInstall) return;
    let polls = 0;
    const timer = window.setInterval(async () => {
      polls += 1;
      let next: RefreshStatus | null = null;
      try {
        next = (await apiClient.get<RefreshStatus>('/llm-providers/refresh')).data;
        // This follow-up reloads the providers itself once it ends.
        installedRef.current = next.installed_version ?? null;
        setStatus(next);
      } catch {
        // A failed poll is retried until the last one.
      }
      const done = next !== null && next.pending?.version_id !== autoInstall.version_id;
      if (done || polls >= AUTO_INSTALL_POLLS) {
        window.clearInterval(timer);
        setAutoInstall(null);
        setAutoInstallHeld(done ? null : autoInstall.version);
        loadProviders();
      }
    }, AUTO_INSTALL_POLL_MS);
    return () => window.clearInterval(timer);
  }, [autoInstall, loadProviders]);

  const handleTab = (key: string | null) => {
    if (!key || !VALID_TABS.includes(key as TabKey)) return;
    const tab = key as TabKey;
    setActiveTab(tab);
    setSearchParams(prev => {
      const next = new URLSearchParams(prev);
      next.set('tab', tab);
      return next;
    });
  };

  const builtInEnumValues = useMemo(
    () => new Set(providers.map(p => p.enum_value.toLowerCase())),
    [providers]
  );

  const onView = useCallback(
    (enumValue: string) =>
      navigate(`/llm-providers/${encodeURIComponent(enumValue)}?tab=${activeTab}`),
    [navigate, activeTab]
  );

  const onBuiltInCount = useCallback((filtered: number) => setBuiltInFiltered(filtered), []);
  const onCustomCount = useCallback((filtered: number) => setCustomFiltered(filtered), []);

  const handleModeChange = async (mode: UpdateMode) => {
    setModeSaving(true);
    setModeError(null);
    try {
      const previous = status?.update_mode;
      const res = await apiClient.put<RefreshStatus>('/llm-providers/refresh/mode', {
        update_mode: mode,
      });
      setStatus(res.data);
      setAutoInstallHeld(null);
      if (previous === 'manual' && mode === 'automatic' && res.data.pending) {
        setAutoInstall(res.data.pending);
      }
    } catch (e) {
      setModeError(
        e instanceof Error ? apiErrorText(e.message) : 'Failed to change the update mode'
      );
    } finally {
      setModeSaving(false);
    }
  };

  const openDrawer = () => {
    setInstallError(null);
    setDrawerOpen(true);
  };

  const handleInstall = async () => {
    setUpdating(true);
    setInstallError(null);
    setRefreshMsg(null);
    try {
      const res = await apiClient.post<RefreshResponse>(
        '/llm-providers/refresh',
        review
          ? {
              version_id: review.version_id,
              publication_sequence: review.publication_sequence,
              sha256: review.sha256,
            }
          : { version_id: pendingVersionId }
      );
      setRefreshMsg(refreshMessage(res.data));
      installedRef.current = res.data.version;
      setPreviousVersion(status?.installed_version ?? null);
      setInstalledReview(review?.version === res.data.version ? review : null);
      setStatus(prev => prev && { ...prev, pending: null, installed_version: res.data.version });
      setReview(null);
      setDrawerOpen(false);
      await Promise.all([loadProviders(), loadRefreshStatus()]);
    } catch (e) {
      setInstallError(e instanceof Error ? apiErrorText(e.message) : 'Failed to update model list');
      // The source may now serve other content under the same `version_id`.
      await loadRefreshStatus();
      setReviewRound(round => round + 1);
    } finally {
      setUpdating(false);
    }
  };

  const filterActive = searchTerm.trim().length > 0;
  const tabBadge = (count: number) =>
    filterActive ? (
      <span className="badge text-bg-primary ms-2" style={{ verticalAlign: 'middle' }}>
        {count}
      </span>
    ) : null;

  return (
    <div className="container-fluid" data-testid={`page-${PAGE}`}>
      <div className="d-sm-flex align-items-center justify-content-between mb-4">
        <div>
          <SearchInput
            value={searchTerm}
            onChange={setSearchTerm}
            placeholder="Filter providers..."
            width="384px"
          />
        </div>
      </div>

      <Tabs activeKey={activeTab} onSelect={handleTab} className="mb-4 custom-channel-tabs">
        <Tab
          eventKey="built-in"
          title={
            <>
              <i className="fas fa-cubes me-1"></i>Built In
              {tabBadge(builtInFiltered)}
            </>
          }
        >
          <div className="card shadow mb-4">
            <div className="card-header py-3 d-flex justify-content-between align-items-center">
              <h6 className="m-0 font-weight-bold text-primary">
                <i className="fas fa-cubes"></i> Built-In
                <Badge
                  value={builtInFiltered}
                  suffix={filterActive ? ` of ${providers.length}` : undefined}
                  className="ms-2"
                  ariaLabel={`${builtInFiltered}${filterActive ? ` of ${providers.length}` : ''} built-in providers`}
                />
              </h6>
              {canUpdate && status?.available && (
                <div className="d-flex align-items-center gap-3">
                  <small className="text-muted" data-testid="llm-catalog-version">
                    {catalogVersionText(status)}
                  </small>
                  {updateShown && (
                    <AppButton
                      variant="primary"
                      size="sm"
                      onClick={openDrawer}
                      loading={updating}
                      loadingLabel="Updating…"
                      aria-haspopup="dialog"
                      data-testid="llm-update-available-button"
                      title="Review and install the newer model list"
                    >
                      <i className="fas fa-download me-2" aria-hidden="true"></i>
                      Update available · {status.pending?.version}
                    </AppButton>
                  )}
                  {showChanges && (
                    <AppButton
                      variant="link"
                      size="sm"
                      onClick={openDrawer}
                      aria-haspopup="dialog"
                      data-testid="llm-update-changes-button"
                    >
                      What changed
                    </AppButton>
                  )}
                </div>
              )}
            </div>
            <div className="card-body">
              {modeError && (
                <div className="alert alert-danger" data-testid="llm-update-mode-error">
                  <i className="fas fa-exclamation-triangle me-2"></i>
                  {modeError}
                </div>
              )}

              {autoInstall && (
                <div
                  className="alert alert-info d-flex align-items-center"
                  data-testid="llm-auto-install-msg"
                >
                  <span
                    className="spinner-border spinner-border-sm me-2"
                    role="status"
                    aria-hidden="true"
                  ></span>
                  Installing model list {autoInstall.version}…
                </div>
              )}

              {autoInstallHeld && (
                <div className="alert alert-warning" data-testid="llm-auto-install-held">
                  <i className="fas fa-exclamation-triangle me-2"></i>
                  Model list {autoInstallHeld} is not installed yet. Catalog editors get a
                  notification when a list is held back.
                </div>
              )}

              {refreshMsg && (
                <div
                  className="alert alert-success d-flex align-items-center justify-content-between"
                  data-testid="llm-refresh-msg"
                >
                  <span>
                    <i className="fas fa-check-circle me-2"></i>
                    {refreshMsg}
                  </span>
                  <button
                    type="button"
                    className="btn-close"
                    aria-label="Dismiss"
                    data-testid="llm-refresh-dismiss-button"
                    onClick={() => setRefreshMsg(null)}
                  ></button>
                </div>
              )}

              {canUpdate && status?.available && (
                <UpdateModeStrip
                  mode={status.update_mode}
                  saving={modeSaving}
                  onChange={handleModeChange}
                />
              )}

              {error && !loading && (
                <div className="alert alert-danger" data-testid={`${PAGE}-error`}>
                  <i className="fas fa-exclamation-triangle me-2"></i>
                  {error}
                  <button className="btn btn-sm btn-outline-danger ms-3" onClick={loadProviders}>
                    Retry
                  </button>
                </div>
              )}

              {loading ? (
                <div className="text-center py-5">
                  <div className="spinner-border text-primary" role="status" />
                </div>
              ) : (
                <ProviderTable
                  providers={providers}
                  searchTerm={searchTerm}
                  testIdPrefix={`${PAGE}-builtin`}
                  onView={onView}
                  onFilteredCountChange={onBuiltInCount}
                  emptyTitle="No built-in providers yet"
                />
              )}
            </div>
          </div>
        </Tab>

        <Tab
          eventKey="custom"
          title={
            <>
              <i className="fas fa-screwdriver-wrench me-1"></i>Custom
              {tabBadge(customFiltered)}
            </>
          }
        >
          <div className="card shadow mb-4">
            <div className="card-header py-3 d-flex justify-content-between align-items-center">
              <h6 className="m-0 font-weight-bold text-primary">
                <i className="fas fa-screwdriver-wrench"></i> Custom
                <Badge
                  value={customFiltered}
                  suffix={filterActive ? ` of ${customProviders.length}` : undefined}
                  className="ms-2"
                  ariaLabel={`${customFiltered}${filterActive ? ` of ${customProviders.length}` : ''} custom providers`}
                />
              </h6>
            </div>
            <div className="card-body">
              <ProviderTable
                providers={customProviders}
                searchTerm={searchTerm}
                testIdPrefix={`${PAGE}-custom`}
                onView={onView}
                onFilteredCountChange={onCustomCount}
                emptyTitle="No custom providers yet"
                emptyLabel="Define your own providers and models as JSON. They're validated on save and appear everywhere the built-ins do."
                emptyCtaLabel="Add via JSON"
                emptyCtaIcon="fa-code"
                emptyCtaClick={() => handleTab('json')}
              />
            </div>
          </div>
        </Tab>

        <Tab
          eventKey="json"
          title={
            <>
              <i className="fas fa-code me-1"></i>JSON
            </>
          }
        >
          <div className="card shadow mb-4">
            <div className="card-header py-3 d-flex justify-content-between align-items-center">
              <h6 className="m-0 font-weight-bold text-primary">
                <i className="fas fa-code"></i> Custom Model (JSON)
              </h6>
            </div>
            <div className="card-body">
              <CustomCatalogTab
                builtInEnumValues={builtInEnumValues}
                onSaved={loadCustomProviders}
                active={activeTab === 'json'}
              />
            </div>
          </div>
        </Tab>
      </Tabs>

      {(updateShown || showChanges) && (
        <ModelListReviewDrawer
          show={drawerOpen}
          status={status}
          review={showChanges ? installedReview : review}
          reviewError={showChanges ? null : reviewError}
          installError={installError}
          installed={showChanges}
          previousVersion={previousVersion}
          installing={updating}
          surfacesVisible={hasPermission('pipes.view')}
          onInstall={handleInstall}
          onHide={() => setDrawerOpen(false)}
        />
      )}
    </div>
  );
};

export default LlmProvidersPage;
