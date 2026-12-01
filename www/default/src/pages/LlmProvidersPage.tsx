import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Tab, Tabs } from 'react-bootstrap';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { apiClient } from '../api';
import SearchInput from '../components/shared/SearchInput';
import { Badge } from '../components/shared/Badge';
import type { LlmProviderSummary } from './EditLlmProviderPage/types';
import ProviderTable from './LlmProvidersPage/ProviderTable';
import CustomCatalogTab from './LlmProvidersPage/CustomCatalogTab';
import ModelListUpdateBanner from './LlmProvidersPage/ModelListUpdateBanner';
import { usePermissions } from '../context/PermissionsContext';
import {
  REFRESH_CONFIRM,
  apiErrorText,
  refreshMessage,
  type RefreshResponse,
} from './LlmProvidersPage/refreshMessage';
import {
  catalogVersionText,
  showUpdateBanner,
  switchOnConfirm,
  switchedOn,
  type RefreshStatus,
  type ReviewProvider,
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

  const [updating, setUpdating] = useState(false);
  const [status, setStatus] = useState<RefreshStatus | null>(null);
  const [review, setReview] = useState<UpdateReview | null>(null);
  const [reviewError, setReviewError] = useState<string | null>(null);
  const [puttingOff, setPuttingOff] = useState(false);
  const [switchingOn, setSwitchingOn] = useState<string | null>(null);
  const [refreshMsg, setRefreshMsg] = useState<{ type: 'success' | 'error'; text: string } | null>(
    null
  );
  const bannerShown = canUpdate && showUpdateBanner(status);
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

  const loadReview = useCallback(async () => {
    setReviewError(null);
    try {
      const res = await apiClient.get<UpdateReview>('/llm-providers/refresh/review');
      setReview(res.data);
    } catch (e) {
      setReview(null);
      setReviewError(
        e instanceof Error ? apiErrorText(e.message) : 'Failed to review the model list'
      );
    }
  }, []);

  useEffect(() => {
    loadProviders();
    loadCustomProviders();
    loadRefreshStatus();
  }, [loadProviders, loadCustomProviders, loadRefreshStatus]);

  useEffect(() => {
    if (bannerShown) {
      loadReview();
    }
  }, [bannerShown, loadReview]);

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

  const handleUpdate = async () => {
    if (!window.confirm(REFRESH_CONFIRM)) {
      return;
    }
    setUpdating(true);
    setRefreshMsg(null);
    try {
      const res = await apiClient.post<RefreshResponse>('/llm-providers/refresh');
      setRefreshMsg({ type: 'success', text: refreshMessage(res.data) });
      setStatus(
        prev =>
          prev && {
            ...prev,
            update_available: false,
            waiting: null,
            installed_version: res.data.version,
          }
      );
      setReview(null);
      await loadProviders();
    } catch (e) {
      setRefreshMsg({
        type: 'error',
        text: e instanceof Error ? apiErrorText(e.message) : 'Failed to update model list',
      });
    } finally {
      setUpdating(false);
    }
  };

  const handleLater = async () => {
    const versionId = status?.waiting?.version_id;
    if (!versionId) return;
    setPuttingOff(true);
    try {
      await apiClient.post('/llm-providers/refresh/later', { version_id: versionId });
      setStatus(prev => prev && { ...prev, later: true });
    } catch (e) {
      setRefreshMsg({
        type: 'error',
        text: e instanceof Error ? apiErrorText(e.message) : 'Failed to hide the update',
      });
    } finally {
      setPuttingOff(false);
    }
  };

  const handleSwitchOn = async (provider: ReviewProvider) => {
    if (!window.confirm(switchOnConfirm(provider.name))) {
      return;
    }
    const path = `/llm-providers/${encodeURIComponent(provider.enum_value)}`;
    setSwitchingOn(provider.enum_value);
    try {
      const res = await apiClient.get<Record<string, unknown>>(path);
      await apiClient.put(path, switchedOn(res.data));
      setRefreshMsg({ type: 'success', text: `${provider.name} is switched on.` });
      await Promise.all([loadProviders(), loadReview()]);
    } catch (e) {
      setRefreshMsg({
        type: 'error',
        text: e instanceof Error ? apiErrorText(e.message) : 'Failed to switch the provider on',
      });
    } finally {
      setSwitchingOn(null);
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
                <small className="text-muted" data-testid="llm-catalog-version">
                  {catalogVersionText(status)}
                </small>
              )}
            </div>
            <div className="card-body">
              {bannerShown && status && (
                <ModelListUpdateBanner
                  status={status}
                  review={review}
                  reviewError={reviewError}
                  installing={updating}
                  puttingOff={puttingOff}
                  switchingOn={switchingOn}
                  onInstall={handleUpdate}
                  onLater={handleLater}
                  onSwitchOn={handleSwitchOn}
                />
              )}
              {refreshMsg && (
                <div
                  className={`alert alert-${refreshMsg.type === 'success' ? 'success' : 'danger'} d-flex align-items-center justify-content-between`}
                  data-testid="llm-refresh-msg"
                >
                  <span>
                    <i
                      className={`fas ${refreshMsg.type === 'success' ? 'fa-check-circle' : 'fa-exclamation-triangle'} me-2`}
                    ></i>
                    {refreshMsg.text}
                  </span>
                  <button
                    type="button"
                    className="btn-close"
                    aria-label="Dismiss"
                    onClick={() => setRefreshMsg(null)}
                  ></button>
                </div>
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
    </div>
  );
};

export default LlmProvidersPage;
