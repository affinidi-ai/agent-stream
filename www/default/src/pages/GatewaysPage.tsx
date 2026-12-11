import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { useLimitGuard } from '../hooks/useLimitGuard';
import { useApp } from '../context/AppContext';
import { WS_NONE, WS_DASHBOARD } from '../utils/wsSubscriptions';
import { usePermissions } from '../context/PermissionsContext';
import { apiClient } from '../api';
import { formatDateTime } from '../utils/stringUtils';
import { DeleteButton } from '../components/shared/DeleteButton';
import { AppButton } from '../components/shared/AppButton';
import { Badge } from '../components/shared/Badge';
import { EmptyState } from '../components/shared/EmptyState';
import SearchInput from '../components/shared/SearchInput';

const opensDetails = (gateway: Gateway): boolean =>
  gateway.status !== 'awaiting-approval' && gateway.status !== 'awaiting-mediator-access';

const ACTIONS_CELL_CLASS = 'd-flex flex-nowrap gap-2 align-items-center text-nowrap';

const LOADING_STYLE: React.CSSProperties = {
  display: 'flex',
  justifyContent: 'center',
  alignItems: 'center',
  minHeight: '60vh',
};

interface Gateway {
  id: string;
  name: string;
  description: string;
  did: string;
  gateway_type: 'self' | 'remote';
  status:
    | 'active'
    | 'disabled'
    | 'pending'
    | 'failed'
    | 'awaiting-approval'
    | 'awaiting-mediator-access';
  created_at: string;
  updated_at: string;
}

interface ConnectionPoint {
  id: string;
  gateway_id: string;
  mediator_id: string;
  name: string;
  description: string;
  oob_url: string;
  use_count: number;
  created_at: string;
  last_used_at?: string;
  expires_at?: string;
  cp_type?: 'user' | 'system'; // Optional for backward compatibility
  secret?: string; // Optional secret for OOB connection validation
  exposed_channels?: string[]; // List of channel config IDs to expose
  enabled?: boolean; // Whether the connection point is enabled
  did_method?: string;
  awaiting_mediator_access?: boolean;
}

interface Mediator {
  id: string;
  name: string;
  description: string;
  did: string;
  status: string;
  created_at: string;
  updated_at: string;
  did_document?: any;
}

interface GatewaysPageProps {
  /** When provided, the page uses this in place of its internal search
   *  state and hides its top-level filter input. Used when the page is
   *  embedded inside the Connections tabbed page so a single shared
   *  filter above the tabs drives all tab contents.
   */
  externalSearchTerm?: string;
  /** Called whenever the filtered / total counts change. Used by the
   *  Connections wrapper to render a badge on the tab title.
   */
  onCountChange?: (filtered: number, total: number) => void;
}

const GatewaysPage: React.FC<GatewaysPageProps> = ({ externalSearchTerm, onCountChange }) => {
  const navigate = useNavigate();
  const { guard, balloonNode } = useLimitGuard();
  const { hasPermission } = usePermissions();
  const { actions, getCurrentStats } = useApp();
  const [gateways, setGateways] = useState<Gateway[]>([]);
  const [connectionPoints, setConnectionPoints] = useState<ConnectionPoint[]>([]);
  const [mediators, setMediators] = useState<Mediator[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadingPubs, setLoadingPubs] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);
  const [hasSelfGateway, setHasSelfGateway] = useState(false);
  const [pingStatus, setPingStatus] = useState<{ [key: string]: 'pinging' | 'success' | 'failed' }>(
    {}
  );
  const [searchTerm, setSearchTerm] = useState('');
  const effectiveSearchTerm = externalSearchTerm ?? searchTerm;

  const fetchGateways = useCallback(async () => {
    try {
      setLoading(true);
      setError(null);
      const response = await apiClient.get('/gateways');
      setGateways(response.data);
      setHasSelfGateway(response.data.some((g: Gateway) => g.gateway_type === 'self'));
    } catch (err: any) {
      setError(err.message || 'Failed to load gateways');
    } finally {
      setLoading(false);
    }
  }, []);

  const fetchConnectionPoints = useCallback(async () => {
    try {
      setLoadingPubs(true);
      const response = await apiClient.get('/connection-points');
      setConnectionPoints(response.data);
    } catch (err: any) {
      console.error('Failed to load connection points:', err);
    } finally {
      setLoadingPubs(false);
    }
  }, []);

  const fetchMediators = useCallback(async () => {
    try {
      const response = await apiClient.get('/mediators');
      setMediators(response.data);
    } catch (err: any) {
      console.error('Failed to load mediators:', err);
    }
  }, []);

  useEffect(() => {
    fetchGateways();
    fetchConnectionPoints();
    fetchMediators();
  }, [fetchGateways, fetchConnectionPoints, fetchMediators]);

  // Subscribe to everything except logs to reduce WS payload size
  useEffect(() => {
    actions.setWsSubscription(WS_DASHBOARD);
    return () => {
      actions.setWsSubscription(WS_NONE);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const mediatorMap = useMemo(() => new Map(mediators.map(m => [m.id, m])), [mediators]);

  const getMediatorById = useCallback(
    (mediatorId: string): Mediator | undefined => mediatorMap.get(mediatorId),
    [mediatorMap]
  );

  // Filter gateways based on search term
  const stats = getCurrentStats();
  const filteredGateways = useMemo(() => {
    const trimmedSearch = effectiveSearchTerm.trim();
    if (!trimmedSearch) return gateways;

    const searchLower = trimmedSearch.toLowerCase();
    const channels = stats?.channels || [];

    return gateways.filter(gateway => {
      // Search by name, description, ID, DID
      if (
        gateway.name?.toLowerCase().includes(searchLower) ||
        gateway.description?.toLowerCase().includes(searchLower) ||
        gateway.id?.toLowerCase().includes(searchLower) ||
        gateway.did?.toLowerCase().includes(searchLower)
      ) {
        return true;
      }

      // Check if any connection point for this gateway matches
      const hasMatchingConnectionPoint = connectionPoints.some(
        cp =>
          cp.gateway_id === gateway.id &&
          (cp.name?.toLowerCase().includes(searchLower) ||
            cp.description?.toLowerCase().includes(searchLower) ||
            cp.id?.toLowerCase().includes(searchLower) ||
            cp.oob_url?.toLowerCase().includes(searchLower))
      );

      if (hasMatchingConnectionPoint) {
        return true;
      }

      // For remote gateways, also search by connected channels via fabric
      // Check if any channel targets this gateway via fabric://gateway_id/...
      const hasConnectedChannel = channels.some(channel => {
        if (channel.target_endpoint?.startsWith('fabric://')) {
          const fabricPath = channel.target_endpoint.substring(9); // Remove 'fabric://'
          const [targetGatewayId] = fabricPath.split('/');
          return targetGatewayId === gateway.id;
        }
        return false;
      });

      if (hasConnectedChannel) {
        // Check if gateway ID matches search (partial match)
        return gateway.id.toLowerCase().includes(searchLower);
      }

      return false;
    });
  }, [gateways, effectiveSearchTerm, stats?.channels, connectionPoints]);

  // Filter connection points based on search term
  const filteredConnectionPoints = useMemo(() => {
    const trimmedSearch = effectiveSearchTerm.trim();
    if (!trimmedSearch) return connectionPoints;

    const searchLower = trimmedSearch.toLowerCase();
    return connectionPoints.filter(
      cp =>
        cp.name?.toLowerCase().includes(searchLower) ||
        cp.description?.toLowerCase().includes(searchLower) ||
        cp.id?.toLowerCase().includes(searchLower) ||
        cp.oob_url?.toLowerCase().includes(searchLower)
    );
  }, [connectionPoints, effectiveSearchTerm]);

  // Report filtered / total counts up when embedded.
  useEffect(() => {
    if (onCountChange) onCountChange(filteredGateways.length, gateways.length);
  }, [filteredGateways.length, gateways.length, onCountChange]);

  const handleDeleteGateway = useCallback(
    async (id: string) => {
      try {
        await apiClient.delete(`/gateways/${id}`);
        setSuccess('Gateway deleted successfully');
        setTimeout(() => setSuccess(null), 3000);
        fetchGateways();
      } catch (err: any) {
        setError(err.message || 'Failed to delete gateway');
      }
    },
    [fetchGateways]
  );

  const handleDeleteConnectionPoint = useCallback(
    async (id: string) => {
      try {
        await apiClient.delete(`/connection-points/${id}`);
        setSuccess('Connection point deleted successfully');
        setTimeout(() => setSuccess(null), 3000);
        fetchConnectionPoints();
      } catch (err: any) {
        setError(err.message || 'Failed to delete connection point');
      }
    },
    [fetchConnectionPoints]
  );

  const clearPingStatus = useCallback((id: string) => {
    setPingStatus(prev => {
      const next = { ...prev };
      delete next[id];
      return next;
    });
  }, []);

  const handlePingGateway = useCallback(
    async (id: string, name: string, event: React.MouseEvent) => {
      event.stopPropagation();
      setPingStatus(prev => ({ ...prev, [id]: 'pinging' }));
      try {
        const response = await apiClient.post(`/gateways/${id}/ping`);
        if (response.data.success) {
          setPingStatus(prev => ({ ...prev, [id]: 'success' }));
          setSuccess(`Ping to "${name}" successful (${response.data.round_trip_ms}ms)`);
          setTimeout(() => {
            clearPingStatus(id);
            setSuccess(null);
          }, 3000);
        } else {
          setPingStatus(prev => ({ ...prev, [id]: 'failed' }));
          setError(`Ping to "${name}" failed: ${response.data.message}`);
          setTimeout(() => clearPingStatus(id), 3000);
        }
      } catch (err: any) {
        setPingStatus(prev => ({ ...prev, [id]: 'failed' }));
        setError(err.message || `Failed to ping gateway "${name}"`);
        setTimeout(() => clearPingStatus(id), 3000);
      }
    },
    [clearPingStatus]
  );

  const handleCopyUrl = useCallback((url: string) => {
    navigator.clipboard.writeText(url);
  }, []);

  const handleCopySecret = useCallback((secret: string) => {
    navigator.clipboard.writeText(secret);
  }, []);

  const continueGateway = useCallback(
    (id: string, event: React.MouseEvent) => {
      event.stopPropagation();
      navigate(`/gateways/connect?resume=${encodeURIComponent(id)}`);
    },
    [navigate]
  );

  const continueConnectionPoint = useCallback(
    (id: string, event: React.MouseEvent) => {
      event.stopPropagation();
      navigate(`/gateways/publish?resume=${encodeURIComponent(id)}`);
    },
    [navigate]
  );

  const isEmbedded = externalSearchTerm !== undefined;
  const canEditGateways = hasPermission('gateways.edit');

  return (
    <div className={isEmbedded ? '' : 'container-fluid'}>
      {!isEmbedded && (
        <div className="d-sm-flex align-items-center justify-content-between mb-4">
          <div>
            <SearchInput
              value={searchTerm}
              onChange={setSearchTerm}
              placeholder="Filter Gateways..."
            />
          </div>
        </div>
      )}
      {error && (
        <div className="alert alert-danger alert-dismissible fade show" role="alert">
          {error}
          <button
            type="button"
            className="btn-close"
            onClick={() => setError(null)}
            aria-label="Close"
          />
        </div>
      )}
      {success && (
        <div className="alert alert-success alert-dismissible fade show" role="alert">
          {success}
          <button
            type="button"
            className="btn-close"
            onClick={() => setSuccess(null)}
            aria-label="Close"
          />
        </div>
      )}
      {/* All Gateways Section */}
      {loading ? (
        <div style={LOADING_STYLE}>
          <div className="spinner-border text-primary" role="status">
            <span className="visually-hidden"></span>
          </div>
        </div>
      ) : (
        <div className="card shadow mb-4">
          <div className="card-header py-3 d-flex justify-content-between align-items-center">
            <h6 className="m-0 font-weight-bold text-primary">
              <i className="fas fa-server"></i> Gateways
              {gateways.length > 0 && (
                <Badge
                  value={filteredGateways.length}
                  suffix={effectiveSearchTerm ? ` of ${gateways.length}` : undefined}
                  className="ms-2"
                  ariaLabel={`${filteredGateways.length}${effectiveSearchTerm ? ` of ${gateways.length}` : ''} gateways`}
                />
              )}
            </h6>
            {canEditGateways && gateways.length > 0 && (
              <>
                <AppButton
                  variant="primary"
                  size="sm"
                  onClick={e =>
                    guard('connections.gateways', () => navigate('/gateways/connect'), e)
                  }
                  iconStart={<i className="fas fa-plus fa-sm me-1" aria-hidden="true" />}
                >
                  Connect to Agent Stream
                </AppButton>
                {balloonNode}
              </>
            )}
          </div>
          <div className="card-body">
            {gateways.length === 0 && !effectiveSearchTerm ? (
              <EmptyState
                icon="fa-server"
                title="Connect your first gateway"
                body="Establish a trusted gateway-to-gateway link."
                ctaLabel={canEditGateways ? 'Connect to Agent Stream' : undefined}
                ctaIcon="fa-plus"
                onCtaClick={canEditGateways ? () => navigate('/gateways/connect') : undefined}
              />
            ) : filteredGateways.length === 0 ? (
              <div className="text-center text-muted py-5">
                <i className="fas fa-search fa-3x mb-3" aria-hidden="true" />
                <p className={gateways.length === 0 && canEditGateways ? 'mb-3' : 'mb-0'}>
                  No gateways match your search.
                </p>
                {gateways.length === 0 && canEditGateways && (
                  <AppButton
                    variant="primary"
                    size="sm"
                    onClick={() => navigate('/gateways/connect')}
                    iconStart={<i className="fas fa-plus fa-sm me-1" aria-hidden="true" />}
                  >
                    Connect to Agent Stream
                  </AppButton>
                )}
              </div>
            ) : (
              <div className="table-responsive">
                <table className="table table-hover table-sm">
                  <thead>
                    <tr>
                      <th>Name</th>
                      <th>Type</th>
                      <th>Description</th>
                      <th>Created</th>
                      <th>Updated</th>
                      <th>Status</th>
                      <th>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredGateways.map(gateway => (
                      <tr
                        key={gateway.id}
                        onClick={() => {
                          if (opensDetails(gateway)) navigate(`/gateways/${gateway.id}`);
                        }}
                        style={{ cursor: opensDetails(gateway) ? 'pointer' : 'default' }}
                      >
                        <td>{gateway.name}</td>
                        <td>
                          <span
                            className={`badge ${
                              gateway.gateway_type === 'self'
                                ? 'text-bg-info'
                                : gateway.gateway_type === 'remote'
                                  ? 'text-bg-success'
                                  : 'text-bg-warning'
                            }`}
                          >
                            {gateway.gateway_type === 'self'
                              ? ' LOCAL '
                              : gateway.gateway_type === 'remote'
                                ? ' REMOTE '
                                : 'Unknown'}
                          </span>
                        </td>
                        <td>
                          <small>{gateway.description}</small>
                        </td>
                        <td>
                          <small>{formatDateTime(gateway.created_at, true)}</small>
                        </td>
                        <td>
                          <small>{formatDateTime(gateway.updated_at, true)}</small>
                        </td>
                        <td>
                          <span
                            className={`badge ${
                              gateway.status === 'active'
                                ? 'text-bg-success'
                                : gateway.status === 'failed'
                                  ? 'text-bg-danger'
                                  : gateway.status === 'awaiting-approval' ||
                                      gateway.status === 'awaiting-mediator-access' ||
                                      gateway.status === 'pending'
                                    ? 'text-bg-warning'
                                    : 'text-bg-secondary'
                            }`}
                          >
                            {gateway.status === 'awaiting-approval'
                              ? 'AWAITING APPROVAL'
                              : gateway.status === 'awaiting-mediator-access'
                                ? 'Waiting for mediator access'
                                : gateway.status === 'pending'
                                  ? 'PENDING'
                                  : gateway.status.toUpperCase()}
                          </span>
                        </td>
                        <td className={ACTIONS_CELL_CLASS}>
                          {hasPermission('gateways.edit') && (
                            <>
                              {gateway.status === 'awaiting-mediator-access' && (
                                <AppButton
                                  variant="outline-primary"
                                  size="sm"
                                  title="Continue adding this gateway"
                                  aria-label={`Continue adding gateway ${gateway.name}`}
                                  data-testid={`gateways-continue-button-${gateway.id}`}
                                  onClick={e => continueGateway(gateway.id, e)}
                                >
                                  Continue
                                </AppButton>
                              )}
                              {gateway.status === 'awaiting-approval' && (
                                <button
                                  title="Approve Gateway Connection"
                                  className="btn btn-warning btn-sm me-1"
                                  onClick={e => {
                                    e.stopPropagation();
                                    navigate(`/gateways/${gateway.id}/approve`);
                                  }}
                                >
                                  <i className="fas fa-check"></i>
                                </button>
                              )}
                              {gateway.gateway_type !== 'self' &&
                                gateway.status !== 'awaiting-approval' &&
                                gateway.status !== 'awaiting-mediator-access' &&
                                gateway.status !== 'pending' && (
                                  <button
                                    style={{ marginLeft: '10px' }}
                                    title="Ping Gateway - Test connectivity"
                                    className={`btn btn-sm me-1 ${
                                      pingStatus[gateway.id] === 'pinging'
                                        ? 'btn-secondary'
                                        : pingStatus[gateway.id] === 'success'
                                          ? 'btn-success'
                                          : pingStatus[gateway.id] === 'failed'
                                            ? 'btn-danger'
                                            : 'btn-info'
                                    }`}
                                    onClick={e => handlePingGateway(gateway.id, gateway.name, e)}
                                    disabled={pingStatus[gateway.id] === 'pinging'}
                                  >
                                    {pingStatus[gateway.id] === 'pinging' ? (
                                      <span
                                        className="spinner-border spinner-border-sm"
                                        role="status"
                                        aria-hidden="true"
                                      ></span>
                                    ) : pingStatus[gateway.id] === 'success' ? (
                                      <i className="fas fa-check"></i>
                                    ) : pingStatus[gateway.id] === 'failed' ? (
                                      <i className="fas fa-times"></i>
                                    ) : (
                                      <i className="fas fa-heartbeat"></i>
                                    )}
                                  </button>
                                )}
                              {opensDetails(gateway) && (
                                <button
                                  style={{ marginLeft: '10px' }}
                                  title="Edit Gateway"
                                  className="btn btn-sm btn-primary me-1"
                                  onClick={() => navigate(`/gateways/${gateway.id}`)}
                                >
                                  <i className="fas fa-edit"></i>
                                </button>
                              )}
                            </>
                          )}
                          {hasPermission('gateways.delete') && gateway.gateway_type !== 'self' && (
                            <DeleteButton
                              onDelete={() => handleDeleteGateway(gateway.id)}
                              className="btn-sm"
                              title="Delete Gateway"
                              style={{ marginLeft: '10px' }}
                            />
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}
      {/* Connection Points Section */}{' '}
      {!loading && (
        <div className="card shadow mb-4">
          <div className="card-header py-3 d-flex justify-content-between align-items-center">
            <h6 className="m-0 font-weight-bold text-primary">
              <i className="fas fa-share-alt"></i> Connection Points
              {connectionPoints.length > 0 && (
                <Badge
                  value={filteredConnectionPoints.length}
                  suffix={effectiveSearchTerm ? ` of ${connectionPoints.length}` : undefined}
                  className="ms-2"
                  ariaLabel={`${filteredConnectionPoints.length}${effectiveSearchTerm ? ` of ${connectionPoints.length}` : ''} connection points`}
                />
              )}
            </h6>
            {canEditGateways && hasSelfGateway && connectionPoints.length > 0 && (
              <AppButton
                variant="primary"
                size="sm"
                onClick={() => navigate('/gateways/publish')}
                iconStart={<i className="fas fa-share-alt fa-sm me-1" aria-hidden="true" />}
              >
                Create Connection Point
              </AppButton>
            )}
          </div>
          <div className="card-body">
            {loadingPubs ? (
              <div className="text-center py-3">
                <div className="spinner-border spinner-border-sm text-primary" role="status">
                  <span className="visually-hidden"></span>
                </div>
              </div>
            ) : connectionPoints.length === 0 && !effectiveSearchTerm ? (
              <EmptyState
                icon="fa-share-alt"
                title="Create your first connection point"
                body="Expose your gateway so others can connect to it."
                ctaLabel={canEditGateways && hasSelfGateway ? 'Create Connection Point' : undefined}
                ctaIcon="fa-share-alt"
                onCtaClick={
                  canEditGateways && hasSelfGateway
                    ? () => navigate('/gateways/publish')
                    : undefined
                }
              />
            ) : filteredConnectionPoints.length === 0 ? (
              <div className="text-center text-muted py-5">
                <i className="fas fa-search fa-3x mb-3" aria-hidden="true" />
                <p
                  className={
                    connectionPoints.length === 0 && canEditGateways && hasSelfGateway
                      ? 'mb-3'
                      : 'mb-0'
                  }
                >
                  No connection points match your search.
                </p>
                {connectionPoints.length === 0 && canEditGateways && hasSelfGateway && (
                  <AppButton
                    variant="primary"
                    size="sm"
                    onClick={() => navigate('/gateways/publish')}
                    iconStart={<i className="fas fa-share-alt fa-sm me-1" aria-hidden="true" />}
                  >
                    Create Connection Point
                  </AppButton>
                )}
              </div>
            ) : (
              <div className="table-responsive">
                <table className="table table-sm table-hover">
                  <thead>
                    <tr>
                      <th>Name</th>
                      <th>Description</th>
                      <th>DID Method</th>
                      <th>Mediator</th>
                      <th>Created</th>
                      <th>Last used</th>
                      <th>Expires</th>
                      <th>Status</th>
                      <th>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredConnectionPoints.map(connectionPoint => {
                      const mediator = getMediatorById(connectionPoint.mediator_id);
                      const isExpired = connectionPoint.expires_at
                        ? new Date(connectionPoint.expires_at) < new Date()
                        : false;
                      const paused = connectionPoint.awaiting_mediator_access === true;

                      return (
                        <tr
                          key={connectionPoint.id}
                          onClick={() => {
                            if (!paused) navigate(`/connection-points/${connectionPoint.id}`);
                          }}
                          style={{ cursor: paused ? 'default' : 'pointer' }}
                        >
                          <td>{connectionPoint.name}</td>
                          <td>
                            <small>{connectionPoint.description}</small>
                          </td>
                          <td>
                            <small>
                              {connectionPoint.did_method === 'peer'
                                ? 'did:peer'
                                : connectionPoint.did_method === 'webvh'
                                  ? 'did:webvh'
                                  : 'did:web'}
                            </small>
                          </td>
                          <td>
                            {mediator ? (
                              <button
                                type="button"
                                onClick={e => {
                                  e.stopPropagation();
                                  navigate('/connections?tab=mediators');
                                }}
                                className="btn btn-link p-0 align-baseline text-primary"
                              >
                                {mediator.name}
                              </button>
                            ) : (
                              <span className="text-muted">Unknown</span>
                            )}
                          </td>
                          <td>
                            <small>{formatDateTime(connectionPoint.created_at, true)}</small>
                          </td>
                          <td>
                            <small>
                              {connectionPoint.last_used_at
                                ? formatDateTime(connectionPoint.last_used_at, true)
                                : '-'}
                            </small>
                          </td>
                          <td>
                            <small>
                              {connectionPoint.expires_at
                                ? formatDateTime(connectionPoint.expires_at, true)
                                : '-'}
                            </small>
                          </td>
                          <td>
                            {paused && !isExpired ? (
                              <span className="badge text-bg-warning">
                                Waiting for mediator access
                              </span>
                            ) : connectionPoint.enabled === false && !paused ? (
                              <span className="badge text-bg-warning">
                                <i className="fas fa-power-off"></i> DISABLED
                              </span>
                            ) : (
                              <span className={`badge badge-${isExpired ? 'danger' : 'success'}`}>
                                {isExpired ? 'EXPIRED' : 'VALID'}
                              </span>
                            )}
                          </td>
                          <td className={ACTIONS_CELL_CLASS}>
                            {paused && !isExpired && hasPermission('connection_points.edit') && (
                              <AppButton
                                variant="outline-primary"
                                size="sm"
                                title="Continue creating this connection point"
                                aria-label={`Continue connection point ${connectionPoint.name}`}
                                data-testid={`connection-points-continue-button-${connectionPoint.id}`}
                                onClick={e => continueConnectionPoint(connectionPoint.id, e)}
                              >
                                Continue
                              </AppButton>
                            )}
                            {!paused && hasPermission('gateways.edit') && (
                              <button
                                className="btn btn-sm btn-primary"
                                onClick={() => navigate(`/connection-points/${connectionPoint.id}`)}
                                title="Edit Connection Point"
                              >
                                <i className="fas fa-edit"></i>
                              </button>
                            )}
                            {!paused && (
                              <button
                                className="btn btn-sm btn-success"
                                style={{ marginLeft: '10px' }}
                                onClick={() => handleCopyUrl(connectionPoint.oob_url)}
                                title="Copy Connection Point Link"
                              >
                                <i className="fas fa-link"></i>
                              </button>
                            )}
                            {!paused && connectionPoint.secret && (
                              <button
                                className="btn btn-sm btn-secondary"
                                style={{ marginLeft: '10px' }}
                                onClick={() => handleCopySecret(connectionPoint.secret!)}
                                title="Copy Connection Point Secret"
                              >
                                <i className="fas fa-key"></i>
                              </button>
                            )}
                            {hasPermission('gateways.delete') && (
                              <DeleteButton
                                onDelete={() => handleDeleteConnectionPoint(connectionPoint.id)}
                                className="btn-sm"
                                title="Delete connection point"
                                style={{ marginLeft: '10px' }}
                              />
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
};

export default GatewaysPage;
