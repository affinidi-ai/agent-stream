import { useCallback, useEffect, useState } from 'react';
import { useParams } from 'react-router-dom';
import { apiClient } from '../../api';
import { approvedProvider, awaitsApproval, emptyProvider, normalizeProvider } from './helpers';
import type { LlmProviderForm } from './types';

export interface UseLlmProviderView {
  form: LlmProviderForm;
  loading: boolean;
  error: string | null;
  /** A model list install added the provider and no one has enabled it yet. */
  awaitingApproval: boolean;
  approving: boolean;
  approveError: string | null;
  /** Enable the provider and each of its models. */
  approve: () => Promise<void>;
}

export const useLlmProviderForm = (): UseLlmProviderView => {
  const { enumValue } = useParams<{ enumValue: string }>();

  const [raw, setRaw] = useState<Record<string, unknown> | null>(null);
  const [form, setForm] = useState<LlmProviderForm>(emptyProvider());
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [approving, setApproving] = useState(false);
  const [approveError, setApproveError] = useState<string | null>(null);

  const show = (provider: Record<string, unknown>) => {
    setRaw(provider);
    setForm(normalizeProvider(provider));
  };

  useEffect(() => {
    if (!enumValue) {
      setError('Provider not specified.');
      setLoading(false);
      return;
    }
    let active = true;
    (async () => {
      setLoading(true);
      setError(null);
      try {
        const res = await apiClient.get(`/llm-providers/${encodeURIComponent(enumValue)}`);
        if (active) show(res.data as Record<string, unknown>);
      } catch (e) {
        if (active) setError(e instanceof Error ? e.message : 'Failed to load provider');
      } finally {
        if (active) setLoading(false);
      }
    })();
    return () => {
      active = false;
    };
  }, [enumValue]);

  const approve = useCallback(async () => {
    if (!enumValue || !raw) return;
    setApproving(true);
    setApproveError(null);
    try {
      const res = await apiClient.put(
        `/llm-providers/${encodeURIComponent(enumValue)}`,
        approvedProvider(raw)
      );
      show(res.data as Record<string, unknown>);
    } catch (e) {
      setApproveError(e instanceof Error ? e.message : 'Failed to enable provider');
    } finally {
      setApproving(false);
    }
  }, [enumValue, raw]);

  return {
    form,
    loading,
    error,
    awaitingApproval: raw !== null && awaitsApproval(raw),
    approving,
    approveError,
    approve,
  };
};
