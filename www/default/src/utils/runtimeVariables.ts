/**
 * Runtime Variables Utility
 *
 * This module provides access to runtime variables available for integration templates.
 * The variables are fetched from the backend to ensure consistency between what the
 * frontend displays and what the backend can actually substitute at runtime.
 */

import { apiClient } from '../api';

export interface RuntimeVariable {
  name: string;
  label: string;
  description: string;
  example: string;
  category: string;
}

export interface RuntimeVariableCategory {
  category: string;
  label: string;
  description: string;
  variables: RuntimeVariable[];
}

export interface RuntimeVariablesResponse {
  categories: RuntimeVariableCategory[];
}

// Cache for runtime variables
let runtimeVariablesCache: RuntimeVariablesResponse | null = null;
let fetchPromise: Promise<RuntimeVariablesResponse> | null = null;

/**
 * Fetches runtime variables from the backend.
 * Results are cached to avoid repeated API calls.
 */
export async function fetchRuntimeVariables(): Promise<RuntimeVariablesResponse> {
  // Return cached data if available
  if (runtimeVariablesCache) {
    return runtimeVariablesCache;
  }

  // Return existing promise if fetch is in progress
  if (fetchPromise) {
    return fetchPromise;
  }

  // Fetch from backend
  fetchPromise = apiClient
    .get('/integrations/runtime-variables')
    .then(response => {
      runtimeVariablesCache = response.data;
      fetchPromise = null;
      return response.data;
    })
    .catch(error => {
      fetchPromise = null;
      console.warn('[fetchRuntimeVariables] API call failed, using fallback variables:', error);
      const fallback = getFallbackRuntimeVariables();
      console.log(
        '[fetchRuntimeVariables] Fallback categories:',
        fallback.categories.map(c => c.category)
      );
      return fallback;
    });

  return fetchPromise;
}

/**
 * Gets runtime variables for a specific category
 */
export async function getRuntimeVariablesForCategory(
  categoryName: string
): Promise<Record<string, { label: string; example: string; description?: string }>> {
  const data = await fetchRuntimeVariables();
  const category = data.categories.find(c => c.category === categoryName);

  if (!category) {
    return {};
  }

  const variables: Record<string, { label: string; example: string; description?: string }> = {};
  category.variables.forEach(v => {
    variables[v.name] = {
      label: v.label,
      example: v.example,
      description: v.description,
    };
  });

  return variables;
}

/**
 * Gets runtime variables for multiple categories (e.g., general + specific category)
 * This is useful for showing all variables available to a integration of a certain category
 */
export async function getRuntimeVariablesForCategories(
  categoryNames: string[]
): Promise<Record<string, { label: string; example: string; description?: string }>> {
  const data = await fetchRuntimeVariables();
  const variables: Record<string, { label: string; example: string; description?: string }> = {};

  categoryNames.forEach(categoryName => {
    const category = data.categories.find(c => c.category === categoryName);
    if (category) {
      category.variables.forEach(v => {
        variables[v.name] = {
          label: v.label,
          example: v.example,
          description: v.description,
        };
      });
    }
  });

  return variables;
}

/**
 * Clears the runtime variables cache.
 * Useful if you need to force a refresh.
 */
export function clearRuntimeVariablesCache(): void {
  runtimeVariablesCache = null;
  fetchPromise = null;
}

/**
 * Fallback runtime variables when backend API is not available yet.
 * This ensures the frontend works even if the backend endpoint isn't implemented.
 *
 * TODO: Remove this once backend API is fully implemented.
 */
function getFallbackRuntimeVariables(): RuntimeVariablesResponse {
  return {
    categories: [
      {
        category: 'general',
        label: 'General',
        description: 'Variables available to all integrations regardless of category',
        variables: [
          {
            name: 'APPLIANCE_ID',
            label: 'Appliance ID',
            description:
              'Appliance ID set in System Settings, filled on every delivery; unfilled while none is set',
            example: '$APPLIANCE_ID',
            category: 'general',
          },
          {
            name: 'EVENT_ID',
            label: 'Event ID',
            description:
              'Random id of the event, the same on every destination and retry that delivers it',
            example: '$EVENT_ID',
            category: 'general',
          },
          {
            name: 'OCCURRED_AT',
            label: 'Occurred At',
            description:
              'When the event happened (RFC 3339), the same on every destination and retry that delivers it',
            example: '$OCCURRED_AT',
            category: 'general',
          },
          {
            name: 'TIMESTAMP',
            label: 'Timestamp',
            description: 'Deprecated: use OCCURRED_AT, which it renders the same value as',
            example: '$TIMESTAMP',
            category: 'general',
          },
          {
            name: 'EVENT_TYPE',
            label: 'Event Type',
            description: 'Type of event that triggered the integration',
            example: '$EVENT_TYPE',
            category: 'general',
          },
          {
            name: 'MESSAGE_ID',
            label: 'Message ID',
            description: 'Unique identifier for the message/event',
            example: '$MESSAGE_ID',
            category: 'general',
          },
        ],
      },
      {
        category: 'connection_point',
        label: 'Connection Point',
        description:
          'Variables available when notifications are triggered from connection point events',
        variables: [
          {
            name: 'CP_ID',
            label: 'Connection Point ID',
            description: 'Unique identifier of the connection point',
            example: '$CP_ID',
            category: 'connection_point',
          },
          {
            name: 'CP_NAME',
            label: 'Connection Point Name',
            description: 'Display name of the connection point',
            example: '$CP_NAME',
            category: 'connection_point',
          },
          {
            name: 'CP_DESCRIPTION',
            label: 'Connection Point Description',
            description: 'Description of the connection point',
            example: '$CP_DESCRIPTION',
            category: 'connection_point',
          },
          {
            name: 'GATEWAY',
            label: 'Gateway Name',
            description: 'Name of the associated gateway',
            example: '$GATEWAY',
            category: 'connection_point',
          },
          {
            name: 'GATEWAY_ID',
            label: 'Gateway ID',
            description: 'Unique identifier of the gateway',
            example: '$GATEWAY_ID',
            category: 'connection_point',
          },
          {
            name: 'MESSAGE_ID',
            label: 'Message ID',
            description: 'Unique identifier for the message/event',
            example: '$MESSAGE_ID',
            category: 'connection_point',
          },
        ],
      },
      {
        category: 'user',
        label: 'User Management',
        description:
          'Variables available when notifications are triggered from user management events',
        variables: [
          {
            name: 'USER_ID',
            label: 'User ID',
            description: 'Unique identifier of the user',
            example: '$USER_ID',
            category: 'user',
          },
          {
            name: 'USERNAME',
            label: 'Username',
            description: 'Username of the user',
            example: '$USERNAME',
            category: 'user',
          },
          {
            name: 'USER_EMAIL',
            label: 'User Email',
            description: 'Email address of the user',
            example: '$USER_EMAIL',
            category: 'user',
          },
          {
            name: 'USER_ROLE',
            label: 'User Role',
            description: 'Role assigned to the user (administrator, poweruser, user)',
            example: '$USER_ROLE',
            category: 'user',
          },
          {
            name: 'USER_STATUS',
            label: 'User Status',
            description: 'Current status of the user (new, approved, disabled)',
            example: '$USER_STATUS',
            category: 'user',
          },
          {
            name: 'EVENT_TYPE',
            label: 'Event Type',
            description:
              'Type of user event (user.created, user.approved, user.updated, user.deleted, user.login)',
            example: '$EVENT_TYPE',
            category: 'user',
          },
          {
            name: 'OUTCOME',
            label: 'Delete Outcome',
            description:
              "On user.deleted: removed, or kept when the user's OpenID Connect or SAML record is kept disabled; empty on other user events",
            example: '$OUTCOME',
            category: 'user',
          },
        ],
      },
      {
        category: 'gateway',
        label: 'Gateway',
        description: 'Variables available when notifications are triggered from gateway events',
        variables: [
          {
            name: 'GATEWAY_ID',
            label: 'Gateway ID',
            description: 'Unique identifier of the gateway',
            example: '$GATEWAY_ID',
            category: 'gateway',
          },
          {
            name: 'GATEWAY_NAME',
            label: 'Gateway Name',
            description: 'Display name of the gateway',
            example: '$GATEWAY_NAME',
            category: 'gateway',
          },
          {
            name: 'GATEWAY_STATUS',
            label: 'Gateway Status',
            description: 'Current status of the gateway',
            example: '$GATEWAY_STATUS',
            category: 'gateway',
          },
          {
            name: 'EVENT_TYPE',
            label: 'Event Type',
            description: 'Type of gateway event',
            example: '$EVENT_TYPE',
            category: 'gateway',
          },
        ],
      },
      {
        category: 'channel',
        label: 'Channel',
        description: 'Variables available when notifications are triggered from channel events',
        variables: [
          {
            name: 'CHANNEL_ID',
            label: 'Channel ID',
            description: 'Unique identifier of the channel',
            example: '$CHANNEL_ID',
            category: 'channel',
          },
          {
            name: 'CHANNEL_NAME',
            label: 'Channel Name',
            description: 'Display name of the channel',
            example: '$CHANNEL_NAME',
            category: 'channel',
          },
          {
            name: 'CHANNEL_PROTOCOL',
            label: 'Channel Protocol',
            description: 'Protocol type (a2a, mcp)',
            example: '$CHANNEL_PROTOCOL',
            category: 'channel',
          },
          {
            name: 'EVENT_TYPE',
            label: 'Event Type',
            description: 'Type of channel event',
            example: '$EVENT_TYPE',
            category: 'channel',
          },
        ],
      },
      {
        category: 'pipe',
        label: 'Pipe',
        description: 'Variables available when notifications are triggered from pipe events',
        variables: [
          {
            name: 'SURFACE_ID',
            label: 'Pipe ID',
            description: 'Unique identifier of the pipe',
            example: '$SURFACE_ID',
            category: 'pipe',
          },
          {
            name: 'SURFACE_NAME',
            label: 'Pipe Name',
            description: 'Display name of the pipe',
            example: '$SURFACE_NAME',
            category: 'pipe',
          },
          {
            name: 'SURFACE_TYPE',
            label: 'Pipe Type',
            description: 'Type of pipe (llm)',
            example: '$SURFACE_TYPE',
            category: 'pipe',
          },
          {
            name: 'SURFACE_PROVIDER',
            label: 'LLM Provider',
            description: 'LLM provider (openai, anthropic, azure_openai, etc.)',
            example: '$SURFACE_PROVIDER',
            category: 'pipe',
          },
          {
            name: 'SURFACE_MODEL',
            label: 'Model',
            description: 'LLM model being used',
            example: '$SURFACE_MODEL',
            category: 'pipe',
          },
          {
            name: 'SURFACE_ENDPOINT',
            label: 'Endpoint URL',
            description: 'API endpoint URL',
            example: '$SURFACE_ENDPOINT',
            category: 'pipe',
          },
          {
            name: 'PIPE_LISTEN_ADDRESS',
            label: 'Listen Address',
            description: 'Address where the pipe listens',
            example: '$PIPE_LISTEN_ADDRESS',
            category: 'pipe',
          },
          {
            name: 'SURFACE_ROUTE',
            label: 'Route Path',
            description: 'Route path for the pipe',
            example: '$SURFACE_ROUTE',
            category: 'pipe',
          },
          {
            name: 'PIPE_STATUS',
            label: 'Pipe Status',
            description: 'Current status of the pipe (enabled/disabled)',
            example: '$PIPE_STATUS',
            category: 'pipe',
          },
          {
            name: 'TRACE_ID',
            label: 'Trace ID',
            description:
              'Trace id of the request, 32 lowercase hexadecimal digits; sent with pipe.executed and pipe.error',
            example: '$TRACE_ID',
            category: 'pipe',
          },
          {
            name: 'SPAN_ID',
            label: 'Span ID',
            description:
              'Span of the request, 16 lowercase hexadecimal digits; sent with pipe.executed and pipe.error, absent outside a request',
            example: '$SPAN_ID',
            category: 'pipe',
          },
          {
            name: 'PARENT_SPAN_ID',
            label: 'Parent Span ID',
            description:
              "The caller's span named in the request's traceparent; absent when the request named none",
            example: '$PARENT_SPAN_ID',
            category: 'pipe',
          },
          {
            name: 'TRACE_SOURCE',
            label: 'Trace Source',
            description:
              "Where the trace id came from: header (the caller's traceparent or X-Gateway-Trace-Id) or minted",
            example: '$TRACE_SOURCE',
            category: 'pipe',
          },
          {
            name: 'EVENT_TYPE',
            label: 'Event Type',
            description: 'Type of pipe event',
            example: '$EVENT_TYPE',
            category: 'pipe',
          },
        ],
      },
    ],
  };
}
