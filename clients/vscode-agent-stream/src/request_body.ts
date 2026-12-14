// The chat request body, kept free of the VS Code API so it can be tested directly.

/** Fields of the request this provider sets itself; a caller's option of the same name is dropped. */
const RESERVED_REQUEST_FIELDS = new Set(['model', 'messages', 'stream', 'tools', 'tool_choice', '__proto__', 'constructor', 'prototype']);

/**
 * Drop VS Code's internal bookkeeping fields from `modelOptions` before they
 * reach the request body. VS Code injects underscore-prefixed keys (e.g.
 * `_capturingTokenCorrelationId`) that are not chat-completion parameters;
 * strict providers such as Anthropic reject the whole call with "Extra inputs
 * are not permitted" when they leak through. Real sampling parameters
 * (`temperature`, `max_tokens`, `top_p`, …) are never underscore-prefixed, so
 * they pass through untouched.
 */
export function sanitizeModelOptions(
  modelOptions: Record<string, unknown> | undefined,
): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(modelOptions ?? {})) {
    if (!key.startsWith('_') && !RESERVED_REQUEST_FIELDS.has(key)) {
      out[key] = value;
    }
  }
  return out;
}

/**
 * The caller's options first, the request's own fields after them: whoever calls the model may
 * tune it (temperature and the like) but cannot choose another model, other messages or a
 * different transport than the ones the provider resolved.
 */
export function chatRequestBody(
  modelOptions: Record<string, unknown> | undefined,
  model: string,
  messages: unknown[],
): Record<string, unknown> {
  return {
    ...sanitizeModelOptions(modelOptions),
    model,
    messages,
    stream: true,
  };
}
