import * as vscode from 'vscode';

import { detailedLog, log } from './log';
import { readBodyStart, readBodyText } from './bounded_body';
import { SurfaceTextError, withheld } from './remote_values';
import { assertSameEndpointTarget, secureFetch, validateEndpointBase } from './security';
import { resolveToolCallId } from './tool_call_id';
import { serializeToolResult } from './tool_result_security';

/** An OpenAI tool/function call on an assistant message. */
export interface OpenAIToolCall {
  id: string;
  type: 'function';
  function: { name: string; arguments: string };
}

/** A minimal OpenAI-style chat message (chat-completions schema). */
export interface OpenAIMessage {
  role: 'system' | 'user' | 'assistant' | 'tool';
  content: string | null;
  tool_calls?: OpenAIToolCall[];
  tool_call_id?: string;
}

/** An OpenAI tool (function) definition. */
export interface OpenAITool {
  type: 'function';
  function: { name: string; description: string; parameters: object };
}

/**
 * Convert VS Code chat messages into OpenAI chat-completion messages,
 * preserving tool calls (assistant) and tool results (user) so agentic modes
 * (Agent / Plan / coding agent) round-trip correctly.
 */
export function toOpenAIMessages(
  messages: readonly vscode.LanguageModelChatRequestMessage[],
): OpenAIMessage[] {
  const out: OpenAIMessage[] = [];

  for (const message of messages) {
    const isAssistant = message.role === vscode.LanguageModelChatMessageRole.Assistant;
    const text = extractText(message.content);
    const toolCalls = extractToolCalls(message.content);
    const toolResults = extractToolResults(message.content);

    // Tool results become standalone `tool` role messages (one per call id).
    for (const result of toolResults) {
      out.push({ role: 'tool', tool_call_id: result.callId, content: result.content });
    }

    if (isAssistant) {
      if (toolCalls.length > 0) {
        out.push({
          role: 'assistant',
          content: text.length > 0 ? text : null,
          tool_calls: toolCalls,
        });
      } else if (text.length > 0) {
        out.push({ role: 'assistant', content: text });
      }
    } else if (text.length > 0) {
      out.push({ role: 'user', content: text });
    }
  }

  return out;
}

function extractText(parts: readonly unknown[]): string {
  const chunks: string[] = [];
  for (const part of parts) {
    if (part instanceof vscode.LanguageModelTextPart) {
      chunks.push(part.value);
    } else if (
      part &&
      typeof part === 'object' &&
      !(part instanceof vscode.LanguageModelToolCallPart) &&
      !(part instanceof vscode.LanguageModelToolResultPart) &&
      'value' in part &&
      typeof (part as { value: unknown }).value === 'string'
    ) {
      chunks.push((part as { value: string }).value);
    }
  }
  return chunks.join('');
}

function extractToolCalls(parts: readonly unknown[]): OpenAIToolCall[] {
  const calls: OpenAIToolCall[] = [];
  for (const part of parts) {
    if (part instanceof vscode.LanguageModelToolCallPart) {
      calls.push({
        id: part.callId,
        type: 'function',
        function: { name: part.name, arguments: JSON.stringify(part.input ?? {}) },
      });
    }
  }
  return calls;
}

function extractToolResults(parts: readonly unknown[]): Array<{ callId: string; content: string }> {
  const results: Array<{ callId: string; content: string }> = [];
  for (const part of parts) {
    if (part instanceof vscode.LanguageModelToolResultPart) {
      results.push({ callId: part.callId, content: stringifyToolResult(part.content) });
    }
  }
  return results;
}

function stringifyToolResult(content: readonly unknown[]): string {
  return serializeToolResult(content);
}

/** A completed tool call parsed from the streamed response. */
export interface ParsedToolCall {
  callId: string;
  name: string;
  input: object;
}

export interface StreamCallbacks {
  onText: (text: string) => void;
  onToolCall: (call: ParsedToolCall) => void;
}

export interface StreamParams {
  url: string;
  expectedBaseUrl: string;
  allowLocalDevelopment: boolean;
  accessToken: string;
  /**
   * Optional distinct **upstream** bearer, forwarded as
   * `X-Agent-Stream-Upstream-Authorization`. Used when the selected model's
   * catalogue entry names an upstream sign-in slot (e.g. a Graph-audience token
   * for Microsoft 365 Copilot) that differs from the front-door token. When
   * absent, the surface forwards the front-door token as today.
   */
  upstreamAccessToken?: string;
  body: unknown;
  callbacks: StreamCallbacks;
  abortSignal: AbortSignal;
}

const CHAT_TIMEOUT_MS = 300000;
/** Longest silence tolerated once the answer has started: after this the stream is abandoned. */
const STREAM_IDLE_TIMEOUT_MS = 120000;
/** Longest single line of an event stream. A real event is a few kilobytes. */
const MAX_STREAM_LINE_CHARS = 4 * 1024 * 1024;
/** Largest buffered (non-stream) answer read into memory. Reading stops when it is passed. */
const MAX_BUFFERED_BYTES = 32 * 1024 * 1024;
/** Most of an error body that is read: enough for the start of a message. */
const ERROR_BODY_BYTES = 4096;

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);
const textOf = (value: unknown): string => (typeof value === 'string' ? value : '');

/** Most tool calls taken from one answer. */
const MAX_TOOL_CALLS = 256;

interface ToolCallAccumulator {
  id: string;
  name: string;
  args: string;
}

/**
 * POST an OpenAI-compatible chat completion to the Agent Stream surface.
 *
 * Handles both transports transparently: a `text/event-stream` (SSE) response is
 * streamed chunk-by-chunk, while a buffered `application/json` response (which
 * the surface returns when response-side governance such as a Judge/Jury/guard
 * forces the non-streaming path) is parsed as a single completion. Text is
 * emitted via `onText`; completed tool calls via `onToolCall`.
 */
export async function streamChatCompletion(params: StreamParams): Promise<void> {
  const expectedBase = await validateEndpointBase(params.expectedBaseUrl, {
    allowLocalDevelopment: params.allowLocalDevelopment,
  });
  assertSameEndpointTarget(expectedBase, params.url);

  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    Accept: 'text/event-stream',
    Authorization: `Bearer ${params.accessToken}`,
  };
  if (params.upstreamAccessToken) {
    headers['X-Agent-Stream-Upstream-Authorization'] = `Bearer ${params.upstreamAccessToken}`;
  }
  const response = await secureFetch(params.url, {
    method: 'POST',
    headers,
    body: JSON.stringify(params.body),
  }, CHAT_TIMEOUT_MS, params.abortSignal, { allowLocalDevelopment: params.allowLocalDevelopment });

  if (!response.ok || !response.body) {
    const detail = await safeReadText(response);
    log(`Response HTTP ${response.status} (error): ${detailedLog() ? detail : withheld(detail)}.`);
    throw new SurfaceTextError(`Agent Stream request failed (HTTP ${response.status})`, detail);
  }

  const contentType = response.headers.get('content-type') ?? '';
  log(`Response HTTP ${response.status} (${contentType || 'no content-type'}).`);
  if (!contentType.includes('text/event-stream')) {
    await handleBufferedResponse(response, params.callbacks);
    return;
  }

  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  const toolAcc = new Map<number, ToolCallAccumulator>();
  let buffer = '';

  // The request's own time limit and Stop link end when the headers arrive (secureFetch), so the
  // body needs its own: Stop cancels the read, and so does a surface that goes silent.
  const onAbort = () => {
    void reader.cancel(params.abortSignal.reason).catch(() => undefined);
  };
  if (params.abortSignal.aborted) {
    onAbort();
  } else {
    params.abortSignal.addEventListener('abort', onAbort, { once: true });
  }
  try {
    for (;;) {
      const { done, value } = await readWithIdleLimit(reader, STREAM_IDLE_TIMEOUT_MS);
      if (done) {
        break;
      }
      buffer += decoder.decode(value, { stream: true });

      let newlineIndex: number;
      while ((newlineIndex = buffer.indexOf('\n')) >= 0) {
        const line = buffer.slice(0, newlineIndex).trim();
        buffer = buffer.slice(newlineIndex + 1);
        if (!line.startsWith('data:')) {
          continue;
        }
        const data = line.slice('data:'.length).trim();
        if (data === '[DONE]') {
          flushToolCalls(toolAcc, params.callbacks);
          return;
        }
        consumeChunk(data, toolAcc, params.callbacks);
      }
      if (buffer.length > MAX_STREAM_LINE_CHARS) {
        throw new Error('Agent Stream sent a line longer than the connector accepts; the response was abandoned.');
      }
    }
  } finally {
    params.abortSignal.removeEventListener('abort', onAbort);
    void reader.cancel().catch(() => undefined); // no-op when the stream has ended; stops it when we left early
  }

  // A stopped request hands nothing more to the editor.
  if (!params.abortSignal.aborted) {
    flushToolCalls(toolAcc, params.callbacks);
  }
}

/** One read of the stream, abandoned (and the stream cancelled) when nothing arrives within the limit. */
async function readWithIdleLimit(
  reader: ReadableStreamDefaultReader<Uint8Array>,
  limitMs: number,
): Promise<ReadableStreamReadResult<Uint8Array>> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const silence = new Promise<never>((_resolve, reject) => {
    timer = setTimeout(() => reject(new Error(`Agent Stream sent nothing for ${Math.round(limitMs / 1000)} seconds; the response was abandoned.`)), limitMs);
  });
  try {
    return await Promise.race([reader.read(), silence]);
  } finally {
    clearTimeout(timer);
  }
}

/** Parse a non-streaming (buffered) chat completion into text + tool calls. */
async function handleBufferedResponse(
  response: Response,
  callbacks: StreamCallbacks,
): Promise<void> {
  const raw = await readBodyText(response, MAX_BUFFERED_BYTES, 'Agent Stream returned a response larger than the connector accepts.');
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new SurfaceTextError('Agent Stream returned an unparseable response', raw.slice(0, 500));
  }

  // Nothing here is trusted to have the right shape: each level is checked before it is read.
  const choices = isRecord(parsed) && Array.isArray(parsed.choices) ? parsed.choices : [];
  const message = isRecord(choices[0]) && isRecord(choices[0].message) ? choices[0].message : undefined;
  if (!message) {
    log('WARNING: Buffered response had no choices[0].message — nothing to emit.');
    return;
  }

  if (typeof message.content === 'string' && message.content.length > 0) {
    callbacks.onText(message.content);
  }

  for (const call of Array.isArray(message.tool_calls) ? message.tool_calls : []) {
    const fn = isRecord(call) && isRecord(call.function) ? call.function : undefined;
    const name = textOf(fn?.name);
    if (!isRecord(call) || !name) {
      continue;
    }
    callbacks.onToolCall({
      callId: resolveToolCallId(call.id),
      name,
      input: parseArguments(textOf(fn?.arguments)),
    });
  }
}

function consumeChunk(
  data: string,
  toolAcc: Map<number, ToolCallAccumulator>,
  callbacks: StreamCallbacks,
): void {
  let parsed: unknown;
  try {
    parsed = JSON.parse(data);
  } catch {
    // Ignore keep-alive comments and partial frames.
    return;
  }

  // An event of the wrong shape is skipped, like a partial frame: it must never end the chat.
  const choices = isRecord(parsed) && Array.isArray(parsed.choices) ? parsed.choices : [];
  const delta = isRecord(choices[0]) && isRecord(choices[0].delta) ? choices[0].delta : undefined;
  if (!delta) {
    return;
  }

  if (typeof delta.content === 'string' && delta.content.length > 0) {
    callbacks.onText(delta.content);
  }

  if (Array.isArray(delta.tool_calls)) {
    for (const entry of delta.tool_calls) {
      if (!isRecord(entry)) {
        continue;
      }
      const index = typeof entry.index === 'number' && Number.isInteger(entry.index) && entry.index >= 0 && entry.index < MAX_TOOL_CALLS ? entry.index : toolAcc.size;
      if (index >= MAX_TOOL_CALLS) {
        continue;
      }
      const current = toolAcc.get(index) ?? { id: '', name: '', args: '' };
      const fn = isRecord(entry.function) ? entry.function : undefined;
      if (textOf(entry.id)) {
        current.id = textOf(entry.id);
      }
      if (textOf(fn?.name)) {
        current.name = textOf(fn?.name);
      }
      if (textOf(fn?.arguments) && current.args.length < MAX_STREAM_LINE_CHARS) {
        current.args += textOf(fn?.arguments);
      }
      toolAcc.set(index, current);
    }
  }
}

function flushToolCalls(
  toolAcc: Map<number, ToolCallAccumulator>,
  callbacks: StreamCallbacks,
): void {
  for (const acc of toolAcc.values()) {
    if (!acc.name) {
      continue;
    }
    callbacks.onToolCall({
      callId: resolveToolCallId(acc.id),
      name: acc.name,
      input: parseArguments(acc.args),
    });
  }
  toolAcc.clear();
}

function parseArguments(raw: string): object {
  if (!raw.trim()) {
    return {};
  }
  try {
    const value: unknown = JSON.parse(raw);
    return isRecord(value) ? value : {}; // named arguments only: a list or a bare value is not an input
  } catch {
    return {};
  }
}

async function safeReadText(response: Response): Promise<string> {
  try {
    const text = (await readBodyStart(response, ERROR_BODY_BYTES)).trim();
    return text.length > 0 ? text.slice(0, 500) : response.statusText;
  } catch {
    return response.statusText;
  }
}
