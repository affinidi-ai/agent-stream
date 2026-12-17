/**
 * Reading a response body within a size limit. `response.text()` holds the whole body in memory
 * before anyone can look at its size, so a surface could make the editor hold a body of any size.
 * Here the body is read piece by piece and counted, and the transfer is ended the moment the
 * count passes the limit. The size a surface declares is not relied on; only what arrives is.
 *
 * The request's own time limit and its Stop link end when the headers arrive, so a body read can
 * carry its own: `signal` (Stop) and `idleLimitMs` (the longest wait for the next piece).
 */

import { readWithIdleLimit } from './stream_limits';

/** What ends a body read besides its size. */
export interface BodyReadLimits {
  /** Stop: the read ends at once and nothing read so far is returned. */
  signal?: AbortSignal;
  /** Longest wait for the next piece of the body, in milliseconds. */
  idleLimitMs?: number;
  /** The message when that wait runs out; the chat answer's message when absent. */
  silence?: string;
}

/** The error a stopped read ends with: the reason given to Stop, or a plain one. */
function stopped(signal: AbortSignal): Error {
  return signal.reason instanceof Error ? signal.reason : new Error('The request was stopped.');
}

async function readWithin(response: Response, maxBytes: number, tooLarge: string | null, limits: BodyReadLimits): Promise<string> {
  const { signal, idleLimitMs, silence } = limits;
  if (signal?.aborted) {
    await response.body?.cancel(signal.reason).catch(() => undefined);
    throw stopped(signal);
  }
  if (!response.body) {
    return '';
  }
  const reader = response.body.getReader();
  const onAbort = () => {
    void reader.cancel(signal?.reason).catch(() => undefined);
  };
  signal?.addEventListener('abort', onAbort, { once: true });
  const decoder = new TextDecoder();
  let text = '';
  let bytes = 0;
  try {
    for (;;) {
      const { done, value } = idleLimitMs === undefined ? await reader.read() : await readWithIdleLimit(reader, idleLimitMs, silence);
      if (signal?.aborted) {
        throw stopped(signal);
      }
      if (done) {
        return text + decoder.decode();
      }
      bytes += value.byteLength;
      if (bytes > maxBytes) {
        if (tooLarge !== null) {
          throw new Error(tooLarge);
        }
        const room = value.byteLength - (bytes - maxBytes);
        return text + decoder.decode(value.subarray(0, room));
      }
      text += decoder.decode(value, { stream: true });
    }
  } finally {
    signal?.removeEventListener('abort', onAbort);
    // Ends the transfer when reading stopped early; changes nothing after a complete read.
    await reader.cancel().catch(() => undefined);
  }
}

/** The whole body as text. Throws `tooLarge` as soon as more than `maxBytes` has arrived. */
export function readBodyText(response: Response, maxBytes: number, tooLarge: string, limits: BodyReadLimits = {}): Promise<string> {
  return readWithin(response, maxBytes, tooLarge, limits);
}

/** The first `maxBytes` of the body as text; the rest is never read. For the start of an error message. */
export function readBodyStart(response: Response, maxBytes: number, limits: BodyReadLimits = {}): Promise<string> {
  return readWithin(response, maxBytes, null, limits);
}
