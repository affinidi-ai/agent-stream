// How long a streamed answer may stay silent. This module has no dependency on the editor, so its
// tests run anywhere.

/** Longest silence, in seconds, once an answer has started, unless the person sets another. */
export const DEFAULT_STREAM_IDLE_SECONDS = 300;
const MIN_STREAM_IDLE_SECONDS = 30;
const MAX_STREAM_IDLE_SECONDS = 3600;

/**
 * The idle limit, in milliseconds, from `agentStream.streamIdleTimeoutSeconds`: a number of
 * seconds kept between 30 and 3600, or the default when the setting is not a number. A model
 * that reasons before its first word can be silent for minutes, so the person can raise it.
 */
export function streamIdleLimitMs(configured: unknown): number {
  const seconds = typeof configured === 'number' && Number.isFinite(configured) ? Math.round(configured) : DEFAULT_STREAM_IDLE_SECONDS;
  return Math.min(MAX_STREAM_IDLE_SECONDS, Math.max(MIN_STREAM_IDLE_SECONDS, seconds)) * 1000;
}

/**
 * One read of the stream, given up when nothing arrives within the limit. The caller cancels the
 * stream when it leaves, as it does on Stop.
 */
export async function readWithIdleLimit(
  reader: ReadableStreamDefaultReader<Uint8Array>,
  limitMs: number,
): Promise<ReadableStreamReadResult<Uint8Array>> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const silence = new Promise<never>((_resolve, reject) => {
    timer = setTimeout(
      () =>
        reject(
          new Error(
            `Agent Stream sent nothing for ${Math.round(limitMs / 1000)} seconds; the response was abandoned. ` +
              'If the model needs longer before it answers, raise "agentStream.streamIdleTimeoutSeconds" in your User settings.',
          ),
        ),
      limitMs,
    );
  });
  try {
    return await Promise.race([reader.read(), silence]);
  } finally {
    clearTimeout(timer);
  }
}
