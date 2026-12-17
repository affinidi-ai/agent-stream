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
 * One read of the stream, given up when nothing arrives within the limit, with `message` or the
 * chat answer's message. The caller cancels the stream when it leaves, as it does on Stop.
 */
export async function readWithIdleLimit(
  reader: ReadableStreamDefaultReader<Uint8Array>,
  limitMs: number,
  message?: string,
): Promise<ReadableStreamReadResult<Uint8Array>> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const silence = new Promise<never>((_resolve, reject) => {
    timer = setTimeout(
      () =>
        reject(
          new Error(
            message ??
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

/** Longest single line of an event stream. A real event is a few kilobytes. */
export const MAX_STREAM_LINE_CHARS = 4 * 1024 * 1024;

/**
 * The complete lines at the start of `buffer`, and the unfinished line after them. A line longer
 * than the limit is refused whether or not its end has arrived, so a piece that both passes the
 * limit and ends the line is refused too.
 */
export function splitStreamLines(buffer: string, maxChars = MAX_STREAM_LINE_CHARS): { lines: string[]; rest: string } {
  const tooLong = () => new Error('Agent Stream sent a line longer than the connector accepts; the response was abandoned.');
  const lines: string[] = [];
  let start = 0;
  let newlineIndex: number;
  while ((newlineIndex = buffer.indexOf('\n', start)) >= 0) {
    if (newlineIndex - start > maxChars) {
      throw tooLong();
    }
    lines.push(buffer.slice(start, newlineIndex));
    start = newlineIndex + 1;
  }
  const rest = buffer.slice(start);
  if (rest.length > maxChars) {
    throw tooLong();
  }
  return { lines, rest };
}
