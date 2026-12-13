/**
 * Reading a response body within a size limit. `response.text()` holds the whole body in memory
 * before anyone can look at its size, so a surface could make the editor hold a body of any size.
 * Here the body is read piece by piece and counted, and the transfer is ended the moment the
 * count passes the limit. The size a surface declares is not relied on; only what arrives is.
 */

async function readWithin(response: Response, maxBytes: number, tooLarge: string | null): Promise<string> {
  if (!response.body) {
    return '';
  }
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let text = '';
  let bytes = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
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
    // Ends the transfer when reading stopped early; changes nothing after a complete read.
    await reader.cancel().catch(() => undefined);
  }
}

/** The whole body as text. Throws `tooLarge` as soon as more than `maxBytes` has arrived. */
export function readBodyText(response: Response, maxBytes: number, tooLarge: string): Promise<string> {
  return readWithin(response, maxBytes, tooLarge);
}

/** The first `maxBytes` of the body as text; the rest is never read. For the start of an error message. */
export function readBodyStart(response: Response, maxBytes: number): Promise<string> {
  return readWithin(response, maxBytes, null);
}
