import test from 'node:test';
import assert from 'node:assert/strict';

import { readBodyStart, readBodyText } from './bounded_body';
import { readWithIdleLimit, splitStreamLines, streamIdleLimitMs } from './stream_limits';

test('the stream idle limit is five minutes unless the person sets another', () => {
  assert.equal(streamIdleLimitMs(undefined), 300_000);
  assert.equal(streamIdleLimitMs(900), 900_000);
  // Kept within 30 seconds and an hour, and a value that is not a number is ignored.
  assert.equal(streamIdleLimitMs(5), 30_000);
  assert.equal(streamIdleLimitMs(86_400), 3_600_000);
  for (const value of [Number.NaN, Number.POSITIVE_INFINITY, '900', null, {}, -1]) {
    assert.equal(streamIdleLimitMs(value), value === -1 ? 30_000 : 300_000, String(value));
  }
});

test('a silent stream is abandoned at the limit, with a message that names the setting', async () => {
  let cancelled = false;
  const silent = {
    read: () => new Promise<ReadableStreamReadResult<Uint8Array>>(() => undefined),
    cancel: async () => {
      cancelled = true;
    },
  } as unknown as ReadableStreamDefaultReader<Uint8Array>;
  await assert.rejects(readWithIdleLimit(silent, 20), /sent nothing for 0 seconds.*"agentStream\.streamIdleTimeoutSeconds"/);
  // The caller cancels the reader when it leaves; the limit itself only ends the wait.
  assert.equal(cancelled, false);

  const chunk = new Uint8Array([1]);
  const talking = { read: async () => ({ done: false, value: chunk }) } as unknown as ReadableStreamDefaultReader<Uint8Array>;
  assert.deepEqual(await readWithIdleLimit(talking, 20), { done: false, value: chunk });
});

test('a line longer than the limit is refused even when its end arrives in the same chunk', () => {
  assert.deepEqual(splitStreamLines('data: a\ndata: b\npart', 16), { lines: ['data: a', 'data: b'], rest: 'part' });
  assert.deepEqual(splitStreamLines(`${'x'.repeat(16)}\n`, 16), { lines: ['x'.repeat(16)], rest: '' }); // exactly at the limit
  assert.throws(() => splitStreamLines(`data: ${'x'.repeat(20)}\ndata: b\n`, 16), /line longer than the connector accepts/);
  assert.throws(() => splitStreamLines('x'.repeat(17), 16), /line longer than the connector accepts/);
});

/** A body that sends its first bytes and then nothing more, and records whether it was cancelled. */
function stalledBody(first: string): { response: Response; cancelled: () => boolean } {
  let cancelled = false;
  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(new TextEncoder().encode(first));
    },
    cancel() {
      cancelled = true;
    },
  });
  return { response: new Response(stream), cancelled: () => cancelled };
}

test('Stop ends a buffered answer that has started, and none of it is returned', { timeout: 5000 }, async () => {
  const body = stalledBody('{"choices":[{"message":{"content":"partial');
  const stop = new AbortController();
  const read = readBodyText(body.response, 1024, 'too large', { signal: stop.signal });
  setTimeout(() => stop.abort(), 20);
  await assert.rejects(read);
  assert.equal(body.cancelled(), true);
  // Stopped before the body is read: nothing is returned, even for a body that is complete.
  const early = new AbortController();
  early.abort();
  await assert.rejects(readBodyText(new Response('{"ok":true}'), 1024, 'too large', { signal: early.signal }));
});

test('a buffered answer or error body that goes silent is abandoned at the limit', { timeout: 5000 }, async () => {
  const body = stalledBody('{"choices":[');
  await assert.rejects(readBodyText(body.response, 1024, 'too large', { idleLimitMs: 30 }), /sent nothing for/);
  assert.equal(body.cancelled(), true);
  // A read with its own message, as model discovery uses.
  const start = stalledBody('upstream error: the start');
  await assert.rejects(readBodyStart(start.response, 4096, { idleLimitMs: 30, silence: 'the document stopped arriving' }), /the document stopped arriving/);
  assert.equal(start.cancelled(), true);
  // A body that completes is read whole with both limits in place.
  const live = { signal: new AbortController().signal, idleLimitMs: 1000 };
  assert.equal(await readBodyText(new Response('{"ok":true}'), 1024, 'too large', live), '{"ok":true}');
  assert.equal(await readBodyStart(new Response('x'.repeat(200)), 100, live), 'x'.repeat(100));
});
