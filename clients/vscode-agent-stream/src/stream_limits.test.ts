import test from 'node:test';
import assert from 'node:assert/strict';

import { readWithIdleLimit, streamIdleLimitMs } from './stream_limits';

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
