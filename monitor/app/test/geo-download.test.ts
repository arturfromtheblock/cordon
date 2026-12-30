// The country database is downloaded: an answer that never ends does not fill the memory.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { capped } from '../lib/capped.ts';

test('download: whole up to the limit, given up beyond it', async () => {
  let sent = 0;
  const endless = new ReadableStream({ pull(c) { sent += 1000; c.enqueue(new Uint8Array(1000)); } });
  await assert.rejects(capped(new Response(endless), 5000), /too large/);
  assert.ok(sent < 20000, String(sent));
  assert.equal((await capped(new Response('hello'), 5)).toString(), 'hello');
  assert.equal((await capped(new Response(null), 5)).length, 0);
});
