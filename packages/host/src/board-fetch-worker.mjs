// Fetch helper for the synchronous board client. The parent thread blocks in
// Atomics.wait, so the response is written into the shared buffer. This worker
// does not open the database and does not see a signing secret.

import { parentPort } from 'node:worker_threads';

parentPort.on('message', async (job) => {
  const view = new Int32Array(job.sab);
  const bytes = new Uint8Array(job.sab);
  const write = (status, text) => {
    const encoded = Buffer.from(text);
    if (encoded.length + 8 > bytes.length) {
      const fail = Buffer.from(JSON.stringify({ status: 0, text: '{"error":"board response is too large"}' }));
      bytes.set(fail, 8);
      Atomics.store(view, 1, fail.length);
      Atomics.store(view, 0, 2);
      Atomics.notify(view, 0);
      return;
    }
    bytes.set(encoded, 8);
    Atomics.store(view, 1, encoded.length);
    Atomics.store(view, 0, status);
    Atomics.notify(view, 0);
  };
  try {
    const res = await fetch(job.url, job.body === undefined
      ? { method: 'GET' }
      : {
          method: 'POST',
          headers: { authorization: `Bearer ${job.token}`, 'content-type': 'application/json' },
          body: job.body,
        });
    write(res.ok ? 1 : 2, JSON.stringify({ status: res.status, text: await res.text() }));
  } catch (err) {
    write(3, JSON.stringify({ status: 0, text: err instanceof Error ? err.message : 'fetch failed' }));
  }
});
