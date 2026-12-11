// Reads an answer stream with an optional byte cap: at the cap reading stops, `onCap` is called once (the caller destroys the
// request) and what arrived so far is returned. Keeps a flooding answer (for example a probe target sending endless headers)
// from growing the agent's memory. Pure – server.mjs passes Docker's response; tests pass a fake stream.
export function readCapped(stream, maxBytes = Infinity, onCap = () => {}) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0, done = false;
    const finish = (capped) => { done = true; resolve({ buf: Buffer.concat(chunks, size), capped }); };
    stream.on('data', (c) => {
      if (done) return;
      const take = Math.min(c.length, maxBytes - size);
      if (take > 0) { chunks.push(take < c.length ? c.subarray(0, take) : c); size += take; }
      if (size >= maxBytes) { finish(true); onCap(); }
    });
    stream.on('end', () => { if (!done) finish(false); });
    stream.on('error', (e) => { if (!done) { done = true; reject(e); } });
  });
}
