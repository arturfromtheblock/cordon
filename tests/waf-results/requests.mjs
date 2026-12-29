// corpus.mjs → the bytes of every request. Written by hand instead of with fetch(): a client library tidies up exactly what
// some of the tests are about (dots in a path, two lengths, a missing Host header).
import { ATTACKS, HARMLESS } from './corpus.mjs';

export const HOST = 'app.example.com';
const FORM = 'application/x-www-form-urlencoded';
const BROWSER = {
  Host: HOST, 'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0 Safari/537.36',
  Accept: 'text/html,application/xhtml+xml,*/*;q=0.8', 'Accept-Language': 'en-GB,en;q=0.9', Connection: 'close',
};
export const PLACES = {
  query: 'query string', form: 'form', json: 'JSON', multipart: 'multipart form', path: 'path', cookie: 'cookie', referer: 'Referer', agent: 'User-Agent', header: 'other header',
};
/** a header takes no line breaks and nothing beyond ASCII: such a value is percent-encoded there, as a client would do */
const inHeader = (v) => (/^[\x20-\x7e]+$/.test(v) ? v : encodeURIComponent(v));
const PUT_IN = {
  query: (v) => ({ path: `/search?page=2&q=${encodeURIComponent(v)}` }),
  form: (v) => ({ method: 'POST', path: '/contact', headers: { 'Content-Type': FORM }, body: `lang=en&note=${encodeURIComponent(v)}` }),
  json: (v) => ({ method: 'POST', path: '/api/notes', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ id: 7, note: v }) }),
  multipart: (v) => ({ method: 'POST', path: '/contact', headers: { 'Content-Type': 'multipart/form-data; boundary=cordontest' }, body: `--cordontest\r\nContent-Disposition: form-data; name="note"\r\n\r\n${v}\r\n--cordontest--\r\n` }),
  path: (v) => ({ path: `/items/${encodeURIComponent(v)}` }),
  cookie: (v) => ({ path: '/', headers: { Cookie: `theme=dark; pref=${encodeURIComponent(v)}` } }),
  referer: (v) => ({ path: '/', headers: { Referer: `https://${HOST}/list?q=${encodeURIComponent(v)}` } }),
  agent: (v) => ({ path: '/', headers: { 'User-Agent': inHeader(v) } }),
  header: (v) => ({ path: '/', headers: { 'X-Client-Info': inHeader(v) } }),
};

export function bytes({ raw, method = 'GET', path = '/', headers = {}, body }) {
  if (raw !== undefined) return Buffer.from(raw, 'utf8');
  const data = body === undefined ? null : Buffer.from(body, 'utf8');
  const h = { ...BROWSER, ...(data ? { 'Content-Length': String(data.length) } : {}), ...headers };
  const head = `${method} ${path} HTTP/1.1\r\n${Object.entries(h).filter(([, v]) => v !== null).map(([k, v]) => `${k}: ${v}\r\n`).join('')}\r\n`;
  return Buffer.concat([Buffer.from(head, 'utf8'), data ?? Buffer.alloc(0)]);
}

/** every request: { kind, sample, place, what, harmless, bytes, gone } */
export function requests() {
  const out = [];
  const add = (kind, sample, what, value, places, harmless) => {
    if (typeof value !== 'string') out.push({ kind, sample, place: '-', what, harmless, bytes: bytes(value), gone: value.gone ?? null });
    else for (const place of places) out.push({ kind, sample, place, what, harmless, bytes: bytes(PUT_IN[place](value)), gone: null });
  };
  for (const [kind, k] of Object.entries(ATTACKS)) for (const [id, [what, value]] of Object.entries(k.samples)) add(kind, id, what, value, k.places, false);
  for (const [kind, k] of Object.entries(HARMLESS)) for (const [id, [what, value, places]] of Object.entries(k.samples)) add(`ok-${kind}`, id, what, value, places, true);
  return out;
}
/** one plain word in every place: refused, the place itself would be the reason and its results would mean nothing */
export const controls = () => [
  ...Object.keys(PUT_IN).map((place) => ({ place, bytes: bytes(PUT_IN[place]('hello')) })),
  { place: 'xml', bytes: bytes({ method: 'POST', path: '/contact', headers: { 'Content-Type': 'application/xml' }, body: '<r>hello</r>' }) },
];
