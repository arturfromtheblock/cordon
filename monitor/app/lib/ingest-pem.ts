// API ingest files from the browser (PEM text read from file inputs): checked here with node:crypto before they go to
// the control agent, which checks the PEM framing again. Server certificate and key only together (the pair must
// match); the agent CA must be a CA certificate; the CRL only by its framing. Pure – tested in test/ingest-pem.test.ts.
import crypto from 'node:crypto';
import type { TKey } from './i18n/index.ts';

export type PemField = 'serverCrt' | 'serverKey' | 'caCrt' | 'caCrl';
export const PEM_FIELDS: readonly PemField[] = ['serverCrt', 'serverKey', 'caCrt', 'caCrl'];
export const MAX_PEM_BYTES = 64 * 1024;

export class PemError extends Error {
  field: PemField | 'files';
  key: TKey;
  constructor(field: PemField | 'files', key: TKey) { super(key); this.field = field; this.key = key; }
}

const BLOCK = /-----BEGIN ([A-Z0-9 ]{1,40})-----\n([A-Za-z0-9+/=\n]{1,70000}?)\n?-----END \1-----/g;

/** whole PEM blocks of the given types and nothing else around them (whitespace aside); null when the framing is off */
function blocks(text: string, types: string[]): string[] | null {
  const found: string[] = [];
  let rest = text;
  for (const m of text.matchAll(BLOCK)) {
    if (!types.includes(m[1])) return null;
    const body = m[2].replace(/\n/g, '');
    if (!body || !/^[A-Za-z0-9+/]+={0,2}$/.test(body)) return null;
    found.push(m[0]);
    rest = rest.replace(m[0], '');
  }
  return found.length && !rest.trim() ? found : null;
}

function text(v: unknown, field: PemField): string {
  if (typeof v !== 'string' || !v.trim() || Buffer.byteLength(v, 'utf8') > MAX_PEM_BYTES) throw new PemError(field, 'siteErr.pemSize');
  return v.replace(/\r\n?/g, '\n').trim() + '\n';
}

export interface CheckedFiles {
  files: Partial<Record<PemField, string>>; serverNotAfter: string | null;
  /** whole days the server certificate is still valid (null without one); below WARN_DAYS the answer carries a warning */
  serverDaysLeft: number | null;
}
/** a server certificate with fewer days left is accepted with a warning; an expired one is refused */
export const WARN_DAYS = 30;

/** the given files (at least one), normalised; throws PemError with the failing field */
export function checkIngestFiles(input: Partial<Record<PemField, unknown>>, now = Date.now()): CheckedFiles {
  const given = PEM_FIELDS.filter((k) => input[k] !== undefined && input[k] !== null && input[k] !== '');
  if (!given.length) throw new PemError('files', 'siteErr.noFile');
  const files: Partial<Record<PemField, string>> = {};
  for (const k of given) files[k] = text(input[k], k);
  if (!!files.serverCrt !== !!files.serverKey) throw new PemError(files.serverCrt ? 'serverKey' : 'serverCrt', 'ingest.err.pair');
  let serverNotAfter: string | null = null;
  let serverDaysLeft: number | null = null;
  if (files.serverCrt && files.serverKey) {
    const chain = blocks(files.serverCrt, ['CERTIFICATE']);
    if (!chain || chain.length > 10) throw new PemError('serverCrt', 'ingest.err.cert');
    const keys = blocks(files.serverKey, ['PRIVATE KEY', 'RSA PRIVATE KEY', 'EC PRIVATE KEY']);
    if (!keys || keys.length !== 1) throw new PemError('serverKey', 'ingest.err.key');
    let cert: crypto.X509Certificate, key: crypto.KeyObject;
    try { cert = new crypto.X509Certificate(chain[0]); } catch { throw new PemError('serverCrt', 'ingest.err.cert'); }
    try { key = crypto.createPrivateKey(keys[0]); } catch { throw new PemError('serverKey', 'ingest.err.key'); }
    if (!cert.checkPrivateKey(key)) throw new PemError('serverKey', 'ingest.err.pair');
    for (const c of chain.slice(1)) { try { new crypto.X509Certificate(c); } catch { throw new PemError('serverCrt', 'ingest.err.cert'); } }
    const notAfter = Date.parse(cert.validTo);
    if (!(notAfter > now)) throw new PemError('serverCrt', 'ingest.err.expired');
    serverNotAfter = new Date(notAfter).toISOString();
    serverDaysLeft = Math.ceil((notAfter - now) / 86400000);
  }
  if (files.caCrt) {
    const ca = blocks(files.caCrt, ['CERTIFICATE']);
    if (!ca || ca.length !== 1) throw new PemError('caCrt', 'ingest.err.ca');
    let c: crypto.X509Certificate;
    try { c = new crypto.X509Certificate(ca[0]); } catch { throw new PemError('caCrt', 'ingest.err.ca'); }
    if (!c.ca) throw new PemError('caCrt', 'ingest.err.notCa');
  }
  if (files.caCrl) {
    const crl = blocks(files.caCrl, ['X509 CRL']);
    if (!crl || crl.length !== 1) throw new PemError('caCrl', 'ingest.err.crl');
  }
  return { files, serverNotAfter, serverDaysLeft };
}

/** a new proxy token: 32 random bytes as hex (64 characters) */
export const newIngestToken = () => crypto.randomBytes(32).toString('hex');
