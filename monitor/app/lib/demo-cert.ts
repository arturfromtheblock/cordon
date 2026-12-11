// A small X.509 certificate for the demo (ECDSA P-256, signed by a throwaway "Demo CA" key), built with node:crypto
// alone – the demo must not need openssl. Only the dashboard reads it (expiry, issuer, subject); nothing verifies the
// signature. Never used outside demo mode.
import crypto from 'node:crypto';

const tlv = (tag: number, body: Buffer): Buffer => {
  const n = body.length;
  const len = n < 0x80 ? Buffer.from([n]) : n < 0x100 ? Buffer.from([0x81, n]) : Buffer.from([0x82, n >> 8, n & 0xff]);
  return Buffer.concat([Buffer.from([tag]), len, body]);
};
const seq = (...parts: Buffer[]) => tlv(0x30, Buffer.concat(parts));
const set = (...parts: Buffer[]) => tlv(0x31, Buffer.concat(parts));
function oid(s: string): Buffer {
  const p = s.split('.').map(Number);
  const out = [p[0] * 40 + p[1]];
  for (const v of p.slice(2)) {
    const b: number[] = [];
    let x = v;
    do { b.unshift(x & 0x7f); x = Math.floor(x / 128); } while (x > 0);
    for (let i = 0; i < b.length - 1; i++) b[i] |= 0x80;
    out.push(...b);
  }
  return tlv(0x06, Buffer.from(out));
}
const utf8 = (s: string) => tlv(0x0c, Buffer.from(s, 'utf8'));
const int = (b: Buffer) => tlv(0x02, b[0] & 0x80 ? Buffer.concat([Buffer.from([0]), b]) : b);
function utcTime(ms: number): Buffer {
  const d = new Date(ms);
  const p = (n: number) => String(n).padStart(2, '0');
  return tlv(0x17, Buffer.from(`${p(d.getUTCFullYear() % 100)}${p(d.getUTCMonth() + 1)}${p(d.getUTCDate())}${p(d.getUTCHours())}${p(d.getUTCMinutes())}${p(d.getUTCSeconds())}Z`));
}
const name = (cn: string, o?: string) => seq(
  ...(o ? [set(seq(oid('2.5.4.10'), utf8(o)))] : []),
  set(seq(oid('2.5.4.3'), utf8(cn))),
);

/** 12 random bytes as a positive serial whose first byte is 0x01–0x7f: never a leading 0x00 (a non-minimal DER integer that
 *  X509Certificate refuses) and never a sign bit that needs a padding byte */
function serial(): Buffer {
  const b = crypto.randomBytes(12);
  b[0] = (b[0] & 0x7f) || 0x01;
  return b;
}

/** PEM certificate for `domains` (first = subject CN), valid from `from` to `to` (ms) */
export function demoCertificate(domains: string[], from: number, to: number): string {
  const ca = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const leaf = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const alg = seq(oid('1.2.840.10045.4.3.2'));
  const san = seq(oid('2.5.29.17'), tlv(0x04, seq(...domains.map((d) => tlv(0x82, Buffer.from(d))))));
  const tbs = seq(
    tlv(0xa0, int(Buffer.from([2]))),
    int(serial()),
    alg,
    name('Demo CA R1', 'Demo CA'),
    seq(utcTime(from), utcTime(to)),
    name(domains[0]),
    leaf.publicKey.export({ type: 'spki', format: 'der' }),
    tlv(0xa3, seq(san)),
  );
  const sig = crypto.sign('sha256', tbs, ca.privateKey);
  const der = seq(tbs, alg, tlv(0x03, Buffer.concat([Buffer.from([0]), sig])));
  const b64 = der.toString('base64').match(/.{1,64}/g)!.join('\n');
  return `-----BEGIN CERTIFICATE-----\n${b64}\n-----END CERTIFICATE-----\n`;
}
