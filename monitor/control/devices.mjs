// Device certificates for the dashboard's own address (Settings › Access): an authority of its own that signs nothing else,
// one certificate per device, and the list of those that count. nginx asks for one before anything else answers
// (site-dashboard.mjs); taking a device off the list closes it at once, without a revocation list that could go stale.
//
// Files: agent/devices.json (list), agent/devices-ca.key and .crt (root only, never leaves the agent's folder),
// control/dashboard-devices-ca.crt (public part, read by nginx). The key of a device and its password exist only in the answer
// to the one call that made them. openssl gets fixed arguments, never a shell; a name typed by a person reaches it reduced to
// letters, digits and " ._-".
import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import { promises as fs } from 'node:fs';
import path from 'node:path';
import { DEVICE_CA_FILE, DEVICE_SERIAL_RE } from './site-dashboard.mjs';

export const MAX_DEVICES = 20;
export const DEVICE_NAME_MAX = 60;
export const DEVICE_DAYS = 730;
const CA_DAYS = 3650;
const BAD_CHARS = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u;
const fail = (status, message, field) => Object.assign(new Error(message), { status, public: true, ...(field ? { field } : {}) });

/** the name as typed (shown in the dashboard) → checked copy */
export function deviceName(v) {
  const n = typeof v === 'string' ? v.trim() : '';
  if (!n || n.length > DEVICE_NAME_MAX || BAD_CHARS.test(n)) throw fail(400, `Name: 1–${DEVICE_NAME_MAX} characters`, 'name');
  return n;
}
/** the name inside the certificate: what a browser shows when it asks which one to use */
export const certName = (name) => `Cordon ${name.normalize('NFKD').replace(/[^A-Za-z0-9 ._-]/g, '').replace(/ +/g, ' ').trim() || 'device'}`.slice(0, 60).trim();
/** 128 random bits; the first digit is 4–7, so the number is positive and nginx writes all 32 digits */
export function newSerial() {
  const b = crypto.randomBytes(16);
  b[0] = (b[0] & 0x3f) | 0x40;
  return b.toString('hex').toUpperCase();
}
/** easy to type on a phone: no characters that look alike; 20 of 30 = 98 bits */
export function newPassword() {
  const abc = 'abcdefghjkmnpqrstuvwxyz2345679';
  const c = Array.from({ length: 20 }, () => abc[crypto.randomInt(abc.length)]).join('');
  return c.match(/.{5}/g).join('-');
}

/** stored list; an entry that cannot be read is dropped – a device less, never one more */
export function parseDevices(raw) {
  let j = null;
  try { j = JSON.parse(raw); } catch { return []; }
  const list = Array.isArray(j?.devices) ? j.devices : [];
  return list.filter((d) => d && typeof d === 'object' && typeof d.serial === 'string' && DEVICE_SERIAL_RE.test(d.serial) && typeof d.name === 'string'
    && typeof d.created === 'string' && typeof d.notAfter === 'string').slice(0, MAX_DEVICES)
    .map((d) => ({ serial: d.serial, name: d.name.slice(0, DEVICE_NAME_MAX), created: d.created, notAfter: d.notAfter, by: typeof d.by === 'string' ? d.by.slice(0, 200) : null }));
}

const CONF = [
  '[req]', 'distinguished_name = dn', 'prompt = no', 'string_mask = utf8only', '[dn]', 'CN = Cordon device certificates',
  '[ca]', 'basicConstraints = critical,CA:TRUE,pathlen:0', 'keyUsage = critical,keyCertSign', 'subjectKeyIdentifier = hash',
  '[device]', 'basicConstraints = critical,CA:FALSE', 'keyUsage = critical,digitalSignature', 'extendedKeyUsage = clientAuth',
  'subjectKeyIdentifier = hash', 'authorityKeyIdentifier = keyid', '',
].join('\n');

export function createDevices({ dir, controlDir, readRegular, writeAtomic, openssl = 'openssl' }) {
  const LIST = path.join(dir, 'devices.json'), CA_KEY = path.join(dir, 'devices-ca.key'), CA_CRT = path.join(dir, 'devices-ca.crt');
  const CA_PUBLIC = path.join(controlDir, DEVICE_CA_FILE);
  const run = (args) => new Promise((done, failed) => execFile(openssl, args, { timeout: 15000, maxBuffer: 65536, env: { PATH: process.env.PATH, OPENSSL_CONF: '/dev/null' } },
    (e) => (e ? failed(fail(500, 'The certificate could not be created')) : done())));
  const read = async () => { const raw = await readRegular(LIST); return raw === null ? [] : parseDevices(raw); };
  const write = (devices) => writeAtomic(LIST, JSON.stringify({ version: 1, devices }, null, 2) + '\n', 0o600);
  /** a folder only root can open, gone afterwards whatever happens */
  async function inTemp(fn) {
    for (const n of await fs.readdir(dir)) if (n.startsWith('.devices-')) await fs.rm(path.join(dir, n), { recursive: true, force: true });
    const tmp = await fs.mkdtemp(path.join(dir, '.devices-'));
    try {
      await fs.writeFile(path.join(tmp, 'c.cnf'), CONF, { mode: 0o600 });
      return await fn((n) => path.join(tmp, n));
    } finally { await fs.rm(tmp, { recursive: true, force: true }); }
  }
  /** does this pair sign device certificates, today and for as long as a new one lasts? */
  function usable(crt, key) {
    try {
      const x = new crypto.X509Certificate(crt);
      return x.ca && x.checkPrivateKey(crypto.createPrivateKey(key)) && Date.parse(x.validFrom) <= Date.now() && Date.parse(x.validTo) > Date.now() + DEVICE_DAYS * 86400000;
    } catch { return false; }
  }
  async function ensureCa() {
    const [crt, key] = [await readRegular(CA_CRT), await readRegular(CA_KEY)];
    if (crt && key && usable(crt, key)) {
      if ((await readRegular(CA_PUBLIC)) !== crt) await writeAtomic(CA_PUBLIC, crt, 0o644);
      return;
    }
    // a new authority makes every older certificate worthless: only when none counts any more
    if ((await read()).length) throw fail(409, 'The key of the device certificates is missing or no longer valid – remove all devices, then add them again');
    await inTemp(async (f) => {
      await run(['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-sha256', '-days', String(CA_DAYS), '-config', f('c.cnf'), '-extensions', 'ca',
        '-keyout', f('ca.key'), '-out', f('ca.crt')]);
      const pem = await fs.readFile(f('ca.crt'), 'utf8');
      await writeAtomic(CA_KEY, await fs.readFile(f('ca.key'), 'utf8'), 0o600);
      await writeAtomic(CA_CRT, pem, 0o600);
      await writeAtomic(CA_PUBLIC, pem, 0o644);
    });
  }
  return {
    list: read,
    serials: async () => (await read()).map((d) => d.serial),
    /** the certificate of the authority is where nginx looks for it (after a restore the folder may lack it) */
    async publish() {
      const crt = await readRegular(CA_CRT);
      if (crt === null) return false;
      if ((await readRegular(CA_PUBLIC)) !== crt) await writeAtomic(CA_PUBLIC, crt, 0o644);
      return true;
    },
    async add({ name, by = null }) {
      const label = deviceName(name);
      const list = await read();
      if (list.length >= MAX_DEVICES) throw fail(409, `At most ${MAX_DEVICES} devices`);
      if (list.some((d) => d.name.toLowerCase() === label.toLowerCase())) throw fail(409, 'A device with this name exists already', 'name');
      await ensureCa();
      const serial = newSerial(), password = newPassword();
      const p12 = await inTemp(async (f) => {
        await fs.writeFile(f('pw'), password, { mode: 0o600 });
        await run(['req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-sha256', '-config', f('c.cnf'), '-subj', `/CN=${certName(label)}`, '-keyout', f('d.key'), '-out', f('d.csr')]);
        await run(['x509', '-req', '-sha256', '-in', f('d.csr'), '-CA', CA_CRT, '-CAkey', CA_KEY, '-set_serial', `0x${serial}`, '-days', String(DEVICE_DAYS), '-extfile', f('c.cnf'), '-extensions', 'device', '-out', f('d.crt')]);
        // 3DES and SHA-1 only wrap the file on its way to the device: phones and macOS open nothing newer reliably. The
        // password is random, and the file is worthless once its device is off the list
        await run(['pkcs12', '-export', '-inkey', f('d.key'), '-in', f('d.crt'), '-name', certName(label), '-keypbe', 'PBE-SHA1-3DES', '-certpbe', 'PBE-SHA1-3DES', '-macalg', 'sha1',
          '-passout', `file:${f('pw')}`, '-out', f('d.p12')]);
        const x = new crypto.X509Certificate(await fs.readFile(f('d.crt')));
        if (x.serialNumber.toUpperCase() !== serial) throw fail(500, 'The certificate could not be created');
        return { file: await fs.readFile(f('d.p12')), notAfter: new Date(Date.parse(x.validTo)).toISOString() };
      });
      const device = { serial, name: label, created: new Date().toISOString(), notAfter: p12.notAfter, by: typeof by === 'string' && by ? by.slice(0, 200) : null };
      await write([...list, device]);
      return { device, p12: p12.file.toString('base64'), password };
    },
    /** takes a device off the list; the removed entry, or null when there is none */
    async remove(serial) {
      if (typeof serial !== 'string' || !DEVICE_SERIAL_RE.test(serial)) throw fail(400, 'Unknown device');
      const list = await read(), d = list.find((x) => x.serial === serial);
      if (!d) return null;
      await write(list.filter((x) => x !== d));
      return d;
    },
  };
}
