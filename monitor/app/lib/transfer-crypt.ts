// The complete settings file, with passwords, tokens and keys: always encrypted with a password of its own (scrypt,
// AES-256-GCM). Kind, format, version and date stay readable, so an import can say what the file is and ask for its
// password; they are bound to the content. Nothing here is stored: whoever loses the password has lost the file.
// Tested in test/transfer.test.ts.
import { createCipheriv, createDecipheriv, randomBytes, scrypt } from 'node:crypto';
import { promisify } from 'node:util';
import { gunzip, gzip } from 'node:zlib';
import { checkFile, FILE_FORMAT, FILE_KIND, isObj, type Obj, type SettingsFile } from './transfer.ts';

/** fixed: a file from elsewhere must not choose how much memory the server spends */
const COST = { N: 131072, r: 8, p: 1, maxmem: 256 * 1024 * 1024 };
const CIPHER = 'scrypt-131072-8-1+aes-256-gcm';
const CONTENT_MAX = 8 * 1024 * 1024;

export interface SealedFile { kind: typeof FILE_KIND; format: number; version: string; exported: string; encrypted: { cipher: string; salt: string; iv: string; tag: string; data: string } }

const zip = promisify(gzip), unzip = promisify(gunzip);
const keyOf = (pw: string, salt: Buffer) => new Promise<Buffer>((ok, no) => { scrypt(pw.normalize('NFC'), salt, 32, COST, (e, k) => (e ? no(e) : ok(k))); });
const bound = (f: Obj) => Buffer.from(JSON.stringify([f.kind, f.format, f.version, f.exported]));

export async function sealFile(f: SettingsFile, password: string): Promise<SealedFile> {
  const { kind, format, version, exported, ...content } = f, head = { kind, format, version, exported };
  const salt = randomBytes(16), iv = randomBytes(12), c = createCipheriv('aes-256-gcm', await keyOf(password, salt), iv);
  c.setAAD(bound(head));
  const data = Buffer.concat([c.update(await zip(JSON.stringify(content))), c.final()]);
  const [s, i, t, d] = [salt, iv, c.getAuthTag(), data].map((b) => b.toString('base64'));
  return { ...head, encrypted: { cipher: CIPHER, salt: s, iv: i, tag: t, data: d } };
}

export type OpenProblem = 'notSettings' | 'newer' | 'filePassword';
/** a file as it was chosen, encrypted or not. Only an encrypted one can hold secrets: in a readable one they are ignored */
export async function openFile(raw: unknown, password: unknown): Promise<{ ok: true; file: SettingsFile } | { ok: false; problem: OpenProblem }> {
  if (!isObj(raw) || raw.encrypted === undefined) return checkFile(raw);
  const e = raw.encrypted;
  if (raw.kind !== FILE_KIND || !Number.isInteger(raw.format) || !isObj(e)) return { ok: false, problem: 'notSettings' };
  if ((raw.format as number) > FILE_FORMAT || e.cipher !== CIPHER) return { ok: false, problem: 'newer' };
  const [salt, iv, tag, data] = [e.salt, e.iv, e.tag, e.data].map((v) => Buffer.from(typeof v === 'string' ? v : '', 'base64'));
  if (salt.length !== 16 || iv.length !== 12 || tag.length !== 16 || !data.length) return { ok: false, problem: 'notSettings' };
  if (typeof password !== 'string' || !password || password.length > 200) return { ok: false, problem: 'filePassword' };
  let text: Buffer;
  try {
    const d = createDecipheriv('aes-256-gcm', await keyOf(password, salt), iv);
    d.setAAD(bound(raw)); d.setAuthTag(tag);
    text = Buffer.concat([d.update(data), d.final()]);
  } catch { return { ok: false, problem: 'filePassword' }; }
  try {
    const content = JSON.parse((await unzip(text, { maxOutputLength: CONTENT_MAX })).toString('utf8')) as unknown;
    return isObj(content) ? checkFile({ ...content, kind: raw.kind, format: raw.format, version: raw.version, exported: raw.exported }, true) : { ok: false, problem: 'notSettings' };
  } catch { return { ok: false, problem: 'notSettings' }; }
}
