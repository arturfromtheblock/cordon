// Transport of the log forwarding: one connection per batch. Syslog knows no receipt, so a batch over TCP and TLS counts as
// taken only when the receiver has closed the connection cleanly after reading its end; anything else is a failure and the
// batch is sent again. The receiver's certificate is always checked. The name is resolved at every connection and each address
// is checked like the one of a webhook (lib/notify/dest.ts). UDP has no receipt at all: only a closed port is noticed.
import dgram from 'node:dgram';
import net from 'node:net';
import tls from 'node:tls';
import { DestError, blockedNetworks, dnsLookup, resolveAllowed, type Lookup } from './notify/dest.ts';
import { frame, type ForwardConfig, type ForwardError } from './forward.ts';

export type SendResult = { ok: true } | { ok: false; category: ForwardError };
export interface SendOptions {
  lookup?: Lookup; blocked?: () => string[]; timeoutMs?: number;
  /** how long the receiver may take to read what lies in the buffers of the system after the last byte was written */
  closeMs?: number;
  /** time between the last byte and the end of the connection in which an early goodbye of the receiver shows */
  settleMs?: number;
  /** tests only: receivers on this machine */
  allowAll?: boolean;
}
/** no matter how slowly the receiver reads, a batch ends after this time */
const HARD_LIMIT_MS = 120_000;
/** nothing shows whether the receiver is still reading in this phase, so it gets longer than an idle connection */
const CLOSE_MS = 60_000;
const UDP_BURST = 50, UDP_PAUSE_MS = 10, UDP_LISTEN_MS = 250;
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** Node's codes for a certificate that was refused */
const CERT_CODE = /^(ERR_TLS_CERT|CERT_|UNABLE_TO|DEPTH_ZERO|SELF_SIGNED|ERROR_IN_CERT|INVALID_CA|INVALID_PURPOSE|HOSTNAME_MISMATCH|PATH_LENGTH|CRL_)/;

export async function sendLines(c: ForwardConfig, lines: readonly string[], o: SendOptions = {}): Promise<SendResult> {
  const lookup = o.lookup ?? dnsLookup;
  let address: string;
  try {
    address = o.allowAll ? (await lookup(c.host))[0].address : (await resolveAllowed(c.host, lookup, (o.blocked ?? blockedNetworks)()))[0];
  } catch (e) { return { ok: false, category: e instanceof DestError ? e.reason : 'unresolved' }; }
  return c.transport === 'udp' ? sendUdp(address, c.port, lines) : sendStream(c, address, Buffer.concat(lines.map(frame)), o);
}

function sendStream(c: ForwardConfig, address: string, data: Buffer, { timeoutMs = 10_000, closeMs = CLOSE_MS, settleMs }: SendOptions): Promise<SendResult> {
  return new Promise((resolve) => {
    const secure = c.transport === 'tls';
    const started = Date.now();
    let phase: 'connect' | 'write' | 'closing' = 'connect', done = false;
    const finish = (r: SendResult) => {
      if (done) return;
      done = true;
      clearTimeout(hard);
      socket.destroy();
      resolve(r);
    };
    const fail = (category: ForwardError) => finish({ ok: false, category });
    const ready = () => {
      phase = 'write';
      const settle = settleMs ?? Math.min(2000, Math.max(100, 2 * (Date.now() - started)));
      socket.write(data, (e) => {
        if (e || done) return;   // reported by 'error'
        socket.setTimeout(settle + closeMs);
        setTimeout(() => { if (!done) { phase = 'closing'; socket.setTimeout(closeMs); socket.end(); } }, settle);
      });
    };
    const socket: net.Socket = secure
      ? tls.connect({ host: address, port: c.port, ...(net.isIP(c.host) ? {} : { servername: c.host }), minVersion: 'TLSv1.2', rejectUnauthorized: true,
        checkServerIdentity: (_h, cert) => tls.checkServerIdentity(c.host, cert), ...(c.ca ? { ca: c.ca } : {}) })
      : net.connect({ host: address, port: c.port });
    const hard = setTimeout(() => fail('timeout'), HARD_LIMIT_MS);
    socket.setTimeout(timeoutMs, () => fail(phase === 'closing' ? 'unconfirmed' : 'timeout'));
    socket.once(secure ? 'secureConnect' : 'connect', ready);
    socket.on('error', (e: NodeJS.ErrnoException) => {
      const code = e.code ?? '';
      if (secure && phase === 'connect' && CERT_CODE.test(code)) fail('certificate');
      else if (secure && (/^ERR_SSL|^EPROTO|^ERR_TLS/.test(code))) fail('tls');
      else fail('connection');
    });
    // the receiver said goodbye: fine after our own end, otherwise it did not take everything
    socket.on('end', () => { if (phase !== 'closing') fail('connection'); });
    socket.on('close', () => { if (phase === 'closing') finish({ ok: true }); else fail('connection'); });
    socket.resume();   // whatever it answers is of no interest, but its end is seen only when read
  });
}

async function sendUdp(address: string, port: number, lines: readonly string[]): Promise<SendResult> {
  const s = dgram.createSocket(net.isIPv6(address) ? 'udp6' : 'udp4');
  let broken = false;
  s.on('error', () => { broken = true; });
  try {
    await new Promise<void>((resolve, reject) => { s.once('error', reject); s.connect(port, address, () => { s.removeListener('error', reject); resolve(); }); });
    for (let i = 0; i < lines.length && !broken; i++) {
      await new Promise<void>((r) => s.send(Buffer.from(lines[i], 'utf8'), (e) => { if (e) broken = true; r(); }));
      // no flow control in UDP: small bursts, or the receiver drops what it cannot read in time
      if (i % UDP_BURST === UDP_BURST - 1) await sleep(UDP_PAUSE_MS);
    }
    await sleep(UDP_LISTEN_MS);   // "port unreachable" comes back a moment later
  } catch { broken = true; }
  try { s.close(); } catch { /* already closed */ }
  return broken ? { ok: false, category: 'connection' } : { ok: true };
}
