// Minimal BIP-173 / BIP-350 check for Bitcoin mainnet SegWit addresses (bc1…). Used by a test so that a typo in the
// donation address can never ship – the checksum catches any single wrong character.

const CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];

function polymod(values: number[]): number {
  let chk = 1;
  for (const v of values) {
    const top = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) if ((top >>> i) & 1) chk ^= GEN[i];
  }
  return chk >>> 0;
}

function expandHrp(hrp: string): number[] {
  const out: number[] = [];
  for (const c of hrp) out.push(c.charCodeAt(0) >> 5);
  out.push(0);
  for (const c of hrp) out.push(c.charCodeAt(0) & 31);
  return out;
}

/** true for a valid mainnet SegWit address: v0 with bech32 (20 or 32 byte program), v1–16 with bech32m */
export function isBitcoinSegwitAddress(addr: string): boolean {
  if (addr.length < 14 || addr.length > 90 || addr !== addr.toLowerCase()) return false;
  const pos = addr.lastIndexOf('1');
  if (pos < 1 || addr.slice(0, pos) !== 'bc' || addr.length - pos - 1 < 7) return false;
  const data: number[] = [];
  for (const c of addr.slice(pos + 1)) {
    const v = CHARSET.indexOf(c);
    if (v < 0) return false;
    data.push(v);
  }
  const version = data[0];
  if (version > 16) return false;
  const constant = polymod([...expandHrp('bc'), ...data]);
  if (constant !== (version === 0 ? 1 : 0x2bc830a3)) return false;
  // 5-bit groups → bytes (no padding beyond 4 zero bits)
  let acc = 0, bits = 0;
  const prog: number[] = [];
  for (const v of data.slice(1, -6)) {
    acc = (acc << 5) | v; bits += 5;
    while (bits >= 8) { bits -= 8; prog.push((acc >> bits) & 0xff); }
  }
  if (bits >= 5 || ((acc << (8 - bits)) & 0xff) !== 0) return false;
  if (prog.length < 2 || prog.length > 40) return false;
  return version !== 0 || prog.length === 20 || prog.length === 32;
}
