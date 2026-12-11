// Generates lib/donate-qr.json (QR code of the donation address as one SVG path) – committed, so the monitor needs
// no QR library at runtime and makes no network request. Run after changing DONATE_BTC in lib/donate.ts:
//   node scripts/build-donate-qr.mjs
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import QRCode from 'qrcode';

const root = fileURLToPath(new URL('..', import.meta.url));

export function qrPath(text) {
  // upper-case "BITCOIN:" + address would allow alphanumeric mode; keep the lower-case BIP-21 form wallets expect
  const qr = QRCode.create(text, { errorCorrectionLevel: 'M' });
  const size = qr.modules.size;
  let d = '';
  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      if (!qr.modules.get(y, x)) continue;
      let w = 1;
      while (x + w < size && qr.modules.get(y, x + w)) w++;
      d += `M${x} ${y}h${w}v1h-${w}z`;
      x += w - 1;
    }
  }
  return { text, size, path: d };
}

export function donateAddress() {
  const src = readFileSync(`${root}/lib/donate.ts`, 'utf8');
  const m = src.match(/DONATE_BTC = '([a-z0-9]+)'/);
  if (!m) throw new Error('DONATE_BTC not found in lib/donate.ts');
  return m[1];
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const out = qrPath(`bitcoin:${donateAddress()}`);
  writeFileSync(`${root}/lib/donate-qr.json`, JSON.stringify(out) + '\n');
  console.log(`lib/donate-qr.json: ${out.size}×${out.size} modules for ${out.text}`);
}
