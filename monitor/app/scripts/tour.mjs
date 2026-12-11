// A short tour of the dashboard for the README: node scripts/tour.mjs [--url http://127.0.0.1:3000] [--out folder]
//
// Records the demo (invented data, see scripts/demo.mjs) with Playwright and writes docs/screenshots/tour.webp, the
// animated picture at the top of the README. Without --url it starts `npm run demo` itself on DEMO_PORT (default 3311)
// and stops it at the end. Not part of the build and not a dependency of the app; it needs Playwright with Chromium
// like scripts/screenshots.mjs, ffmpeg on the PATH and, for a clean result, Python 3 with Pillow (see toWebp). Without
// ffmpeg the recording stays as tour.webm.
//
// 1280 × 800, about 45 seconds: a title card with the logo, the three map views (gear on the map), a long range,
// requests, firewall, bans, one address, sites, and an end card.
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';

const APP = path.resolve(import.meta.dirname, '..');
const arg = (k) => { const i = process.argv.indexOf(k); return i > 0 ? process.argv[i + 1] : undefined; };
const OUT = arg('--out') ? path.resolve(arg('--out')) : path.resolve(APP, '..', '..', 'docs', 'screenshots');
const SIZE = { width: 1280, height: 800 };

async function loadPlaywright() {
  try { return await import('playwright'); } catch { /* not installed here – try the global one */ }
  const root = spawnSync(process.platform === 'win32' ? 'npm.cmd' : 'npm', ['root', '-g'], { encoding: 'utf8' }).stdout?.trim();
  try { return createRequire(path.join(root, 'noop.js'))('playwright'); } catch {
    console.error('Playwright is missing: npm i --no-save playwright && npx playwright install chromium');
    process.exit(1);
  }
}

async function up(url, ms) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    try { if ((await fetch(`${url}/login`)).ok) return true; } catch { /* not yet */ }
    await new Promise((r) => setTimeout(r, 500));
  }
  return false;
}

let demo = null;
let URL = arg('--url');
if (!URL) {
  const port = process.env.DEMO_PORT || '3311';
  URL = `http://127.0.0.1:${port}`;
  console.log(`[tour] starting the demo on ${URL} …`);
  demo = spawn(process.execPath, [path.join(APP, 'scripts', 'demo.mjs')], { cwd: APP, env: { ...process.env, DEMO_PORT: port }, stdio: ['ignore', 'inherit', 'inherit'] });
  if (!(await up(URL, 15 * 60000))) { demo.kill(); console.error('[tour] the demo did not start'); process.exit(1); }
}

const { chromium } = await loadPlaywright();
fs.mkdirSync(OUT, { recursive: true });
const browser = await chromium.launch();
const options = { viewport: SIZE, deviceScaleFactor: 1, locale: 'en-GB', timezoneId: 'Europe/Berlin', colorScheme: 'light' };

// webm → animated WebP, 10 frames per second, 1000 px wide. Preferred: ffmpeg cuts the frames, Pillow encodes them with a
// key frame every second – libwebp's frame differences otherwise leave faint ghosts of the previous page on white
// areas for a long time. Without Python/Pillow, ffmpeg encodes directly (smaller, but with those ghosts).
const PILLOW = `import sys, glob
from PIL import Image
f = sorted(glob.glob(sys.argv[1] + "/*.png"))
fr = [Image.open(x).convert("RGB") for x in f]
fr[0].save(sys.argv[2], save_all=True, append_images=fr[1:], duration=100, loop=0, quality=60, method=4, kmin=9, kmax=10, allow_mixed=False)`;
function toWebp(webm, webp, skip = 0) {
  const from = ['-ss', skip.toFixed(2)];
  const tmp = fs.mkdtempSync(path.join(OUT, '.tour-frames-'));
  try {
    const cut = spawnSync('ffmpeg', ['-y', '-v', 'error', ...from, '-i', webm, '-vf', 'fps=10,scale=1000:-1:flags=lanczos', path.join(tmp, '%05d.png')]);
    if (cut.status === 0 && spawnSync('python3', ['-I', '-c', PILLOW, tmp, webp]).status === 0) return 'Pillow';
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
  const made = spawnSync('ffmpeg', ['-y', '-v', 'error', ...from, '-i', webm, '-vf', 'fps=10,scale=1000:-1:flags=lanczos', '-c:v', 'libwebp_anim',
    '-lossless', '0', '-q:v', '60', '-compression_level', '6', '-loop', '0', webp]);
  return made.status === 0 ? 'ffmpeg' : null;
}

async function signIn(page, appearance) {
  await page.goto(`${URL}/login`);
  await page.fill('input[type=email], input[name=email]', 'demo@example.com');
  await page.fill('input[type=password]', process.env.DEMO_PASSWORD || 'cordon-demo');
  await Promise.all([page.waitForURL((u) => !u.pathname.startsWith('/login')), page.click('button[type=submit]')]);
  const ok = await page.evaluate(async (a) => {
    const post = (p, b) => fetch(p, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(b) }).then((r) => r.ok);
    return (await post('/api/me/locale', { locale: 'en' })) && (await post('/api/me/appearance', a));
  }, appearance);
  if (!ok) throw new Error('locale or appearance refused');
}
const START = { mode: 'light', nav: 'hubs', map: 'flat', refresh: 2, anim: 'pulse' };

// title and end card in the dashboard's look (ink on paper, Inter from the app itself); the mark is components/Logo.tsx
const MARK = '<svg width="112" height="112" viewBox="0 0 48 48" aria-hidden="true"><rect x="1" y="1" width="46" height="46" rx="8" fill="#262626"/>'
  + '<g transform="translate(9.75 9.75) scale(0.594)"><g class="ring"><circle cx="24" cy="24" r="16" fill="none" stroke="#fff" stroke-width="5"'
  + ' stroke-linecap="round" stroke-dasharray="14.1 6.0" transform="rotate(-80 24 24)"/></g><circle cx="24" cy="24" r="6" fill="#fff"/></g></svg>';
const card = (title, line, css = []) => `<!doctype html><html><head>${css.map((h) => `<link rel="stylesheet" href="${h}">`).join('')}<style>
  html,body{margin:0;height:100%;background:#fff !important;color:#262626;font-family:Inter,system-ui,-apple-system,sans-serif}
  .c{height:100%;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:22px;animation:in .9s ease-out both}
  .c h1{margin:0 !important;font-size:64px !important;font-weight:600 !important;letter-spacing:-.02em;color:#262626 !important}
  .c p{margin:0;font-size:22px;color:#6b6b6b}
  /* the cordon turns slowly – it also keeps the recorder writing frames while the card stands */
  .ring{transform-origin:24px 24px;animation:turn 9s linear infinite}
  @keyframes in{from{opacity:0;transform:translateY(8px)}to{opacity:1;transform:none}}
  @keyframes turn{to{transform:rotate(360deg)}}
</style></head><body><div class="c">${MARK}<h1>${title}</h1><p>${line}</p></div></body></html>`;

try {
  // sign in outside the recording and keep the session, so the film starts on the overview
  const prep = await browser.newContext(options);
  await signIn(await prep.newPage(), START);
  const storageState = await prep.storageState();
  await prep.close();

  const ctx = await browser.newContext({ ...options, storageState, recordVideo: { dir: OUT, size: SIZE } });
  // headless recordings have no pointer: draw one that follows the mouse
  await ctx.addInitScript(() => {
    const add = () => {
      const dot = document.createElement('div');
      dot.style.cssText = 'position:fixed;left:0;top:0;width:18px;height:18px;margin:-9px 0 0 -9px;border-radius:50%;background:rgba(255,255,255,.85);'
        + 'box-shadow:0 0 0 2px rgba(0,0,0,.45);pointer-events:none;z-index:2147483647;transition:transform .12s;transform:translate(-40px,-40px)';
      document.documentElement.appendChild(dot);
      let x = -40, y = -40;
      const put = (s) => { dot.style.transform = `translate(${x}px,${y}px) scale(${s})`; };
      addEventListener('mousemove', (e) => { x = e.clientX; y = e.clientY; put(1); }, true);
      addEventListener('mousedown', () => put(0.6), true);
      addEventListener('mouseup', () => put(1), true);
    };
    if (document.documentElement) add(); else addEventListener('DOMContentLoaded', add);
  });
  const page = await ctx.newPage();
  const t0 = Date.now(); // the recording starts with the page; the login page and the card's fade-in are cut off later
  const wait = (ms) => page.waitForTimeout(ms);
  /** moves the pointer to the element like a hand would, then clicks */
  const click = async (locator, rest = 1400) => {
    const el = locator.first();
    await el.scrollIntoViewIfNeeded();
    const b = await el.boundingBox();
    if (!b) throw new Error(`not on the page: ${locator}`);
    await page.mouse.move(b.x + b.width / 2, b.y + b.height / 2, { steps: 22 });
    await wait(180);
    await page.mouse.down(); await wait(90); await page.mouse.up();
    await page.waitForLoadState('networkidle').catch(() => {});
    await wait(rest);
  };
  const tab = (href) => page.locator(`nav a[href="${href}"], a[href="${href}"]`);
  const mapView = (name) => page.getByRole('button', { name, exact: true });

  await page.goto(`${URL}/login`); // same origin as the app: the card loads its style sheets, so Inter is there
  const css = await page.evaluate(() => [...document.querySelectorAll('link[rel=stylesheet]')].map((l) => l.href));
  await page.setContent(card('Cordon', 'A hardened entry point for self-hosted web apps', css));
  await page.evaluate(() => document.fonts.ready);
  await wait(1000);
  const skip = (Date.now() - t0) / 1000;
  await wait(2800);
  await page.goto(`${URL}/`);
  await page.waitForLoadState('networkidle').catch(() => {});
  await page.mouse.move(640, 190);
  await wait(3200);
  const gear = page.getByRole('button', { name: 'Map settings', exact: true });
  await click(gear, 600);
  await click(mapView('Globe'), 4200);
  await click(mapView('Radar'), 3600);
  await click(mapView('Flat'), 600);
  await click(gear, 900);
  await click(page.getByRole('link', { name: '30 days', exact: true }), 2200);
  await click(tab('/requests'), 2400);
  await click(tab('/firewall'), 2400);
  await click(tab('/bans'), 2000);
  await click(page.locator('main a[href^="/ip/"]'), 3000);
  await page.mouse.wheel(0, 500); await wait(1800);
  await page.mouse.wheel(0, -500); await wait(400);
  await click(tab('/sites'), 2600);
  await click(tab('/'), 2600);
  await page.setContent(card('Cordon', 'github.com/arturfromtheblock/cordon', css));
  await wait(3000);

  const video = page.video();
  await ctx.close();
  const file = path.join(OUT, 'tour.webm');
  fs.rmSync(file, { force: true });
  fs.renameSync(await video.path(), file);
  const webp = path.join(OUT, 'tour.webp');
  const made = toWebp(file, webp, skip);
  if (made) { if (!process.argv.includes('--keep-webm')) fs.rmSync(file, { force: true }); console.log(`tour.webp ${Math.round(fs.statSync(webp).size / 1024)} KB (${made})`); }
  else console.log(`tour.webm ${Math.round(fs.statSync(file).size / 1024)} KB (ffmpeg with libwebp is missing, not converted)`);
  // leave the shared demo account as it was
  const end = await browser.newContext(options);
  await signIn(await end.newPage(), START);
  await end.close();
} finally {
  await browser.close();
  demo?.kill('SIGTERM');
}
