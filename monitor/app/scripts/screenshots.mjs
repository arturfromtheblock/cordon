// Screenshots for the README: node scripts/screenshots.mjs [--url http://127.0.0.1:3000] [--only name,name] [--out folder]
//
// Takes the pictures in docs/screenshots/ from the demo (invented data, see scripts/demo.mjs). Without --url it starts
// `npm run demo` itself on DEMO_PORT (default 3311) and stops it at the end; with --url it uses a demo that is already
// running. Not part of the build and not a dependency of the app: it needs Playwright with Chromium, either in this
// folder (`npm i --no-save playwright && npx playwright install chromium`) or installed globally. If pngquant is on
// the PATH, the PNGs are compressed (each file should stay at or below 400 KB).
//
// Desktop 1440 × 900 (device scale 1.5), phone 390 × 844 (device scale 2). The overview is shot after the live map has
// drawn a few arcs, so the hero picture shows traffic. The notification and site-health pictures (v0.13.0, names
// notifications-* and sites-health-*) are full-page shots in dark and light for review, header-hint-* shows the top bar
// only; --out puts the files elsewhere.
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';

const APP = path.resolve(import.meta.dirname, '..');
const arg = (k) => { const i = process.argv.indexOf(k); return i > 0 ? process.argv[i + 1] : undefined; };
const OUT = arg('--out') ? path.resolve(arg('--out')) : path.resolve(APP, '..', '..', 'docs', 'screenshots');
const only = arg('--only')?.split(',');
const LIMIT = 400 * 1024;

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
  console.log(`[shots] starting the demo on ${URL} …`);
  demo = spawn(process.execPath, [path.join(APP, 'scripts', 'demo.mjs')], { cwd: APP, env: { ...process.env, DEMO_PORT: port }, stdio: ['ignore', 'inherit', 'inherit'] });
  if (!(await up(URL, 15 * 60000))) { demo.kill(); console.error('[shots] the demo did not start'); process.exit(1); }
}

const { chromium } = await loadPlaywright();
fs.mkdirSync(OUT, { recursive: true });
const browser = await chromium.launch();
const results = [];

/** a signed-in browser context with the person's appearance and language set through the normal API */
async function session({ phone = false, mode = 'dark', locale = 'en', nav = 'hubs', map = 'flat' } = {}) {
  const ctx = await browser.newContext({
    viewport: phone ? { width: 390, height: 844 } : { width: 1440, height: 900 },
    deviceScaleFactor: phone ? 2 : 1.5, isMobile: phone, hasTouch: phone,
    locale: locale === 'de' ? 'de-DE' : 'en-GB', timezoneId: 'Europe/Berlin', colorScheme: mode,
  });
  const page = await ctx.newPage();
  await page.goto(`${URL}/login`);
  await page.fill('input[type=email], input[name=email]', 'demo@example.com');
  await page.fill('input[type=password]', process.env.DEMO_PASSWORD || 'cordon-demo');
  await Promise.all([page.waitForURL((u) => !u.pathname.startsWith('/login')), page.click('button[type=submit]')]);
  const ok = await page.evaluate(async ([l, m, n, v]) => {
    const post = (p, b) => fetch(p, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(b) }).then((r) => r.ok);
    return (await post('/api/me/locale', { locale: l })) && (await post('/api/me/appearance', { mode: m, nav: n, map: v, refresh: 2, anim: 'pulse' }));
  }, [locale, mode, nav, map]);
  if (!ok) throw new Error('locale or appearance refused');
  return { ctx, page };
}

async function settle(page) {
  await page.waitForLoadState('networkidle').catch(() => {});
  await page.mouse.move(0, 0);
  await page.evaluate(() => document.fonts.ready);
  await page.waitForTimeout(700);
}

/** waits until the live map shows at least `n` arcs (the generator adds events every few seconds) */
async function liveMap(page, n = 3) {
  await page.waitForFunction((k) => document.querySelectorAll('.worldmap .arc, .worldmap .pulse').length >= k, n, { timeout: 60000 })
    .catch(() => console.warn('[shots] few live events on the map'));
}

/** pictures of the whole page (review pictures of long settings sections), not only the first screen */
const FULL = /^(notifications|sites-health)-/;
/** pictures of the top bar only (the hint chips in the header) */
const HEADER = /^header-/;

async function save(page, name) {
  const file = path.join(OUT, `${name}.png`);
  // a full-page picture would show the fixed header and the phone tab bar in the middle of the page: put them in place
  if (FULL.test(name)) {
    await page.addStyleTag({ content: 'body { position: relative; min-height: 100vh; } .top-wrap { position: relative !important; } .mbar { position: absolute !important; }' });
    await page.evaluate(() => window.scrollTo(0, 0));
    await page.waitForTimeout(200);
  }
  // header pictures (names header-*): the top bar only
  const clip = HEADER.test(name) ? await page.locator('.top-wrap').boundingBox() : null;
  await page.screenshot({ path: file, fullPage: FULL.test(name), ...(clip ? { clip } : {}) });
  if (spawnSync('pngquant', ['--version']).status === 0) {
    spawnSync('pngquant', ['--quality=65-90', '--speed', '1', '--strip', '--force', '--skip-if-larger', '--output', file, file]);
  }
  const kb = Math.round(fs.statSync(file).size / 1024);
  results.push(`${name}.png ${kb} KB${kb * 1024 > LIMIT ? '  (over 400 KB)' : ''}`);
}

const want = (name) => !only || only.includes(name);

async function shoot(opts, list) {
  if (!list.some(([name]) => want(name))) return;
  const { ctx, page } = await session(opts);
  for (const [name, go] of list) {
    if (!want(name)) continue;
    await go(page);
    await settle(page);
    await save(page, name);
  }
  await ctx.close();
}

const open = (p) => async (page) => { await page.goto(`${URL}${p}`); };
const overview = async (page) => { await page.goto(`${URL}/`); await settle(page); await liveMap(page); };
/** the newest ban's IP page (always a documentation address in the demo) */
const ipPage = async (page) => {
  await page.goto(`${URL}/bans`);
  const href = await page.locator('a[href^="/ip/"]').first().getAttribute('href');
  await page.goto(`${URL}${href}`);
};

try {
  await shoot({}, [
    ['overview-dark', overview],
    ['requests', open('/requests')],
    ['firewall', open('/firewall')],
    ['bans', open('/bans')],
    ['ip', ipPage],
    ['sites', open('/sites')],
    ['settings-system', open('/settings?tab=system')],
  ]);
  await shoot({ mode: 'light' }, [['overview-light', overview]]);
  await shoot({ locale: 'de' }, [['overview-de', overview]]);
  // the other two map views of the overview (v0.15.0)
  await shoot({ map: 'globe' }, [['overview-globe', overview]]);
  await shoot({ map: 'radar' }, [['overview-radar', overview]]);
  await shoot({ phone: true }, [
    ['phone-overview', overview],
    ['phone-defense', open('/firewall')],
    ['phone-sites', open('/sites')],
  ]);
  await shoot({ phone: true, nav: 'action' }, [
    ['phone-quick-action', async (page) => {
      await page.goto(`${URL}/bans`);
      await settle(page);
      await page.click('.fab');
      await page.waitForSelector('.msheet');
    }],
  ]);
  // v0.13.0: Settings › Notifications with the form of one channel open, and the site cards with target health
  const notifications = async (page) => {
    await page.goto(`${URL}/settings?tab=notifications`);
    await settle(page);
    await page.locator('.nch', { hasText: 'Phone' }).getByRole('button', { name: /^(Edit|Bearbeiten)$/ }).click();
    await page.waitForSelector('.nch-edit');
    await page.evaluate(() => window.scrollTo(0, 0));
  };
  for (const mode of ['dark', 'light']) {
    await shoot({ mode }, [[`notifications-1440-${mode}`, notifications], [`sites-health-1440-${mode}`, open('/sites')]]);
    await shoot({ mode, phone: true }, [[`notifications-390-${mode}`, notifications], [`sites-health-390-${mode}`, open('/sites')]]);
  }
  // the hint in the header for admins when a notification delivery failed (the demo has a failing channel)
  await shoot({}, [['header-hint-1440-dark', open('/settings?tab=notifications')]]);
  await shoot({ phone: true }, [['header-hint-390-dark', open('/settings?tab=notifications')]]);
  // leave the shared demo account as it was (dark, English, four hubs, flat map)
  const { ctx } = await session({});
  await ctx.close();
} finally {
  await browser.close();
  demo?.kill('SIGTERM');
}
console.log(results.join('\n'));
