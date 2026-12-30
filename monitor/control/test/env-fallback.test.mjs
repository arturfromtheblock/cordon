// The env fallback site (nginx/templates-fallback/site-env.conf.template, rendered by the nginx entrypoint from
// DOMAIN/UPSTREAM) must stay the same server block as renderSite() gives for the equivalent site – otherwise a stack
// without the dashboard would behave differently from one whose site was saved in the dashboard.
// Run: node --test 'monitor/control/test/*.test.mjs'
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dataBodies, renderSite } from '../sites.mjs';

const FALLBACK = readFileSync(new URL('../../../nginx/templates-fallback/site-env.conf.template', import.meta.url), 'utf8');
const ENTRYPOINT = readFileSync(new URL('../../../nginx/entrypoint/90-cordon.sh', import.meta.url), 'utf8');
const TEMPLATE = readFileSync(new URL('../../../nginx/templates/conf.d/default.conf.template', import.meta.url), 'utf8');
/** what 90-cordon.sh does: envsubst with DOMAIN and UPSTREAM only */
function envRender({ domain, upstream }) {
  return FALLBACK.replaceAll('${DOMAIN}', domain).replaceAll('${UPSTREAM}', upstream);
}

/** tiny nginx config parser: [{ d: 'directive args', b?: [children] }], comments dropped, quotes kept */
function parse(src) {
  let i = 0;
  const tokens = [];
  while (i < src.length) {
    const c = src[i];
    if (/\s/.test(c)) { i++; continue; }
    if (c === '#') { while (i < src.length && src[i] !== '\n') i++; continue; }
    if (c === '{' || c === '}' || c === ';') { tokens.push(c); i++; continue; }
    let t = '';
    while (i < src.length && !/[\s;{}]/.test(src[i])) {
      if (src[i] === '"' || src[i] === "'") {
        const q = src[i]; t += src[i++];
        while (i < src.length && src[i] !== q) { if (src[i] === '\\') t += src[i++]; t += src[i++]; }
        t += src[i++];
      } else t += src[i++];
    }
    tokens.push(t);
  }
  let p = 0;
  function block() {
    const out = [];
    let words = [];
    while (p < tokens.length) {
      const t = tokens[p++];
      if (t === ';') { out.push({ d: words.join(' ') }); words = []; }
      else if (t === '{') { out.push({ d: words.join(' '), b: block() }); words = []; }
      else if (t === '}') return out;
      else words.push(t);
    }
    return out;
  }
  return block();
}

const site = (domains, upstream) => ({
  id: 'env', enabled: true, domains, upstream, profile: 'nextjs', waf: 'on', maxBodyMB: 25, cert: 'shared',
  authPaths: ['/login', '/api/auth'], hiddenPaths: ['/api/health', '/api/ingest'], special: [], ingest: null,
});

for (const [domain, upstream] of [['app.example.com', 'app:3000'], ['app.example.com www.example.com', '192.0.2.10:8080'], ['app.example.com', 'my_app_1:3000']]) {
  test(`env fallback = renderSite (${domain} → ${upstream})`, () => {
    const fromEnv = parse(envRender({ domain, upstream }));
    const rendered = parse(renderSite(site(domain.split(' '), upstream)));
    // http context first: user-agent rule maps, ban-path maps, the cross-site mark, the decoy maps, the site's two log formats, the
    // login mark (map + log_format) – then the one server block
    assert.deepEqual(fromEnv.map((x) => x.d.split(' ')[0]), ['map', 'map', 'map', 'map', 'map', 'map', 'map', 'map', 'log_format', 'log_format', 'map', 'log_format', 'server']);
    const locs = (list) => list.filter((x) => x.d.startsWith('location')).map((x) => x.d);
    assert.deepEqual(locs(fromEnv[12].b), locs(rendered[12].b));
    assert.deepEqual(fromEnv, rendered);
  });
}

test('env fallback: only ${DOMAIN} and ${UPSTREAM} as placeholders, /api/health and /api/ingest always hidden in any case', () => {
  const vars = new Set([...FALLBACK.matchAll(/\$\{([A-Za-z_][A-Za-z0-9_]*)\}/g)].map((m) => m[1]));
  assert.deepEqual([...vars].sort(), ['DOMAIN', 'UPSTREAM']);
  const hidden = parse(envRender({ domain: 'app.example.com', upstream: 'app:3000' })).find((x) => x.d === 'server').b.filter((x) => x.b && x.b.length === 1 && x.b[0].d === 'return 404');
  const data = dataBodies('/api/health').concat(dataBodies('/api/ingest'));
  assert.deepEqual(hidden.map((x) => x.d), ['location ~* "^/api(;[^/]*)?/health(/|;|$)"', 'location ~* "^/api(;[^/]*)?/ingest(/|;|$)"', `location ~* "^/(${data.join('|')})(/|;|\\.json|$)"`]);
  const re = /^\/api(;[^/]*)?\/ingest(\/|;|$)/i;
  for (const p of ['/api/ingest', '/API/ingest/v1/batches', '/Api/Ingest', '/api/ingest;x', '/api;x/ingest/v1']) assert.ok(re.test(p), p);
});

test('entrypoint renders the fallback the way this test assumes', () => {
  assert.ok(ENTRYPOINT.includes("envsubst '${DOMAIN} ${UPSTREAM}'"), 'explicit envsubst list');
  assert.ok(!ENTRYPOINT.includes('edge:if-ingest'), 'no conditional lines any more');
  assert.ok(ENTRYPOINT.includes('/etc/nginx/conf.d/zz-env-site.conf'));
});

test('http-level template: no application server any more, sites and ingest hosts included, port 80 keeps the host', () => {
  const top = parse(TEMPLATE);
  const servers = top.filter((x) => x.d === 'server');
  assert.equal(servers.length, 2, 'port-80 server and default 443 server only');
  assert.ok(!TEMPLATE.includes('${'), 'no env placeholders left in the http-level template');
  const inc = top.filter((x) => x.d.startsWith('include ')).map((x) => x.d);
  assert.deepEqual(inc.slice(-2), ['include /etc/nginx/control/sites/*.conf', 'include /etc/nginx/ingest/*/ingest.conf']);
  const http80 = servers.find((s) => s.b.some((x) => x.d === 'listen 80 default_server'));
  const root = http80.b.find((x) => x.d === 'location /');
  assert.deepEqual(root.b.map((x) => x.d), ['if ($cordon_block)', 'if ($cordon_geo_ok = 0)', 'return 301 https://$host$request_uri']);
});
