// Pages and API paths of the apps (routes.mjs). Run: node --test 'monitor/control/test/*.test.mjs'
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { MAX_ROUTES, noRoutes, readRoutes, routesOf } from '../routes.mjs';
import { softwareReport } from '../software.mjs';

function tar(name, content, type = '0') {
  const data = Buffer.from(content);
  const h = Buffer.alloc(512);
  h.write(name, 0, 100, 'latin1');
  h.write(`${data.length.toString(8).padStart(11, '0')}\0`, 124);
  h.write('        ', 148); h.write(type, 156);
  h.write(`${[...h].reduce((a, b) => a + b, 0).toString(8).padStart(6, '0')}\0 `, 148);
  return Buffer.concat([h, data, Buffer.alloc((512 - (data.length % 512)) % 512 + 1024)]);
}
const ID = 'a'.repeat(64);
const box = (id = ID, name = 'app') => ({ Id: id, Name: `/${name}`, Config: { WorkingDir: '/srv' }, State: { Running: true }, NetworkSettings: { Networks: { cordon: {} } } });
const docker = (files, list = []) => async (_m, url) => {
  if (url === '/containers/json') return list;
  const file = new URL(url, 'http://x').searchParams.get('path');
  if (!file) return list.find((c) => url.includes(c.Id)) ?? { ...box(), NetworkSettings: { Networks: { cordon: {} } } };
  if (!(file in files)) throw Object.assign(new Error('x'), { status: 404 });
  return files[file];
};
const manifest = tar('app-path-routes-manifest.json', JSON.stringify({ '/api/x/route': '/api/x', '/_not-found/page': '/_not-found', '/c/[slug]/page': '/c/[slug]' }));

test('routesOf: pages, API paths, own redirects and rewrites; error pages, internal and strange entries left out', () => {
  assert.deepEqual(routesOf({
    app: { a: '/api/x', b: '/_not-found', c: '/500', d: '/bad path', e: 7, f: 'no-slash', g: `/${'x'.repeat(400)}`, h: '/<b>' },
    pages: { '/_app': '', '/old': '' },
    routes: { redirects: [{ source: '/:path+/', internal: true }, { source: '/go/:path*' }], rewrites: { beforeFiles: [{ source: '/rw' }], afterFiles: [], fallback: [null] } },
  }), { routes: ['/api/x', '/go/:path*', '/old', '/rw'], partial: false });
  assert.deepEqual(routesOf({ app: [], pages: null, routes: { redirects: 'x', rewrites: 7 } }).routes, []);
  const many = Object.fromEntries(Array.from({ length: MAX_ROUTES + 5 }, (_, i) => [i, `/r${i}`]));
  assert.deepEqual([routesOf({ app: many }).routes.length, routesOf({ app: many }).partial], [MAX_ROUTES, true]);
});

test('readRoutes: the list of a Next.js build; an app without one, a link and broken JSON are "unknown", never "no routes"', async () => {
  const f = '/srv/.next/app-path-routes-manifest.json';
  assert.deepEqual(await readRoutes(docker({ [f]: manifest }), box()), { container: 'app', status: 'ok', reason: null, routes: ['/api/x', '/c/[slug]'], partial: false });
  assert.deepEqual(await readRoutes(docker({}), box()), noRoutes('no_list', 'app'));
  assert.equal((await readRoutes(docker({ [f]: tar('app-path-routes-manifest.json', '', '2') }), box())).reason, 'unreadable');
  assert.equal((await readRoutes(docker({ [f]: tar('app-path-routes-manifest.json', '{') }), box())).reason, 'unreadable');
  assert.equal((await readRoutes(docker({ [f]: tar('app-path-routes-manifest.json', '{}') }), box())).reason, 'unreadable');
  assert.equal((await readRoutes(async () => { throw new Error('x'); }, box())).reason, 'docker');
});

test('report: one entry per target with its sites, an unknown target named, no entry for the dashboard', async () => {
  const r = await softwareReport({ docker: docker({ '/srv/.next/app-path-routes-manifest.json': manifest }, [box()]), nginx: ID, self: null, read: readRoutes, none: noRoutes,
    sites: [{ id: 'main', upstream: 'app:3000' }, { id: 'two', upstream: 'app:3000' }, { id: 'x', upstream: 'gone:80' }] });
  assert.deepEqual(r.apps.map((a) => [a.sites, a.status, a.reason, a.routes.length]), [[['main', 'two'], 'ok', null, 2], [['x'], 'unknown', 'not_found', 0]]);
});
