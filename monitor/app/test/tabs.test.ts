import { test } from 'node:test';
import assert from 'node:assert/strict';
import { pickTab, tabHref } from '../lib/tabs.ts';

test('pickTab takes only a known tab', () => {
  const tabs = ['bans', 'logs', 'rules'] as const;
  assert.equal(pickTab(undefined, tabs), 'bans');
  assert.equal(pickTab('logs', tabs), 'logs');
  assert.equal(pickTab('<script>', tabs), 'bans');
  assert.equal(pickTab('', tabs), 'bans');
});

test('tabHref keeps the listed filters, drops paging and the default tab', () => {
  const sp = { r: '7d', level: 'warn', page: '3', per: '50', type: 'manual' };
  assert.equal(tabHref(sp, 'log', '5xx', ['r', 'level']), '?r=7d&level=warn&tab=log');
  assert.equal(tabHref(sp, '5xx', '5xx', ['r']), '?r=7d');
  assert.equal(tabHref({}, 'bans', 'bans'), '?');
  assert.equal(tabHref({ r: 'a&b=c' }, 'x', 'y', ['r']), '?r=a%26b%3Dc&tab=x');
});
