import { test } from 'node:test';
import assert from 'node:assert/strict';
import { duplicateIndexes } from '../lib/list-dupes.ts';

test('duplicates: later repeats only, trimmed and case-insensitive, empty rows ignored', () => {
  assert.deepEqual([...duplicateIndexes(['203.0.113.7', ' 203.0.113.7 ', '', '', 'a.example', 'A.example'])], [1, 5]);
  assert.equal(duplicateIndexes(['/a', '/b']).size, 0);
});
