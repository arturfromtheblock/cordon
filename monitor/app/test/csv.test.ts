// CSV export (Requests › Export): quoting, separator per language, formula injection defused, times, file names.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { BOM, csvCell, csvFileName, csvLine, csvTime, sepFor } from '../lib/csv.ts';

test('separator per language', () => {
  assert.equal(sepFor('de'), ';');
  assert.equal(sepFor('en'), ',');
  assert.equal(BOM, '﻿');
});

test('cells: quoting only when needed, RFC 4180 doubled quotes, CRLF lines', () => {
  assert.equal(csvCell('GET', ','), 'GET');
  assert.equal(csvCell(null, ','), '');
  assert.equal(csvCell(undefined, ';'), '');
  assert.equal(csvCell(444, ';'), '444');
  assert.equal(csvCell(NaN, ';'), '');
  assert.equal(csvCell('/a,b', ','), '"/a,b"');
  assert.equal(csvCell('/a,b', ';'), '/a,b', 'a comma needs no quotes with ";"');
  assert.equal(csvCell('/a;b', ';'), '"/a;b"');
  assert.equal(csvCell('Mozilla "x"', ','), '"Mozilla ""x"""');
  assert.equal(csvCell('line\nbreak', ','), '"line\nbreak"');
  assert.equal(csvLine(['a', 1, null, 'b;c'], ';'), 'a;1;;"b;c"\r\n');
});

test('formula injection: text starting with = + - @ tab or CR gets an apostrophe', () => {
  for (const evil of ['=HYPERLINK("http://x","y")', '+1+1', '-2+3', '@SUM(A1)', '\t=1', '\r=1']) {
    const c = csvCell(evil, ',');
    assert.ok(c.startsWith("'") || c.startsWith('"\''), `${JSON.stringify(evil)} → ${c}`);
  }
  assert.equal(csvCell('=1;2', ';'), `"'=1;2"`);
  assert.equal(csvCell('/x=1', ','), '/x=1', 'an = inside is harmless');
  assert.equal(csvCell(-5, ','), '-5', 'own numbers stay numbers');
});

test('time in the given zone, readable by spreadsheets; file name only safe characters', () => {
  const ms = Date.UTC(2026, 11, 17, 8, 52, 32);
  assert.equal(csvTime(ms, 'UTC'), '2026-12-17 08:52:32');
  assert.equal(csvTime(ms, 'Europe/Berlin'), '2026-12-17 09:52:32');
  assert.equal(csvTime(Date.UTC(2026, 6, 1, 22, 0, 0), 'Europe/Berlin'), '2026-07-02 00:00:00', 'summer time, midnight as 00');
  assert.equal(csvFileName('cordon-requests', ms, 'UTC'), 'cordon-requests-2026-12-17-08-52-32.csv');
});

test('formula injection behind the other separator is defused too', () => {
  assert.equal(csvCell("/x;=cmd|'/c calc'!A1", ','), "/x;'=cmd|'/c calc'!A1");
  assert.equal(csvCell('/x?a=1, @b', ';'), "/x?a=1, '@b");
  assert.equal(csvCell('Mozilla/5.0 (X11; Linux)', ','), 'Mozilla/5.0 (X11; Linux)');
});
