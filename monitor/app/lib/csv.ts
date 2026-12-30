// CSV for exports (v1.1.0, Requests › Export): RFC 4180 quoting, a separator per language (German spreadsheets expect
// ";" because "," is their decimal mark) and protection against formula injection – request paths, host names and
// user agents come from strangers, and a cell starting with = + - @ (or a tab / carriage return before one) would run
// as a formula when the file is opened in a spreadsheet. Such cells get a leading apostrophe (OWASP "CSV injection").
// Pure – tested in test/csv.test.ts.

export type Sep = ',' | ';';

/** the separator for a dashboard language: German ";" (decimal comma), otherwise "," */
export const sepFor = (locale: string): Sep => (locale === 'de' ? ';' : ',');

/** UTF-8 byte order mark: spreadsheets read the file as UTF-8 only with it */
export const BOM = '﻿';

const FORMULA = /^[=+\-@\t\r]/;
/** the same behind a separator: a program that splits at the other one (";" or ",") would start a new cell there */
const INNER = /([;,\t]\s*)(?=[=+\-@])/g;

/** one cell: null/undefined → empty; text that could start a formula is defused; quoted when it holds the separator,
 *  a quote or a line break. Numbers are written as they are (a negative number stays a number). */
export function csvCell(v: string | number | null | undefined, sep: Sep): string {
  if (v === null || v === undefined) return '';
  if (typeof v === 'number') return Number.isFinite(v) ? String(v) : '';
  let s = v.replace(INNER, "$1'");
  if (FORMULA.test(s)) s = `'${s}`;
  return s.includes(sep) || /["\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

/** one line with CRLF, as RFC 4180 and spreadsheets expect */
export function csvLine(cells: readonly (string | number | null | undefined)[], sep: Sep): string {
  return `${cells.map((c) => csvCell(c, sep)).join(sep)}\r\n`;
}

/** "YYYY-MM-DD HH:MM:SS" in the given time zone – a form every spreadsheet reads as a date */
export function csvTime(ms: number, timeZone: string): string {
  const p = Object.fromEntries(new Intl.DateTimeFormat('en-GB', {
    timeZone, year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23',
  }).formatToParts(new Date(ms)).map((x) => [x.type, x.value]));
  return `${p.year}-${p.month}-${p.day} ${p.hour}:${p.minute}:${p.second}`;
}

/** file name for a download: prefix + local date and time, only [a-z0-9-] */
export function csvFileName(prefix: string, ms: number, timeZone: string): string {
  return `${prefix}-${csvTime(ms, timeZone).replace(/[: ]/g, '-')}.csv`.toLowerCase().replace(/[^a-z0-9.-]/g, '-');
}
