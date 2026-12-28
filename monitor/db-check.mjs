// Is the database from a backup intact? restore.sh runs this in a container without network, the database on standard
// input. Prints what is in it; exit code 1 when it is damaged.
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

const file = path.join(process.env.CORDON_TMP || '/tmp', 'check.db');
fs.writeFileSync(file, fs.readFileSync(0));
try {
  const d = new DatabaseSync(file, { readOnly: true });
  if (d.prepare('PRAGMA integrity_check').get().integrity_check !== 'ok') throw new Error('integrity check failed');
  if (d.prepare('PRAGMA foreign_key_check').all().length) throw new Error('rows without their counterpart');
  const n = (t) => d.prepare(`SELECT count(*) AS n FROM ${t}`).get().n;
  if (!n('users')) throw new Error('no people');
  console.log(`${n('users')} people, ${n('passkeys')} passkeys, ${n('roles')} roles`);
} finally {
  fs.rmSync(file, { force: true });
}
