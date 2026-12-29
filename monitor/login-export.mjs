// Copy of the sign-in service's database (passkeys, record of sign-ins) for the backup. backup.sh pipes this file into a
// short-lived container that runs as the service's own user and sees nothing but data/login/state. Same answer as
// db-export.mjs: the copy on standard output, "ok <sha256> <bytes>" as the last line on standard error.
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import { DatabaseSync } from 'node:sqlite';

const db = `${process.env.STATE_DIR || '/state'}/db.sqlite3`, copy = `${process.env.TMP_DIR || '/tmp'}/copy.sqlite3`;
if (!fs.lstatSync(db).isFile()) throw new Error('the database is not a regular file');
const d = new DatabaseSync(db);
d.exec('PRAGMA busy_timeout = 10000');
d.prepare('VACUUM INTO ?').run(copy);
d.close();
const out = fs.readFileSync(copy);
fs.rmSync(copy);
process.stdout.write(out, () => { process.stderr.write(`ok ${createHash('sha256').update(out).digest('hex')} ${out.length}\n`); });
