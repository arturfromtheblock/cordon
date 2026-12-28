// Small copy of the dashboard's database for the backup: people, roles, passkeys, settings, threat lists, action log –
// without the request statistics (they come from the logs and can be hundreds of megabytes). backup.sh pipes this file
// into the running monitor:  docker exec -i cordon-monitor node --input-type=module - < monitor/db-export.mjs > copy.db
// The copy goes to standard output; the last line on standard error is "ok <sha256> <bytes>", so the receiver can tell a
// complete copy from one that was cut off. The database itself is only read.
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

// Tables whose rows stay out (the empty tables are in the copy). A new table is backed up unless it is named here.
const EMPTY = new Set([
  'requests', 'requests_hourly', 'requests_hourly_state', 'waf', 'waf_watch', 'f2b_events', 'nginx_errors', 'site_signins', 'offsets', // from the logs
  'sessions', 'login_failures', 'webauthn_challenges', // everyone signs in again
]);

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cordon-export-'));
try {
  const file = path.join(dir, 'copy.db');
  // foreign keys off: a row may be copied before the table it points to exists (users → roles); checked at the end
  const d = new DatabaseSync(path.join(process.env.DATA_DIR || '/data', 'monitor.db'), { enableForeignKeyConstraints: false });
  d.exec('PRAGMA busy_timeout = 10000');
  d.prepare('ATTACH ? AS copy').run(file);
  d.exec('PRAGMA copy.journal_mode = OFF; BEGIN');
  const name = (s) => `"${s.replaceAll('"', '""')}"`;
  const items = d.prepare("SELECT type, name, sql FROM main.sqlite_master WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%' ORDER BY rowid").all();
  for (const type of ['table', 'index', 'view', 'trigger']) {
    for (const i of items.filter((x) => x.type === type)) {
      // SQLite stores every definition as "CREATE [UNIQUE] TYPE name …"
      const sql = i.sql.replace(/^CREATE\s+(UNIQUE\s+)?(TABLE|INDEX|VIEW|TRIGGER)\s+/i, (m) => `${m}copy.`);
      if (sql === i.sql) throw new Error(`unexpected definition of ${i.name}`);
      d.exec(sql);
      if (type === 'table' && !EMPTY.has(i.name)) d.exec(`INSERT INTO copy.${name(i.name)} SELECT * FROM main.${name(i.name)}`);
    }
  }
  d.exec(`COMMIT; PRAGMA copy.user_version = ${Number(d.prepare('PRAGMA main.user_version').get().user_version)}; DETACH copy`);
  d.close();
  const c = new DatabaseSync(file, { readOnly: true });
  const check = c.prepare('PRAGMA integrity_check').get().integrity_check;
  const loose = c.prepare('PRAGMA foreign_key_check').all().length;
  c.close();
  if (check !== 'ok' || loose) throw new Error(`the copy is damaged: ${loose ? 'rows without their counterpart' : check}`);
  const data = fs.readFileSync(file);
  await new Promise((done, failed) => process.stdout.write(data, (e) => (e ? failed(e) : done())));
  console.error(`ok ${createHash('sha256').update(data).digest('hex')} ${data.length}`);
} finally {
  fs.rmSync(dir, { recursive: true, force: true });
}
