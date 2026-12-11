import { run } from './db';
export function audit(actor: string, action: string, target: string | null, reason: string | null, ok: boolean, detail?: string | null) {
  run('INSERT INTO audit(ts, actor, action, target, reason, ok, detail) VALUES (?,?,?,?,?,?,?)',
    Date.now(), actor, action, target, reason, ok ? 1 : 0, detail ? detail.slice(0, 4000) : null);
}
