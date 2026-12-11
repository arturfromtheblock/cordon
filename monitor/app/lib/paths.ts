// Paths of the mounted edge folders (see the monitor's docker-compose.yml)
// Demo mode (DEMO_MODE=1): every edge folder is the invented one below DATA_DIR/demo-edge (lib/demo.ts writes it).
import path from 'node:path';
import { demoEdgeDir, isDemo } from './demo-flag.ts';

const DEMO = isDemo() ? demoEdgeDir() : null;
const edge = (name: string, env: string | undefined, dflt: string) => (DEMO ? path.join(DEMO, name) : env || dflt);

export const CORDON_LOGS = edge('logs', process.env.CORDON_LOGS, '/cordon/logs');
export const CORDON_F2B = edge('fail2ban', process.env.CORDON_F2B, '/cordon/fail2ban');
export const CORDON_BLOCKLIST = edge('blocklist', process.env.CORDON_BLOCKLIST, '/cordon/blocklist');
export const CORDON_CONTROL = edge('control', process.env.CORDON_CONTROL, '/cordon/control');
export const CORDON_GEO = edge('geo', process.env.CORDON_GEO, '/cordon/geo');
export const CORDON_CERTS = edge('certs', process.env.CORDON_CERTS, '/cordon/certs');
/** own certificates per site (data/sitecerts/<id>/fullchain.pem, read-only) */
export const CORDON_SITECERTS = edge('sitecerts', process.env.CORDON_SITECERTS, '/cordon/sitecerts');

export const FILES = {
  access: path.join(CORDON_LOGS, 'cordon.access.log'),
  error: path.join(CORDON_LOGS, 'cordon.error.log'),
  modsec: path.join(CORDON_LOGS, 'modsec_audit.log'),
  f2b: path.join(CORDON_F2B, 'fail2ban.log'),
  f2bDb: (DEMO ? null : process.env.CORDON_F2B_DB) || path.join(CORDON_F2B, 'db', 'fail2ban.sqlite3'),
};
