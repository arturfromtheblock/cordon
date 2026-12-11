// Health check (Docker, deploy.sh) – no sign-in required, only reveals the version and a random id of this server
// process (boot), so the dashboard can tell when a restart it asked for is done
import crypto from 'node:crypto';
import { ingestStatus } from '@/lib/ingest';

const g = globalThis as { __cordonBoot?: string };
const BOOT = (g.__cordonBoot ??= crypto.randomBytes(6).toString('hex'));

export const dynamic = 'force-dynamic';
export const access = 'public';

export function GET() {
  const s = ingestStatus();
  return Response.json({ ok: true, version: process.env.APP_VERSION || 'dev', boot: BOOT, ingest: s.lastRun ? 'running' : 'starting' });
}
