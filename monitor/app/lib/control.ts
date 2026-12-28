// Connection to the control agent (cordon-control) and reading the operating mode
import fs from 'node:fs';
import path from 'node:path';
import { CORDON_CONTROL } from './paths';
import { isDemo } from './demo-flag.ts';
import { demoAgent } from './demo-agent.ts';
import { parseBackup, type BackupStatus } from './backup.ts';
import type { UpdateStatus } from './updates.ts';

const URL_BASE = process.env.CONTROL_URL || 'http://cordon-control:7070';
const TOKEN = process.env.CONTROL_TOKEN || '';

export type Mode = 'normal' | 'lockdown' | 'maintenance' | 'off';
export const MODE_LABEL: Record<Mode, string> = { normal: 'Normal', lockdown: 'Lockdown', maintenance: 'Maintenance', off: 'Off' };

export interface ContainerInfo {
  name: string; exists: boolean; status: string; running: boolean; health: string | null;
  startedAt: string | null; restartCount?: number; cpu: number | null; memory: number | null; error?: string;
}
export interface ModeState { mode: Mode; since: string | null; by: string | null; reason: string | null }

export async function agent<T = unknown>(method: 'GET' | 'POST', p: string, body?: unknown, timeoutMs = 20000): Promise<{ ok: boolean; status: number; data: T & { error?: string } }> {
  // demo mode: the agent is never contacted – reads are simulated, every change is refused
  if (isDemo()) return demoAgent(method, p) as { ok: boolean; status: number; data: T & { error?: string } };
  if (!TOKEN) return { ok: false, status: 503, data: { error: 'CONTROL_TOKEN missing – control is not set up' } as T & { error?: string } };
  try {
    const res = await fetch(`${URL_BASE}${p}`, {
      method,
      headers: { Authorization: `Bearer ${TOKEN}`, ...(body ? { 'Content-Type': 'application/json' } : {}) },
      body: body ? JSON.stringify(body) : undefined,
      signal: AbortSignal.timeout(timeoutMs),
      cache: 'no-store',
    });
    const data = (await res.json().catch(() => ({}))) as T & { error?: string };
    return { ok: res.ok, status: res.status, data };
  } catch (e) {
    return { ok: false, status: 503, data: { error: `control agent not reachable (${(e as Error).message})` } as T & { error?: string } };
  }
}

export interface ServiceStatus { containers: ContainerInfo[]; self: ContainerInfo[]; error: string | null }
type G = { __cordonStatus?: { at: number; value: ServiceStatus } };
const g = globalThis as G;

/** Container state (cached for 5 s; the agent answers at once – its load figures come from a background sample) */
export async function serviceStatus(fresh = false): Promise<ServiceStatus> {
  if (!fresh && g.__cordonStatus && Date.now() - g.__cordonStatus.at < 5000) return g.__cordonStatus.value;
  const r = await agent<{ containers: ContainerInfo[]; self?: ContainerInfo[] }>('GET', '/status', undefined, 15000);
  // self: the dashboard and the agent (an older agent does not send them)
  const value = r.ok ? { containers: r.data.containers, self: r.data.self ?? [], error: null } : { containers: [], self: [], error: r.data.error ?? `error ${r.status}` };
  g.__cordonStatus = { at: Date.now(), value };
  return value;
}

/** Operating mode from the agent's files (state.json) and the nginx file (mode.conf) */
export function readMode(): ModeState {
  let state: Partial<ModeState> = {};
  try { state = JSON.parse(fs.readFileSync(path.join(CORDON_CONTROL, 'state.json'), 'utf8')); } catch {}
  let conf = '';
  try { conf = fs.readFileSync(path.join(CORDON_CONTROL, 'mode.conf'), 'utf8'); } catch {}
  const lines = conf.split('\n').filter((l) => !l.trim().startsWith('#'));
  const fromConf: Mode = lines.some((l) => /\b444;/.test(l)) ? 'lockdown' : lines.some((l) => /\b503;/.test(l)) ? 'maintenance' : 'normal';
  const mode: Mode = state.mode === 'off' ? 'off' : fromConf;
  return { mode, since: state.since ?? null, by: state.by ?? null, reason: state.reason ?? null };
}

type U = { __cordonUpdates?: { at: number; value: UpdateStatus | null } };
const gu = globalThis as U;
/** state of updates (Control › Updates, header hint); cached for a minute unless fresh – null when the agent does not answer */
export async function updateStatus(fresh = false): Promise<UpdateStatus | null> {
  if (!fresh && gu.__cordonUpdates && Date.now() - gu.__cordonUpdates.at < 60000) return gu.__cordonUpdates.value;
  const r = await agent<UpdateStatus>('GET', '/update/status', undefined, 15000);
  const value = r.ok ? r.data : null;
  gu.__cordonUpdates = { at: Date.now(), value };
  return value;
}
/** state of the encrypted backup (Settings › Backup) – null when the agent does not answer or knows no backups yet */
export async function backupStatus(): Promise<BackupStatus | null> {
  const r = await agent('GET', '/backup', undefined, 15000);
  return r.ok ? parseBackup(r.data) : null;
}
/** after an update action: the next look asks the agent again */
export function forgetUpdateStatus() { gu.__cordonUpdates = undefined; }
