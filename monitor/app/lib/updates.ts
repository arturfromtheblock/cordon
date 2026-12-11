// Updates from the dashboard (Control › Updates): what the agent reports and which version is newer. The agent runs
// deploy.sh on the host (monitor/control/updates.mjs); here only the checks and the view. Pure – test/updates.test.ts.

export const TAG_RE = /^v\d{1,3}\.\d{1,3}\.\d{1,3}$/;
/** base images the daily check looks at (deploy.sh --check); "Update images" brings them in */
export const IMAGE_NAMES = ['nginx', 'fail2ban', 'acme', 'node'] as const;
export type ImageName = (typeof IMAGE_NAMES)[number];

/** the images with a newer version in the registry than the running stack uses */
export function newImages(s: UpdateStatus | null | undefined): ImageName[] {
  const im = s?.versions?.images ?? null;
  return im ? IMAGE_NAMES.filter((n) => im[n] === 'new') : [];
}

export interface UpdateJob { kind: 'check' | 'install' | 'pull'; target: string | null; by: string | null; startedAt: string }
export interface UpdateStatus {
  running: boolean;
  job: UpdateJob | null;
  last: (UpdateJob & { finishedAt: string; exitCode: number | null; ok: boolean }) | null;
  /** checkedAt: last successful check; failedAt: the last check failed (the list is the older one) */
  versions: { current: string | null; tags: string[]; images?: Partial<Record<ImageName, 'new' | 'current' | 'error'>> | null; checkedAt: string | null; failedAt?: string | null } | null;
  log: string;
}

/** "v0.8.0", "v0.8.0-3-gabc", "0.8.0-demo" → [0, 8, 0]; anything else → null */
export function parseVersion(v: string | null | undefined): [number, number, number] | null {
  const m = typeof v === 'string' ? v.match(/^v?(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:$|[-+])/) : null;
  return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : null;
}

function cmp(a: [number, number, number], b: [number, number, number]): number {
  return a[0] - b[0] || a[1] - b[1] || a[2] - b[2];
}

/** the newest tag that is newer than the running version, or null (unknown running version → null) */
export function newerVersion(running: string | null | undefined, tags: readonly string[]): string | null {
  const cur = parseVersion(running);
  if (!cur) return null;
  let best: [number, number, number] | null = null, bestTag: string | null = null;
  for (const t of tags) {
    if (!TAG_RE.test(t)) continue;
    const v = parseVersion(t)!;
    if (cmp(v, cur) > 0 && (!best || cmp(v, best) > 0)) { best = v; bestTag = t; }
  }
  return bestTag;
}

/** the tags in a stable order, newest first */
export function sortTags(tags: readonly string[]): string[] {
  return tags.filter((t) => TAG_RE.test(t)).sort((a, b) => cmp(parseVersion(b)!, parseVersion(a)!));
}

/** the step deploy.sh is at: its last "== …" heading (the log comes cleaned of colour codes), at most 120 characters */
export function currentStep(log: string | null | undefined): string | null {
  let step: string | null = null;
  for (const line of String(log ?? '').split('\n')) {
    const m = line.match(/^== (.*\S)\s*$/);
    if (m) step = m[1];
  }
  return step ? step.slice(0, 120) : null;
}
