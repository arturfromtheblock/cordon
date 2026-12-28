// Severity word from a CVSS 3.x vector (base score, FIRST specification 7.1), for entries without a word of their own.
// Other versions (2, 4) give null: the caller then says "unknown". Pure – test/vulns.test.ts.
const W: Record<string, Record<string, number>> = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 }, AC: { L: 0.77, H: 0.44 }, UI: { N: 0.85, R: 0.62 },
  C: { H: 0.56, L: 0.22, N: 0 }, I: { H: 0.56, L: 0.22, N: 0 }, A: { H: 0.56, L: 0.22, N: 0 },
};
const PR = { U: { N: 0.85, L: 0.62, H: 0.27 }, C: { N: 0.85, L: 0.68, H: 0.5 } } as const;

/** the base score 0–10, or null when the vector is not a complete CVSS 3.x one */
export function cvss3Score(vector: unknown): number | null {
  if (typeof vector !== 'string' || vector.length > 200 || !/^CVSS:3\.[01]\//.test(vector)) return null;
  const m = new Map(vector.split('/').slice(1).map((p) => p.split(':') as [string, string]));
  const w = (k: string) => { const t = W[k], v = m.get(k) ?? ''; return Object.hasOwn(t, v) ? t[v] : null; };
  const scope = m.get('S');
  if (scope !== 'U' && scope !== 'C') return null;
  const prv = m.get('PR');
  if (prv !== 'N' && prv !== 'L' && prv !== 'H') return null;
  const [av, ac, ui, c, i, a] = ['AV', 'AC', 'UI', 'C', 'I', 'A'].map(w);
  if (av === null || ac === null || ui === null || c === null || i === null || a === null) return null;
  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  const impact = scope === 'U' ? 6.42 * iss : 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15;
  if (impact <= 0) return 0;
  const sum = Math.min(10, (impact + 8.22 * av * ac * PR[scope][prv] * ui) * (scope === 'C' ? 1.08 : 1));
  const n = Math.round(sum * 100000); // rounding up to one decimal without floating point noise
  return n % 10000 === 0 ? n / 100000 : (Math.floor(n / 10000) + 1) / 10;
}
