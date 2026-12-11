import { apiUser, stillAllowed } from '@/lib/auth';
import { mergeAppearance } from '@/lib/appearance';
import { getT } from '@/lib/i18n/server';
import { readAppearance, saveAppearance } from '@/lib/appearance-store';

/** Appearance (light/dark, glass, animation, layout) of the signed-in user – no password needed, it only changes the own view */
export async function POST(req: Request) {
  const u = await apiUser({ need: null, allowMustChange: true });
  if (u instanceof Response) return u;
  const body = await req.json().catch(() => null);
  const again = await stillAllowed(u, { need: null, allowMustChange: true, demoOk: true });
  if (again instanceof Response) return again;
  const next = mergeAppearance(readAppearance(u.id), body);
  if (!next) return Response.json({ error: (await getT()).t('err.api.appearance') }, { status: 400 });
  saveAppearance(u.id, next);
  return Response.json({ ok: true, ...next });
}
