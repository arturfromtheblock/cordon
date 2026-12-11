import { apiUser, stillAllowed } from '@/lib/auth';
import { isLocale } from '@/lib/i18n';
import { getT, saveLocale } from '@/lib/i18n/server';

/** Language of the signed-in user – no password needed, it only changes the own view */
export async function POST(req: Request) {
  const u = await apiUser({ need: null, allowMustChange: true });
  if (u instanceof Response) return u;
  const body = await req.json().catch(() => null);
  const again = await stillAllowed(u, { need: null, allowMustChange: true, demoOk: true });
  if (again instanceof Response) return again;
  const locale = body && typeof body === 'object' ? (body as { locale?: unknown }).locale : undefined;
  if (!isLocale(locale)) {
    const { t } = await getT();
    return Response.json({ error: t('language.unknown') }, { status: 400 });
  }
  saveLocale(again.id, locale);
  return Response.json({ ok: true, locale });
}
