import { apiUser, destroySession } from '@/lib/auth';

export async function POST() {
  const u = await apiUser({ need: null, allowMustChange: true });
  // a session that is already gone (expired, ended by an admin, account disabled) still leaves the cookie behind:
  // clear it on 401 as well; other refusals (wrong origin) keep everything as it is
  if (u instanceof Response) {
    if (u.status === 401) await destroySession();
    return u;
  }
  await destroySession();
  return Response.json({ ok: true });
}
