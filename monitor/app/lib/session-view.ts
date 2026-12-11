// The own-session list as the client shows it: the "signed in … · active …" line is formatted on the server (relative
// times computed in the browser differ from the server's at a minute boundary – hydration error #418).
import type { T } from './i18n/index.ts';
import type { PersonSession } from './users-admin.ts';

export interface OwnSession { id: string; agent: string | null; current: boolean; line: string }

export function ownSessionView(list: (PersonSession & { current: boolean })[], { t, f }: T): OwnSession[] {
  return list.map((s) => ({
    id: s.id,
    agent: s.agent,
    current: s.current,
    line: t('sessions.line', {
      ip: s.ip ?? t('sessions.unknownIp'),
      created: f.ago(s.created_at),
      seen: s.last_seen ? f.ago(s.last_seen) : t('sessions.unknown'),
    }),
  }));
}
