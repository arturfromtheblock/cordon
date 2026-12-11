// Public: the invite link page checks its token and sets the password (see lib/link-pages.ts).
import { linkStep } from '@/lib/link-pages';

export const access = 'public';

export async function POST(req: Request) {
  return linkStep('invite', req);
}
