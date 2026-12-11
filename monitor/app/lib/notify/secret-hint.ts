// The hint of a write-only secret field in Settings › Notifications (pure, no imports: the client component uses it).
// The server drops a stored secret when the destination of its channel changes and no new secret is sent
// (lib/notify/config.ts saveConfig); the form says so as soon as one of those fields is edited.

export interface DestinationDraft { url: string; headerName: string; topic: string }
export interface DestinationSaved { webhook?: { url: string; headerName: string | null }; ntfy?: { url: string; topic: string } }

/** true when the edited destination differs from the saved one: webhook url or header name, ntfy url or topic */
export function destinationMoved(d: DestinationDraft, saved: DestinationSaved | null): boolean {
  if (saved?.webhook) return d.url.trim() !== saved.webhook.url || (d.headerName.trim() || null) !== saved.webhook.headerName;
  if (saved?.ntfy) return d.url.trim() !== saved.ntfy.url || d.topic.trim() !== saved.ntfy.topic;
  return false;
}

/** which hint the field shows: nothing stored, stored (kept when left empty), removed (Remove pressed), or to be entered again
 *  (destination edited: the stored secret is dropped when saved without a new one) */
export function secretHint(stored: boolean, dropSecret: boolean, moved: boolean): 'none' | 'stored' | 'gone' | 'reenter' {
  if (!stored) return 'none';
  if (dropSecret) return 'gone';
  return moved ? 'reenter' : 'stored';
}
