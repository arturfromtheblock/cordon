// Confirmation texts of the operating modes – shared by the Control page and the quick actions on phones.
import type { T, TKey } from './i18n/index.ts';

/** dictionary keys of the confirmation texts; translate with t(MODE_CONFIRM_KEY[mode]) */
export const MODE_CONFIRM_KEY = {
  normal: 'mode.confirm.normal',
  lockdown: 'mode.confirm.lockdown',
  maintenance: 'mode.confirm.maintenance',
  off: 'mode.confirm.off',
} as const satisfies Record<string, TKey>;

/** the confirmation text of a mode in the person's language */
export const modeConfirm = (t: T['t'], mode: keyof typeof MODE_CONFIRM_KEY) => t(MODE_CONFIRM_KEY[mode]);
