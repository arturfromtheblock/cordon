// Storage of the per-user appearance (settings table, key appearance:<user id>)
import { setSetting, setting } from './db';
import { appearanceKey as key, DEFAULT_APPEARANCE, parseAppearance, serializeAppearance, type Appearance } from './appearance';
export function readAppearance(userId: number | null | undefined): Appearance {
  return userId ? parseAppearance(setting(key(userId))) : { ...DEFAULT_APPEARANCE };
}
export function saveAppearance(userId: number, a: Appearance) {
  setSetting(key(userId), serializeAppearance(a));
}
