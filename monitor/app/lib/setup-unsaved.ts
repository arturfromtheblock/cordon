// Leaving a step of the setup assistant: which "saved" messages stand for which form. A step can hold several forms, and
// one card two of them (certificate settings and the deSEC token). Structural types, so it is tested without a browser.
interface El<E> { closest(selector: string): E | null; querySelectorAll(selector: string): Iterable<E> }

/** what is saved with one button */
const GROUP = 'form, .sys-group, .card';
/** data-note: a message that something else worked (test e-mail sent) */
const SAVED = '.success:not([data-note])';

/** the "saved" messages of the form the field belongs to */
export function savedMarks<E extends El<E>>(field: E): E[] {
  const group = field.closest(GROUP);
  return group ? [...group.querySelectorAll(SAVED)].filter((m) => m.closest(GROUP) === group) : [];
}
/** the field's form says it is saved, and said so after the last input there (`old` = messages that stood there before) */
export const savedSince = <E extends El<E> & object>(field: E, old: { has(x: E): boolean }): boolean => savedMarks(field).some((m) => !old.has(m));
