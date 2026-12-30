// Deutsche Texte des Blocks "login" – Anmeldung aus neuem Land, v1.2.0. Gleiche Regeln wie de.ts.
import type { enLogin } from './login.en.ts';

export const deLogin: Record<keyof typeof enLogin, string> = {
  'err.login.invalid': 'Ungültige Einstellung für Anmeldungen aus neuen Ländern',
  'login.locale': 'de',
  'login.dashboard': 'Cordon-Dashboard',
  'login.countryTitle': 'Anmeldung aus neuem Land',
  'login.countryLead': 'Cordon merkt sich je Site, aus welchen Ländern erfolgreiche Anmeldungen kamen, und meldet ein Land, das dort 90 Tage lang nicht dabei war. Das gilt für Sites mit Anmeldepfaden und für das Dashboard selbst. Cordon sieht, dass eine Anmeldung geklappt hat, aber nicht, wer es war.',
  'login.enabled': 'Anmeldungen aus neuen Ländern melden',
  'login.enabledHelp': 'Aus: Länder werden weder verglichen noch gespeichert.',
  'login.stateOn': 'an',
  'login.stateOff': 'aus',
  'login.known': 'In den letzten 90 Tagen gesehen',
  'login.none': 'Noch keine erfolgreiche Anmeldung gesehen.',
  'login.ownOnly': 'nur aus dem eigenen Netz',
  'login.learning': 'lernt bis {when}',
  'login.noChannel': 'Kein aktiver Kanal verschickt das Ereignis „Anmeldung aus neuem Land“. Es lässt sich oben im Kanal einschalten.',
  'login.saveTitle': 'Einstellung für neue Länder speichern?',
  'login.saveOn': 'Länder, die bereits im Anfragenprotokoll stehen, gelten als bekannt. Eine Site ohne frühere Anmeldungen lernt 7 Tage lang nur.',
  'login.saveOff': 'Anmeldungen aus neuen Ländern fallen dann nicht mehr auf.',

  'notify.loginNewCountry.raised.subject': 'Anmeldung aus neuem Land: {site}',
  'notify.loginNewCountry.raised.text': 'Bei {site} gab es eine erfolgreiche Anmeldung. Land: {country}, Adresse: {ip}, Zeit: {time}. In den letzten 90 Tagen kam dort keine Anmeldung aus diesem Land. Falls niemand sie erwartet hat: Passwort des Kontos ändern und dessen Sitzungen beenden.',
  'notify.loginNewCountry.many.subject': 'Anmeldungen aus {n} neuen Ländern: {site}',
  'notify.loginNewCountry.many.text': 'Bei {site} gab es erfolgreiche Anmeldungen aus {n} Ländern, aus denen dort in den letzten 90 Tagen keine kam:\n{list}\nFalls niemand sie erwartet hat: Passwörter der Konten ändern und deren Sitzungen beenden.',
  'notify.loginNewCountry.flood.text': 'Bei {site} gab es in kurzer Zeit Anmeldungen aus {total} Ländern, aus denen dort in den letzten 90 Tagen keine kam. Oft heißt das, dass die Anwendung auch fehlgeschlagene Anmeldungen mit Status 200 beantwortet: Dann sind es Versuche, keine erfolgreichen Anmeldungen. Was zutrifft, zeigt das Anmeldeprotokoll der Anwendung. Neu seit der letzten Nachricht:\n{list}\nWeitere neue Länder dieser Site werden gesammelt und frühestens in einer Stunde gemeldet.',
  'notify.loginNewCountry.line': '{country}, Adresse {ip}, {time}',
  'notify.loginNewCountry.more': '… und {n} weitere: {list}',
  'login.countries': '{n} Länder',
  'nset.ev.loginNewCountry': 'Anmeldung aus neuem Land',
  'nset.evText.loginNewCountry': 'Eine erfolgreiche Anmeldung an einer Site oder am Dashboard aus einem Land, das dort 90 Tage lang nicht dabei war.',
  'nset.thr.newCountry': 'sofort, nach 7 Tagen Lernzeit je Site',
};
