// Deutsche Texte des Blocks "hooks" – Webhook-Pfade für jeden Absender, neue Absender, abgelehnte Zustellungen. Gleiche Regeln wie de.ts.
import type { enHooks } from './hooks.en.ts';

export const deHooks: Record<keyof typeof enHooks, string> = {
  'sites.hookOpen': 'Zustellungen von jeder Adresse annehmen',
  'sites.hookOpenHelp': 'Länderfilter, Threat-Listen und automatische Sperren gelten für Zustellungen an diesen Pfad nicht. So geht nichts verloren, wenn der Anbieter seine Adresse wechselt. Von Hand gesperrte Adressen, Lockdown, Wartung und Ratenlimit gelten weiter. Nur einschalten, wenn die Anwendung den Schlüssel des Absenders prüft.',
  'wizard.hookOpen': 'jede Adresse',

  'notify.hookNewSender.raised.subject': 'Neuer Webhook-Absender: {site}',
  'notify.hookNewSender.raised.text': '{site} hat Webhook-Zustellungen angenommen, deren Absender dort in den letzten 90 Tagen nicht vorkam:\n{list}\n{known}\nOft hat der Anbieter seine Adresse gewechselt. Ein Allowlist-Eintrag für die alte hilft dann nicht mehr. Gehört eine Adresse nicht zum Anbieter, kennt jemand anderes den Schlüssel: beim Anbieter und in der Anwendung erneuern.',
  'notify.hookNewSender.line': '{ip} ({country}), Pfad {path}, {time}',
  'notify.hookNewSender.noCountry': 'Land unbekannt',
  'notify.hookNewSender.more': '… und {n} weitere',
  'notify.hookNewSender.known': 'Bisher bekannt: {list}',
  'notify.hookNewSender.none': 'In den letzten 90 Tagen gab es keinen anderen Absender.',
  'nset.ev.hookNewSender': 'Neuer Webhook-Absender',
  'nset.evText.hookNewSender': 'Die Anwendung hat auf einem Webhook-Pfad eine Zustellung von einer Adresse angenommen, die dort 90 Tage lang nicht vorkam.',
  'nset.thr.hookSender': 'höchstens stündlich je Site, nach 7 Tagen Lernzeit je Pfad',

  'notify.hookRefused.raised.subject': 'Webhook-Zustellung abgelehnt: {site}',
  'notify.hookRefused.raised.text': 'Cordon hat Webhook-Zustellungen an {site} abgelehnt: {n}. Häufigster Grund: {why} Pfad: {path}, letzte Adresse: {ip}, letzter Zeitpunkt: {time}.',
  'notify.hookRefused.why.ban': 'Die Adresse ist gesperrt. „Zustellungen von jeder Adresse annehmen“ am Webhook-Pfad der Site lässt automatisch gesperrte Adressen durch, von Hand gesperrte nicht.',
  'notify.hookRefused.why.threat': 'Die Adresse steht auf einer Threat-Liste. „Zustellungen von jeder Adresse annehmen“ am Webhook-Pfad der Site lässt sie durch.',
  'notify.hookRefused.why.country': 'Das Land der Adresse ist nicht erlaubt. „Zustellungen von jeder Adresse annehmen“ am Webhook-Pfad der Site lässt sie durch.',
  'notify.hookRefused.why.lockdown': 'Der Lockdown ist eingeschaltet.',
  'notify.hookRefused.why.agent': 'Eine User-Agent-Regel sperrt den Absender.',
  'notify.hookRefused.why.size': 'Die Zustellung ist größer als die Grenze des Pfads (Max. MB).',
  'notify.hookRefused.why.maintenance': 'Der Wartungsmodus ist eingeschaltet. Viele Absender versuchen es später erneut.',
  'notify.hookRefused.why.limit': 'Zu viele Zustellungen auf einmal. Viele Absender versuchen es später erneut.',
  'notify.hookRefused.why.other': 'Eine andere Regel der Site, z. B. „Nur aus dem lokalen Netz“.',
  'nset.ev.hookRefused': 'Webhook-Zustellung abgelehnt',
  'nset.evText.hookRefused': 'Cordon selbst hat eine Zustellung auf einem Webhook-Pfad abgelehnt, z. B. wegen einer Sperre, des Länderfilters oder des Ratenlimits.',
  'nset.thr.hookRefused': 'sofort, höchstens stündlich je Site',
};
