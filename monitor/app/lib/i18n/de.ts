// German texts. Every key of en.ts is required (a missing one fails the typecheck); placeholders stay the same.
import type { TKey } from './en.ts';

import { deA } from './parts/a.de.ts';
import { deB } from './parts/b.de.ts';
import { deC } from './parts/c.de.ts';
import { deSites } from './parts/sites.de.ts';
import { deDemo } from './parts/demo.de.ts';
import { deNotify } from './parts/notify.de.ts';
import { deUa } from './parts/ua.de.ts';
import { deBp } from './parts/bp.de.ts';
import { deSiteInfo } from './parts/siteinfo.de.ts';
import { deFailover } from './parts/failover.de.ts';
import { deBackup } from './parts/backup.de.ts';
import { deTransfer } from './parts/transfer.de.ts';
import { deWaf } from './parts/waf.de.ts';
import { deVulns } from './parts/vulns.de.ts';
import { deDetect } from './parts/detect.de.ts';
import { deProtect } from './parts/protect.de.ts';
import { deFront } from './parts/front.de.ts';
import { deLogin } from './parts/login.de.ts';
import { deForward } from './parts/forward.de.ts';
import { deHooks } from './parts/hooks.de.ts';
import { deNets } from './parts/nets.de.ts';
import { deDns } from './parts/dns.de.ts';
import { deAppLogin } from './parts/applogin.de.ts';
import { deReport } from './parts/report.de.ts';
import { deSetup } from './parts/setup.de.ts';
import { deAccess } from './parts/access.de.ts';

const core = {
  'fmt.justNow': 'gerade eben',
  'fmt.minAgo': 'vor {n} Min.',
  'fmt.hAgo': 'vor {n} Std.',
  'fmt.dayAgo': 'vor 1 Tag',
  'fmt.daysAgo': 'vor {n} Tagen',
  'fmt.expired': 'abgelaufen',
  'fmt.inMin': 'in {n} Min.',
  'fmt.inH': 'in {n} Std.',
  'fmt.minLeft': 'noch {n} Min.',
  'fmt.hLeft': 'noch {n} Std.',
  'fmt.dayLeft': 'noch 1 Tag',
  'fmt.daysLeft': 'noch {n} Tage',
  'fmt.neverExpires': 'läuft nie ab',
  'fmt.durDays': '{d} Tage {h} Std.',
  'fmt.durDay': '1 Tag {h} Std.',
  'fmt.durHours': '{h} Std. {m} Min.',
  'fmt.durMin': '{m} Min.',

  'country.unknown': 'unbekannt',
  'country.lan': 'eigenes Netz',

  'nav.overview': 'Übersicht',
  'nav.requests': 'Anfragen',
  'nav.countries': 'Länder',
  'nav.errors': 'Fehler',
  'nav.firewall': 'Firewall',
  'nav.bans': 'Sperren',
  'nav.threatLists': 'Threat-Listen',
  'nav.allowlist': 'Allowlist',
  'nav.control': 'Steuerung',
  'nav.settings': 'Einstellungen',
  'nav.hubTraffic': 'Verkehr',
  'nav.hubDefense': 'Abwehr',
  'nav.sections': 'Bereiche',

  'mode.normal': 'Normal',
  'mode.lockdown': 'Lockdown',
  'mode.maintenance': 'Wartung',
  'mode.off': 'Aus',

  'layout.initialTitle': 'Eigenes Passwort festlegen',
  'layout.initialNote': 'Die Anmeldung lief mit dem Startpasswort. Bis ein eigenes Passwort gesetzt ist, bleibt alles verborgen.',
  'layout.svcUnknown': 'unbekannt',
  'layout.svcStopped': 'gestoppt',
  'layout.svcUnhealthy': 'gestört',
  'layout.svcRunning': 'läuft',
  'layout.agentDown': 'Agent nicht erreichbar',
  'layout.agentDownTitle': 'Control-Agent nicht erreichbar',
  'layout.allRunning': 'Alle Dienste laufen',
  'layout.oneDown': '{names} {state}',
  'layout.manyDown': '{names} laufen nicht',
  'layout.sumAgentDown': 'Agent nicht erreichbar',
  'layout.sumDown': '{count} laufen nicht',
  'layout.sumAllRunning': 'alle laufen',
  'layout.modeReason': 'Grund: {reason}',
  'layout.lockdown': 'Lockdown',
  'layout.signOut': 'Abmelden ({email})',
  'layout.signOutTitle': '{email} – abmelden',
  'layout.userMenu': 'Kontomenü ({email})',
  'layout.signedInAs': 'Angemeldet als',
  'layout.profile': 'Profil',
  'layout.signOutShort': 'Abmelden',

  'sessions.line': '{ip} · angemeldet {created} · aktiv {seen}',
  'sessions.unknownIp': 'unbekannte Adresse',
  'sessions.unknown': 'unbekannt',

  'settings.title': 'Einstellungen',
  'settings.leadAdmin': 'Eigenes Konto, wer sich anmelden darf und mit welcher Rolle, welche Länder durchkommen und was gespeichert wird.',
  'settings.lead': 'Eigenes Konto, welche Länder durchkommen und was gespeichert wird.',
  'settings.sectionsLabel': 'Bereiche der Einstellungen',
  'settings.tab.account': 'Eigenes Konto',
  'settings.tab.people': 'Personen',
  'settings.tab.roles': 'Rollen',
  'settings.tab.invitations': 'Einladungen',
  'settings.tab.countries': 'Länder',
  'settings.tab.data': 'Gespeicherte Daten',
  'settings.lead.account': '{email} · {role}',
  'settings.lead.noRole': 'keine Rolle',
  'settings.lead.people': 'Alle, die sich anmelden können. Jede Änderung hier fragt nach dem Passwort.',
  'settings.lead.roles': 'Was jede Rolle ändern darf. Alle dürfen jede Seite lesen.',
  'settings.lead.invitations': 'Wie Einladungs- und Zurücksetzen-Links verschickt werden.',
  'settings.lead.countries': 'Welche Länder am Proxy durchkommen.',
  'settings.lead.data': 'Was der Monitor speichert und wie lange.',

  'language.title': 'Sprache',
  'language.saved': 'Für dieses Konto gespeichert',
  'language.label': 'Sprache des Dashboards',
  'language.en': 'English',
  'language.de': 'Deutsch',
  'language.foot': 'Gilt für alle Seiten und für die Meldungen des Dashboards.',
  'language.failed': 'Die Sprache ließ sich nicht speichern.',
  'language.unknown': 'Unbekannte Sprache',
};

export const de: Record<TKey, string> = { ...core, ...deA, ...deB, ...deC, ...deSites, ...deDemo, ...deNotify, ...deUa, ...deBp, ...deSiteInfo, ...deFailover, ...deBackup, ...deTransfer, ...deWaf, ...deVulns, ...deDetect, ...deProtect, ...deFront, ...deLogin, ...deForward, ...deHooks, ...deNets, ...deDns, ...deSetup, ...deAccess, ...deAppLogin, ...deReport };
