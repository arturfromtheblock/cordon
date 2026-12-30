// English texts – the source dictionary. Keys are flat and dotted: <area>.<thing>. Placeholders are {name};
// de.ts must have every key with the same placeholders (test/i18n.test.ts, and the typecheck for missing keys).
import { enA } from './parts/a.en.ts';
import { enB } from './parts/b.en.ts';
import { enC } from './parts/c.en.ts';
import { enSites } from './parts/sites.en.ts';
import { enDemo } from './parts/demo.en.ts';
import { enNotify } from './parts/notify.en.ts';
import { enUa } from './parts/ua.en.ts';
import { enBp } from './parts/bp.en.ts';
import { enSiteInfo } from './parts/siteinfo.en.ts';
import { enFailover } from './parts/failover.en.ts';
import { enBackup } from './parts/backup.en.ts';
import { enTransfer } from './parts/transfer.en.ts';
import { enWaf } from './parts/waf.en.ts';
import { enVulns } from './parts/vulns.en.ts';
import { enDetect } from './parts/detect.en.ts';
import { enProtect } from './parts/protect.en.ts';
import { enFront } from './parts/front.en.ts';
import { enLogin } from './parts/login.en.ts';
import { enForward } from './parts/forward.en.ts';
import { enHooks } from './parts/hooks.en.ts';
import { enNets } from './parts/nets.en.ts';
import { enDns } from './parts/dns.en.ts';
import { enAppLogin } from './parts/applogin.en.ts';
import { enReport } from './parts/report.en.ts';
import { enSetup } from './parts/setup.en.ts';
import { enAccess } from './parts/access.en.ts';

const core = {
  // formatters (lib/format.ts)
  'fmt.justNow': 'just now',
  'fmt.minAgo': '{n} min ago',
  'fmt.hAgo': '{n} h ago',
  'fmt.dayAgo': '1 day ago',
  'fmt.daysAgo': '{n} days ago',
  'fmt.expired': 'expired',
  'fmt.inMin': 'in {n} min',
  'fmt.inH': 'in {n} h',
  'fmt.minLeft': '{n} min left',
  'fmt.hLeft': '{n} h left',
  'fmt.dayLeft': '1 day left',
  'fmt.daysLeft': '{n} days left',
  'fmt.neverExpires': 'never expires',
  'fmt.durDays': '{d} days {h} h',
  'fmt.durDay': '1 day {h} h',
  'fmt.durHours': '{h} h {m} min',
  'fmt.durMin': '{m} min',

  // country names that are not countries
  'country.unknown': 'unknown',
  'country.lan': 'own network',

  // sections (lib/nav.ts)
  'nav.overview': 'Overview',
  'nav.requests': 'Requests',
  'nav.countries': 'Countries',
  'nav.errors': 'Errors',
  'nav.firewall': 'Firewall',
  'nav.bans': 'Bans',
  'nav.threatLists': 'Threat lists',
  'nav.allowlist': 'Allowlist',
  'nav.control': 'Control',
  'nav.settings': 'Settings',
  'nav.hubTraffic': 'Traffic',
  'nav.hubDefense': 'Defense',
  'nav.sections': 'Sections',

  // operating modes
  'mode.normal': 'Normal',
  'mode.lockdown': 'Lockdown',
  'mode.maintenance': 'Maintenance',
  'mode.off': 'Off',

  // dashboard header and frame (app/(dash)/layout.tsx)
  'layout.initialTitle': 'Choose your own password',
  'layout.initialNote': 'You signed in with the initial password. Nothing is shown until you set your own.',
  'layout.svcUnknown': 'unknown',
  'layout.svcStopped': 'stopped',
  'layout.svcUnhealthy': 'unhealthy',
  'layout.svcRunning': 'running',
  'layout.agentDown': 'Agent not reachable',
  'layout.agentDownTitle': 'Control agent not reachable',
  'layout.allRunning': 'All services running',
  'layout.oneDown': '{names} {state}',
  'layout.manyDown': '{names} not running',
  'layout.sumAgentDown': 'agent not reachable',
  'layout.sumDown': '{count} not running',
  'layout.sumAllRunning': 'all running',
  'layout.modeReason': 'Reason: {reason}',
  'layout.lockdown': 'Lockdown',
  'layout.signOut': 'Sign out ({email})',
  'layout.signOutTitle': '{email} – sign out',
  'layout.userMenu': 'Account menu ({email})',
  'layout.signedInAs': 'Signed in as',
  'layout.profile': 'Profile',
  'layout.signOutShort': 'Sign out',

  // own sessions (Settings › Your account)
  'sessions.line': '{ip} · signed in {created} · active {seen}',
  'sessions.unknownIp': 'unknown address',
  'sessions.unknown': 'unknown',

  // settings page frame
  'settings.title': 'Settings',
  'settings.leadAdmin': 'Your account, the people who can sign in and their roles, which countries get through, and what is stored.',
  'settings.lead': 'Your account, which countries get through, and what is stored.',
  'settings.sectionsLabel': 'Settings sections',
  'settings.tab.account': 'Your account',
  'settings.tab.people': 'People',
  'settings.tab.roles': 'Roles',
  'settings.tab.invitations': 'Invitations',
  'settings.tab.countries': 'Countries',
  'settings.tab.data': 'Stored data',
  'settings.lead.account': '{email} · {role}',
  'settings.lead.noRole': 'no role',
  'settings.lead.people': 'Everyone who can sign in. Every change here asks for your password.',
  'settings.lead.roles': 'What each role may change. Everyone can read every page.',
  'settings.lead.invitations': 'How invitation and reset links reach people.',
  'settings.lead.countries': 'Which countries get through at the proxy.',
  'settings.lead.data': 'What the monitor stores and for how long.',

  // Settings › Your account › Language
  'language.title': 'Language',
  'language.saved': 'Saved for your account',
  'language.label': 'Language of the dashboard',
  'language.en': 'English',
  'language.de': 'Deutsch',
  'language.foot': 'Applies to every page and to the messages of the dashboard.',
  'language.failed': 'Could not save the language.',
  'language.unknown': 'Unknown language',
} as const;

export const en = { ...core, ...enA, ...enB, ...enC, ...enSites, ...enDemo, ...enNotify, ...enUa, ...enBp, ...enSiteInfo, ...enFailover, ...enBackup, ...enTransfer, ...enWaf, ...enVulns, ...enDetect, ...enProtect, ...enFront, ...enLogin, ...enForward, ...enHooks, ...enNets, ...enDns, ...enSetup, ...enAccess, ...enAppLogin, ...enReport } as const;

export type TKey = keyof typeof en;
