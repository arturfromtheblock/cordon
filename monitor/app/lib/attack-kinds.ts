// Names of the kinds of attack (rep.k.…) by rule family of the Core Rule Set, for the page of an address and its report.
import type { AttackFamily } from './abuse-text.ts';

export const ATTACK_KIND = { 913: 'scanner', 920: 'malformed', 921: 'protocol', 922: 'multipart', 930: 'files', 931: 'remoteFile', 932: 'commands', 933: 'php', 934: 'code', 941: 'xss', 942: 'sql', 943: 'session', 944: 'java' } as const satisfies Record<AttackFamily, string>;
