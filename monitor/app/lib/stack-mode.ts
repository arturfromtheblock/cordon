// Which stack settings exist in which kind of installation: own addresses in a LAN, or published ports on a rented server
// (NET_MODE=hosted). Without imports, so the browser can use it; the agent has the same lists (monitor/control/sites.mjs).
import type { StackKey } from './sites.ts';

const LAN_ONLY: readonly StackKey[] = ['CORDON_IP', 'LAN_PARENT', 'LAN_SUBNET', 'LAN_GATEWAY', 'MONITOR_IP', 'MONITOR_PARENT', 'MONITOR_SUBNET', 'MONITOR_GATEWAY'];
const HOSTED_ONLY: readonly StackKey[] = ['MONITOR_BIND', 'MONITOR_PORT', 'MONITOR_HTTPS_PORT'];
/** does a setting exist in this kind of installation (rented server or LAN)? Same as the agent's */
export const stackKeyFits = (key: StackKey, hosted: boolean) => !(hosted ? LAN_ONLY : HOSTED_ONLY).includes(key);
