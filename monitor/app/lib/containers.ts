// Container names of the proxy stack (configurable via .env)
import type { TKey } from './i18n/index.ts';
export const NGINX = process.env.NGINX_CONTAINER || 'cordon-nginx';
export const F2B = process.env.F2B_CONTAINER || 'cordon-fail2ban';
export const ACME = process.env.ACME_CONTAINER || 'cordon-acme';
export const CONTAINERS = [NGINX, F2B, ACME];
/** the dashboard and the control agent: restart only (stopping would cut off the dashboard) */
export const MONITOR = process.env.MONITOR_CONTAINER || 'cordon-monitor';
export const CONTROL = process.env.CONTROL_CONTAINER || 'cordon-control';
export const SELF_CONTAINERS = [MONITOR, CONTROL];
/** dictionary key of what each container does (shown under its name on the Control page) */
export const ROLE_KEY: Record<string, TKey> = { [NGINX]: 'pg.control.roleProxy', [F2B]: 'pg.control.roleBans', [ACME]: 'pg.control.roleCert', [MONITOR]: 'pg.control.roleMonitor', [CONTROL]: 'pg.control.roleAgent' };
