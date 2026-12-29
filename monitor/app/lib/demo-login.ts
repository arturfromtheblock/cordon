// Demo: the sign-in in front of apps (Settings › App sign-in) – switched on, one login address, the shop protected and
// four invented people in every state the table shows.
import type { LoginPerson, LoginReport } from './app-login.ts';

export function demoLogin(now: number): LoginReport {
  const p = (n: number, user: string, name: string, x: Partial<LoginPerson>): LoginPerson => ({
    id: `p${n}`, user, name, email: `${user}@example.com`, sites: ['shop'], disabled: false, by: 'demo@example.com', at: new Date(now - n * 2 * 86400000).toISOString(), passwordSet: true, passkeys: 1, ...x });
  return {
    on: true, wanted: true, running: true, healthy: true, version: '4.39.28', settings: { expirationH: 24, inactivityH: 12 }, mail: true,
    addresses: [{ site: 'login', host: 'login.example.com', covers: 'example.com', enabled: true }],
    protected: [{ site: 'shop', name: 'shop.example.com', hosts: ['shop.example.com', 'www.example.com'] }],
    people: [
      p(1, 'alex', 'Alex Miller', { passkeys: 2 }), p(2, 'chris', 'Chris Weber', { sites: ['shop', 'app'] }),
      p(3, 'kim', 'Kim Novak', { passwordSet: false, passkeys: 0 }), p(4, 'robin', 'Robin Lang', { disabled: true, sites: [] }),
    ],
    problems: [],
  };
}
