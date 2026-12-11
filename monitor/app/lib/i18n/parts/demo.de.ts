// German texts of the demo mode (merged into de.ts). Every key of demo.en.ts is required.
import type { enDemo } from './demo.en.ts';

export const deDemo: Record<keyof typeof enDemo, string> = {
  'demo.badge': 'Demo',
  'demo.badgeTitle': 'Demo-Modus: erfundene Daten, Änderungen werden nicht gespeichert',
  'demo.blocked': 'In der Demo nicht verfügbar',
  'demo.loginTitle': 'Demo',
  'demo.loginText': 'Alle Daten sind erfunden. Anmelden mit:',
  'demo.loginEmail': 'E-Mail',
  'demo.loginPassword': 'Passwort',
  'demo.loginPasswordSet': 'dem Wert von DEMO_PASSWORD',
  'demo.conflict': 'Anmelden ist gerade nicht möglich. Den Grund nennt das Server-Log des Dashboards.',
};
