// Starts the log ingest when the server starts (not during build)
export async function register() {
  if (process.env.NEXT_RUNTIME === 'nodejs') {
    const { isDemo } = await import('./lib/demo-flag');
    // demo mode: invented data first (it creates the demo account, so no initial admin is seeded), no list downloads
    if (isDemo()) (await import('./lib/demo')).startDemo();
    const { startIngest } = await import('./lib/ingest');
    startIngest();
    if (!isDemo()) {
      const { startThreatLists } = await import('./lib/threat');
      startThreatLists();
      const { startNotifications } = await import('./lib/notify/engine');
      startNotifications();
      const { startFailover } = await import('./lib/failover-tick');
      startFailover();
      const { startProtect } = await import('./lib/protect-tick');
      startProtect();
      const { startFrontRanges } = await import('./lib/front-tick');
      startFrontRanges();
      const { startVulnCheck } = await import('./lib/vulns-tick');
      startVulnCheck();
      const { startForward } = await import('./lib/forward-tick');
      startForward();
    }
  }
}
