// Restarts the dashboard or the control agent from OUTSIDE them: started by the agent as the short-lived container
// "cordon-restarter" (image of the agent, only the Docker socket mounted, no network). Docker's restart is stop + start
// and runs for the asking connection – when the agent restarted cordon-control itself (or cordon-monitor while being
// stopped), the agent was killed during the stop and Docker never ran the start (both containers stayed stopped,
// seen with Docker 24.0.2). This container outlives both. Usage: node restart.mjs <container>
import http from 'node:http';

const ALLOWED = /^(cordon-monitor|cordon-control|[a-z0-9][a-z0-9_.-]{0,62})$/;
const name = process.argv[2] ?? '';
const SOCKET = process.env.DOCKER_SOCKET || '/var/run/docker.sock';
if (!ALLOWED.test(name)) { console.error('invalid container name'); process.exit(2); }

const req = http.request({ socketPath: SOCKET, method: 'POST', path: `/containers/${name}/restart?t=10`, timeout: 120000 }, (res) => {
  res.resume();
  res.on('end', () => {
    const ok = res.statusCode >= 200 && res.statusCode < 300;
    console.log(`${new Date().toISOString()} [cordon-restarter] restart ${name}: ${ok ? 'done' : `failed (${res.statusCode})`}`);
    process.exit(ok ? 0 : 1);
  });
});
req.on('timeout', () => req.destroy(new Error('Docker does not respond (timeout)')));
req.on('error', (e) => { console.error(`[cordon-restarter] restart ${name} failed: ${e.message}`); process.exit(1); });
req.end();
