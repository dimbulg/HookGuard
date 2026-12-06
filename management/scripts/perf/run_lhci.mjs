import { spawn } from 'node:child_process';
import { chromium } from 'playwright';

const command = process.platform === 'win32' ? 'npx.cmd' : 'npx';
const args = ['lhci', 'autorun', '--config=.lighthouserc.json'];
const resolvedChromePath = process.env.CHROME_PATH || chromium.executablePath();

const child = spawn(command, args, {
  stdio: 'inherit',
  env: {
    ...process.env,
    HOOKGUARD_API_KEY: process.env.HOOKGUARD_API_KEY ?? 'perf-admin-key',
    HOOKGUARD_SESSION_SECRET: process.env.HOOKGUARD_SESSION_SECRET ?? 'perf-session-secret',
    DATABASE_URL:
      process.env.DATABASE_URL ?? 'postgres://perf:perf@127.0.0.1:5432/hookguard',
    LHCI_BASE_URL: process.env.LHCI_BASE_URL ?? 'http://127.0.0.1:3100',
    CHROME_PATH: resolvedChromePath,
  },
});

child.on('exit', (code, signal) => {
  if (signal) {
    process.kill(process.pid, signal);
    return;
  }
  process.exit(code ?? 1);
});
