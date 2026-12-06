import { defineConfig, devices } from '@playwright/test';

const PORT = Number.parseInt(process.env.PLAYWRIGHT_PORT ?? '3100', 10);
const BASE_URL = `http://127.0.0.1:${PORT}`;

export default defineConfig({
  testDir: './tests/e2e',
  timeout: 60_000,
  expect: {
    timeout: 10_000,
  },
  fullyParallel: true,
  retries: process.env.CI ? 2 : 0,
  reporter: process.env.CI
    ? [['github'], ['html', { open: 'never' }]]
    : [['list'], ['html', { open: 'never' }]],
  use: {
    baseURL: BASE_URL,
    trace: 'on-first-retry',
    screenshot: 'only-on-failure',
    video: 'retain-on-failure',
  },
  projects: [
    {
      name: 'chromium',
      use: {
        ...devices['Desktop Chrome'],
      },
    },
  ],
  webServer: {
    command: `npm run build && npm run start -- -p ${PORT}`,
    url: `${BASE_URL}/login`,
    reuseExistingServer: !process.env.CI,
    timeout: 180_000,
    env: {
      ...process.env,
      DATABASE_URL:
        process.env.DATABASE_URL ?? 'postgres://e2e:e2e@127.0.0.1:5432/hookguard',
      HOOKGUARD_API_KEY: process.env.HOOKGUARD_API_KEY ?? 'e2e-admin-key',
      HOOKGUARD_SESSION_SECRET:
        process.env.HOOKGUARD_SESSION_SECRET ?? 'e2e-session-secret',
      NEXT_PUBLIC_INGRESS_URL:
        process.env.NEXT_PUBLIC_INGRESS_URL ?? 'http://127.0.0.1:8080',
    },
  },
});
