// End-to-end and accessibility tests (test/e2e/*.spec.js), run with `npm run test:e2e`.
// Needs the devDependencies and a Chromium build: `npm ci && npx playwright install --with-deps chromium`.
// PW_CHROMIUM_PATH points at an already-installed Chromium instead (e.g. when the
// browser bundled with this Playwright version is not downloaded).
'use strict';
const { defineConfig, devices } = require('@playwright/test');

const PORT = parseInt(process.env.E2E_PORT || '8123', 10);
const BASE_URL = 'http://127.0.0.1:' + PORT;
const CI = !!process.env.CI;
const executablePath = process.env.PW_CHROMIUM_PATH || undefined;

module.exports = defineConfig({
  testDir: 'test/e2e',
  testMatch: '**/*.spec.js',
  fullyParallel: true,
  forbidOnly: CI,
  retries: CI ? 1 : 0,
  workers: CI ? 2 : undefined,
  timeout: 30000,
  expect: { timeout: 5000 },
  reporter: [['list'], ['html', { open: 'never', outputFolder: 'playwright-report' }]],
  outputDir: 'test-results',
  use: {
    baseURL: BASE_URL,
    trace: 'off',
    acceptDownloads: true,
    // The service worker would serve later page loads from its cache; only pwa.spec.js allows it.
    serviceWorkers: 'block',
    launchOptions: executablePath ? { executablePath } : {},
  },
  projects: [
    { name: 'chromium', use: { ...devices['Desktop Chrome'] } },
  ],
  webServer: {
    command: 'node server.js',
    url: BASE_URL + '/healthz',
    env: { PORT: String(PORT), HOST: '127.0.0.1' },
    reuseExistingServer: false,
    timeout: 30000,
    stdout: 'ignore',
    stderr: 'pipe',
  },
});
