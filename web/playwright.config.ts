import { defineConfig } from '@playwright/test';

// Run it with: make e2e. The tests need the program and the network lab.
export default defineConfig({
  testDir: './e2e',
  testMatch: process.env['NETRA_MEASURE'] ? 'measure.spec.ts' : 'workstation.spec.ts',
  workers: 1,
  retries: 0,
  forbidOnly: true,
  timeout: 90_000,
  expect: { timeout: 15_000 },
  reporter: [['list']],
  outputDir: './test-results',
  use: {
    browserName: 'chromium',
    viewport: { width: 1280, height: 800 },
    screenshot: 'only-on-failure',
    // Inside the lab's user namespace the tests are root, for which Chromium
    // refuses its own sandbox. The only pages opened are Netra and the fixture.
    // It looks up no names, so a DNS packet in the lab could only be Netra's.
    // NETRA_BROWSER names an installed Chromium to use instead of Playwright's.
    launchOptions: { ...(process.env['NETRA_BROWSER'] ? { executablePath: process.env['NETRA_BROWSER'] } : {}), args: ['--no-sandbox', '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1, EXCLUDE 10.77.0.5'] },
  },
});
