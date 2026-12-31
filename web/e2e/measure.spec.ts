import { expect, test } from '@playwright/test';
import { execFileSync } from 'node:child_process';

// Times the dashboard on the benchmark's data set. Run by scripts/bench.sh.
const program = process.env['NETRA_MEASURE'];
const dir = process.env['NETRA_SEED'];

test('time the dashboard', async ({ page }) => {
  if (!program || !dir) throw new Error('run this with: make bench');
  const netra = (...a: string[]) => execFileSync(program ?? '', ['--state-dir', dir ?? '', ...a], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
  try {
    await page.goto(netra('open', '--print').trim());
    await expect(page.getByRole('heading', { level: 1, name: 'Overview' })).toBeVisible();
    for (const [name, ready] of [['overview', 'Latest scans'], ['services', '10.77.0.1:8000'], ['map', 'Show 40 more of 254']] as const) {
      const times: number[] = [];
      for (let i = 0; i < 10; i++) {
        await page.goto('about:blank');
        const start = performance.now();
        await page.goto(`http://127.0.0.1:9878/#/${name}`);
        await expect(page.getByText(ready).first()).toBeVisible();
        if (name === 'overview') await expect(page.getByRole('link', { name: /^Devices 254/ })).toBeVisible();
        times.push(performance.now() - start);
      }
      if (process.env['NETRA_SHOTS']) await page.screenshot({ path: `${process.env['NETRA_SHOTS']}/${name}-full.png`, fullPage: true });
      times.sort((a, b) => a - b);
      process.stdout.write(`MEASURED | ${name} page, from navigation to its data on screen | median ${(times[5] ?? 0).toFixed(0)} ms, slowest ${(times[9] ?? 0).toFixed(0)} ms of 10 |\n`);
    }
  } finally {
    netra('stop');
  }
});
