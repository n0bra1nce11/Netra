import { expect, test, type Page } from '@playwright/test';
import axe from 'axe-core';
import { execFileSync, spawnSync } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, readlinkSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { request } from 'node:http';
import { connect } from 'node:net';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

// One user, one workstation: the released program, started from the installed
// launcher, against services in an isolated network namespace.

const repo = resolve(import.meta.dirname, '../..');
const home = mkdtempSync(join(tmpdir(), 'netra-e2e-'));
const bin = join(home, 'bin');
const opened = join(home, 'opened');
const shots = process.env['NETRA_SHOTS'];
const env = { HOME: home, PATH: `${bin}:/usr/sbin:/usr/bin:/sbin:/bin`, LANG: 'C.UTF-8' };
const desktop = join(home, '.local/share/applications/netra.desktop');
const program = join(home, '.local/bin/netra');

const netra = (...args: string[]) => execFileSync(program, args, { env, encoding: 'utf8' });
// The lab maps this user to root; the installer rightly refuses root.
const status = () => {
  const s = JSON.parse(netra('--json', 'status')) as { running: boolean; status: { pid: number; monitoring: boolean } };
  expect(s.running).toBe(true);
  expect(s.status.pid).toBeGreaterThan(0);
  return s.status;
};
const install = (...args: string[]) => execFileSync('unshare', ['--user', '--map-user=1000', '--map-group=1000', join(repo, 'scripts/install-launcher.sh'), ...args], { env, encoding: 'utf8' });
const pages = ['devices?at=10.77.0.5', 'overview', 'scans', 'runs', 'schedules', 'devices', 'services', 'applications', 'map', 'findings', 'changes', 'reports', 'settings'];

function fixture(path: string): Promise<string> {
  return new Promise((ok, fail) => {
    const r = request({ socketPath: process.env['NETRA_FIXTURE'] ?? '', path }, (m) => {
      let s = '';
      m.on('data', (d: Buffer) => { s += d.toString(); });
      m.on('end', () => { ok(s); });
    });
    r.on('error', fail);
    r.end();
  });
}

/** What the desktop does with a click on the icon: it runs the Exec line. */
function click() {
  rmSync(opened, { force: true });
  const exec = /^Exec=(.*)$/m.exec(readFileSync(desktop, 'utf8'))?.[1] ?? '';
  const words = [...exec.matchAll(/"([^"]*)"|(\S+)/g)].map((m) => m[1] ?? m[2] ?? '');
  const r = spawnSync(words[0] ?? '', words.slice(1), { env, encoding: 'utf8' });
  expect(r.stderr + r.stdout, 'launcher').toBeTruthy();
  expect(r.status).toBe(0);
}

async function launched() {
  await expect.poll(() => existsSync(opened) && readFileSync(opened, 'utf8').trim()).toBeTruthy();
  return readFileSync(opened, 'utf8').trim();
}

const go = async (page: Page, name: string) => {
  await page.getByRole('navigation').getByRole('link', { name: new RegExp('^' + name) }).click();
  await expect(page.getByRole('heading', { level: 1, name })).toBeVisible();
};

let page: Page;
const problems: string[] = [];
const outside: string[] = [];

test.describe.configure({ mode: 'serial' });

test.beforeAll(async ({ browser }) => {
  if (!process.env['NETRA_FIXTURE']) throw new Error('run this with: make e2e');
  mkdirSync(bin);
  writeFileSync(join(bin, 'xdg-open'), `#!/bin/sh\nprintf '%s\\n' "$1" >'${opened}.new' && mv '${opened}.new' '${opened}'\n`);
  chmodSync(join(bin, 'xdg-open'), 0o755);
  // Any ordinary use of a network makes the gateway known; Netra asks for that.
  await new Promise<void>((done) => { connect(9, '10.77.0.1').on('error', () => { done(); }).on('connect', () => { done(); }); });
  const context = await browser.newContext({ acceptDownloads: true });
  page = await context.newPage();
  watch(page);
});

function watch(p: Page) {
  p.on('pageerror', (e) => problems.push(e.message));
  p.on('console', (m) => { if (m.type() === 'error' || /content security/i.test(m.text())) problems.push(m.text()); });
  p.on('request', (r) => { if (!/^(http:\/\/127\.0\.0\.1:|file:|blob:)/.test(r.url())) outside.push(r.url()); });
}

test.afterAll(() => {
  if (existsSync(program)) spawnSync(program, ['stop'], { env });
  rmSync(home, { recursive: true, force: true });
});

test('the launcher is installed for this user only, and starts nothing', () => {
  const out = install(join(repo, 'bin/netra'));
  expect(out).toContain('Netra');
  expect(statSync(program).mode & 0o777).toBe(0o755);
  execFileSync('desktop-file-validate', [desktop]);
  expect(existsSync(join(home, '.config'))).toBe(false); // no autostart entry, no service unit
  expect(existsSync(join(home, '.local/state/netra'))).toBe(false); // nothing ran
  expect(netra('stop')).toContain('not running');
});

test('a click starts one process and opens a session', async () => {
  click();
  const url = await launched();
  expect(url).toMatch(/^file:\/\//);
  expect(url).not.toContain('token');
  expect(statSync(url.slice(7)).mode & 0o777).toBe(0o600);
  await page.goto(url);
  await expect(page.getByRole('heading', { level: 1, name: 'Overview' })).toBeVisible();
  expect(page.url()).not.toContain('token');
  expect(await page.evaluate(() => JSON.stringify(performance.getEntriesByType('resource').map((r) => r.name)))).not.toContain('token');
  const pid = status().pid;
  click(); // a second click uses the same process
  await launched();
  expect(status().pid).toBe(pid);
});

test('a page without a session shows nothing', async ({ browser }) => {
  const p = await (await browser.newContext()).newPage();
  await p.goto(new URL(page.url()).origin);
  await expect(p.getByText('netra open')).toBeVisible();
  await p.goto(readFileSync(opened, 'utf8').trim());
  await expect(p.getByRole('heading', { level: 1, name: 'Overview' })).toBeVisible();
  const again = await p.context().newPage();
  await again.goto(readFileSync(opened, 'utf8').trim());
  await expect(again.getByRole('alert')).toContainText('not valid any more'); // the token was spent
  await p.context().close();
});

test('preview, approve and find a web service on an unusual port', async () => {
  await fixture('/reset');
  await go(page, 'New scan');
  await expect(page.locator('option', { hasText: 'lab0' })).toBeAttached();
  await page.getByLabel('Interface').selectOption('lab0');
  await page.getByLabel('Targets').fill('10.77.0.5, 10.77.0.6');
  await page.getByLabel('Scope name').fill('Lab');
  await expect(page.getByRole('button', { name: 'Preview' })).toBeDisabled(); // a new network needs a place
  await page.getByLabel('Name of the new place').fill('Test lab');
  await page.getByText('Ports, exclusions and host names').click();
  await page.getByLabel('Own ports').fill('22, 8100, 18080, 18443');
  await page.getByRole('button', { name: 'Preview' }).click();
  const dialog = page.getByRole('dialog');
  await expect(dialog).toContainText('8 connection attempts');
  await expect(dialog).toContainText('10.77.0.0/24');
  await expect(dialog).toContainText('Test lab, a new place');
  expect((JSON.parse(await fixture('/trace')) as { syns: number }).syns).toBe(0);
  await expect(dialog.getByRole('button', { name: 'Approve and scan' })).toBeDisabled();
  await dialog.getByLabel(/I am authorised/).check();
  if (shots) await page.screenshot({ path: join(shots, 'preview.png') });
  await dialog.getByRole('button', { name: 'Approve and scan' }).click();
  await expect(dialog).toBeHidden();
  await go(page, 'Applications');
  await expect(page.getByText('Build board')).toBeVisible({ timeout: 60_000 });
  // What a page says about itself stays text, and secrets are cut out.
  await expect(page.getByText('<img src=x onerror=alert(1)>', { exact: false })).toBeVisible();
  await expect(page.locator('body')).not.toContainText('SYNTHETICs3cr3tVALUE');
  const trace = JSON.parse(await fixture('/trace')) as { seen: Record<string, number> };
  expect(Object.keys(trace.seen).filter((k) => /WROTE|UNEXPECTED|^udp/.test(k))).toEqual([]);
});

test('an endpoint joins an application only when the user says so', async () => {
  await expect(page.getByText('Not assigned').first()).toBeVisible();
  await page.getByRole('button', { name: 'Add an application' }).click();
  await page.getByLabel('Name', { exact: true }).fill('Build system');
  await page.getByLabel('Owner').fill('Platform');
  await page.getByRole('button', { name: 'Save' }).click();
  await page.getByRole('button', { name: 'Assign http://10.77.0.5:18080/' }).click();
  await page.getByRole('combobox', { name: 'Application' }).selectOption({ label: 'Build system' });
  await page.getByLabel('Environment').fill('test');
  await page.getByRole('button', { name: 'Assign', exact: true }).click();
  await expect(page.getByRole('row', { name: /Build board/ })).toContainText('Build system, test');
  await page.getByRole('button', { name: 'Open http://10.77.0.5:18080/' }).click();
  const popup = page.waitForEvent('popup');
  await page.getByRole('link', { name: 'Open in a new tab' }).click();
  const p = await popup;
  await expect(p).toHaveTitle('Build board');
  expect(await p.evaluate(() => [window.opener === null, document.referrer])).toEqual([true, '']);
  await p.close();
});

test('a second scan shows what changed', async () => {
  await fixture('/start?addr=10.77.0.6:8100');
  await go(page, 'New scan');
  await page.getByRole('button', { name: 'Scan again: Lab' }).click();
  await go(page, 'Changes');
  await expect(page.getByRole('row', { name: /New.*10\.77\.0\.6:8100/ }).first()).toBeVisible({ timeout: 60_000 });
  await go(page, 'Network map');
  await page.getByRole('button', { name: /^10\.77\.0\.6 .*2 open ports/ }).press('Enter');
  await expect(page.getByRole('heading', { level: 3, name: '10.77.0.6' })).toBeVisible();
  await expect(page.getByText('does not show cables, switches or access points')).toBeVisible();
});

test('a finished scan leads to its results, and these to each other', async () => {
  await go(page, 'New scan');
  const done = page.getByRole('status', { name: 'Scan finished' });
  await expect(done.getByRole('link', { name: '2 devices answered' })).toBeVisible();
  if (shots) await page.screenshot({ path: join(shots, 'finished.png') });
  await done.getByRole('link', { name: /^\d+ findings?$/ }).click();
  await expect(page.getByText('Only one scan')).toBeVisible();
  await page.getByRole('main').getByRole('link', { name: '10.77.0.5:18080' }).first().click();
  const device = page.getByRole('dialog', { name: '10.77.0.5' });
  await expect(device).toBeVisible();
  if (shots) await page.screenshot({ path: join(shots, 'device.png') });
  await device.getByRole('link', { name: /^\d+ services?$/ }).click();
  await expect(page.getByRole('heading', { level: 1, name: 'Services' })).toBeVisible();
  await expect(page.getByText('Only 10.77.0.5')).toBeVisible();
  await expect(page.getByRole('row', { name: /10\.77\.0\.5:18080/ })).toBeVisible();
  await expect(page.getByRole('row', { name: /10\.77\.0\.6/ })).toHaveCount(0);
  await page.goBack(); // the browser's own way back works too
  await expect(page.getByRole('dialog', { name: '10.77.0.5' })).toBeVisible();
  await page.goBack();
  await page.goBack();
  await expect(done.getByRole('link', { name: '1 change' })).toBeVisible();
  await done.getByRole('link', { name: '1 change' }).click();
  await expect(page.getByRole('row', { name: /New.*10\.77\.0\.6:8100/ })).toBeVisible();
});

test('a running scan can be cancelled', async () => {
  await go(page, 'New scan');
  await expect(page.locator('option', { hasText: 'lab0' })).toBeAttached();
  await page.getByLabel('Interface').selectOption('lab0');
  await page.getByLabel('Targets').fill('10.77.0.5');
  await page.getByLabel('Scope name').fill('Long');
  await page.getByText('Ports, exclusions and host names').click();
  await page.getByLabel('Own ports').fill('20000-21000');
  await page.getByRole('button', { name: 'Preview' }).click();
  await page.getByLabel(/I am authorised/).check();
  await page.getByRole('button', { name: 'Approve and scan' }).click();
  await expect(page.getByRole('progressbar')).toBeVisible();
  if (shots) await page.screenshot({ path: join(shots, 'progress.png') });
  await page.getByRole('button', { name: 'Cancel scan' }).click();
  await expect(page.getByRole('progressbar')).toBeHidden();
  await go(page, 'Past scans');
  await expect(page.getByRole('row', { name: /Long.*Cancelled/ })).toBeVisible();
});

test('a schedule survives closing the page', async () => {
  await go(page, 'Scheduled scans');
  await page.getByRole('button', { name: 'Add a schedule' }).click();
  await page.getByLabel('Name', { exact: true }).fill('Every hour');
  const lab = await page.getByRole('combobox', { name: 'Approval' }).locator('option', { hasText: 'Lab,' }).getAttribute('value');
  await page.getByRole('combobox', { name: 'Approval' }).selectOption(lab);
  await page.getByRole('button', { name: 'Enable' }).click();
  await expect(page.getByRole('row', { name: /Every hour.*Enabled/ })).toBeVisible();
  await page.getByRole('button', { name: 'Start schedules' }).click();
  await expect(page.getByText('Schedules are running')).toBeVisible();
  const context = page.context();
  await page.close();
  expect(status().monitoring).toBe(true);
  click();
  page = await context.newPage();
  watch(page);
  await page.goto(await launched());
  await go(page, 'Scheduled scans');
  await expect(page.getByText('Schedules are running')).toBeVisible();
});

test('an export keeps private details out unless they are included', async () => {
  await go(page, 'Reports');
  await page.getByRole('checkbox', { name: /^Lab/ }).first().check();
  await page.getByRole('button', { name: 'Preview' }).click();
  await expect(page.getByText('Limits every copy states')).toBeVisible();
  await expect(page.locator('main')).not.toContainText('10.77.0.');
  for (const [format, sign] of [['html', '<!DOCTYPE html>'], ['csv', ','], ['json', '{']] as const) {
    await page.getByLabel('Format').selectOption(format);
    const wait = page.waitForEvent('download');
    await page.getByRole('button', { name: 'Export' }).click();
    const d = await wait;
    expect(d.suggestedFilename()).toMatch(new RegExp(`\\.${format}$`));
    const text = readFileSync(await d.path(), 'utf8');
    expect(text.toLowerCase()).toContain(sign.toLowerCase());
    expect(text).not.toMatch(/10\.77\.0\.|Build board|SYNTHETIC/);
  }
});

test('the scanned network has a place, which can be chosen and renamed', async () => {
  await page.getByRole('button', { name: 'Place: Test lab' }).click();
  await page.getByRole('button', { name: 'All places' }).click();
  await expect(page.getByRole('button', { name: 'Place: All places' })).toBeVisible();
  await page.getByRole('button', { name: 'Place: All places' }).click();
  await page.getByRole('button', { name: 'Edit places' }).click();
  const dialog = page.getByRole('dialog', { name: 'Places' });
  await dialog.getByLabel('Name of Test lab').fill('Lab');
  await dialog.getByRole('button', { name: 'Save the name Lab' }).click();
  await expect(dialog.getByLabel('Name of Lab')).toBeVisible();
  if (shots) await page.screenshot({ path: join(shots, 'places.png') });
  await page.evaluate(axe.source);
  expect(await page.evaluate(async () => (await (window as unknown as { axe: typeof axe }).axe.run(document)).violations.map((v) => v.id + v.nodes[0]?.html))).toEqual([]);
  await dialog.getByRole('button', { name: 'Close' }).click();
  await page.getByRole('button', { name: /^Lab/ }).click();
  await go(page, 'Overview');
  await expect(page.getByText('You are connected here now')).toBeVisible();
  expect(netra('place', 'list')).toMatch(/Lab .*10\.77\.0\.0\/24.*yes/);
});

test('the page uses the whole width of a large window', async () => {
  await page.setViewportSize({ width: 2560, height: 1200 });
  for (const name of pages) {
    await page.goto(new URL('#/' + name, page.url()).href);
    await expect(page.locator('h1')).toBeVisible();
    const right = await page.locator('main').evaluate((m) => window.innerWidth - m.getBoundingClientRect().right);
    expect(right, name).toBeLessThanOrEqual(1);
  }
  await page.setViewportSize({ width: 1280, height: 800 });
});

for (const theme of ['light', 'night', 'dark'] as const) {
  test(`every page is accessible and fits narrow and wide windows, ${theme}`, async () => {
    await go(page, 'Settings');
    await page.getByLabel('Theme').selectOption(theme);
    const bad: string[] = [];
    for (const width of [360, 768, 1280]) {
      await page.setViewportSize({ width, height: 800 });
      for (const name of pages) {
        await page.goto(new URL('#/' + name, page.url()).href);
        await expect(page.locator('h1')).toBeVisible();
        await expect(page.getByText('Loading', { exact: true })).toHaveCount(0);
        const over = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
        if (over > 0) bad.push(`${name} at ${width}: ${over}px too wide`);
        // The page's own policy forbids adding a script element; this runs beside it.
        await page.evaluate(axe.source);
        const found = await page.evaluate(async () => {
          const r = await (window as unknown as { axe: typeof axe }).axe.run(document);
          return r.violations.map((v) => `${v.id}: ${v.nodes.slice(0, 3).map((n) => `${n.html.slice(0, 160)} ${n.any[0]?.message ?? ''}`).join(' | ')}`);
        });
        bad.push(...found.map((f) => `${name} at ${width}: ${f}`));
        if (shots) await page.screenshot({ path: join(shots, `${name.replace(/\W.*/, '-one')}-${width}-${theme}.png`), fullPage: true });
      }
    }
    await page.setViewportSize({ width: 1280, height: 800 });
    expect(bad).toEqual([]);
  });
}

test('the page works with the keyboard alone', async () => {
  await page.goto(new URL('#/devices', page.url()).href);
  const details = page.getByRole('button', { name: 'Details of 10.77.0.5' });
  await details.focus();
  await page.keyboard.press('Enter');
  await expect(page.getByRole('dialog')).toBeVisible();
  for (let i = 0; i < 12; i++) {
    await page.keyboard.press('Tab');
    // Focus may pass through the browser's own controls, never to the page behind.
    expect(await page.evaluate(() => document.activeElement === document.body || document.activeElement?.closest('dialog') !== null)).toBe(true);
  }
  await page.keyboard.press('Escape');
  await expect(page.getByRole('dialog')).toBeHidden();
  await expect(details).toBeFocused();
});

test('stop ends the process, and nothing starts it again', async () => {
  const { pid } = status();
  expect(netra('stop')).toContain('stopped');
  await expect.poll(() => { try { return readlinkSync(`/proc/${pid}/exe`); } catch { return 'gone'; } }, { timeout: 1000 }).toBe('gone');
  await expect(page.getByText(/Netra does not answer/).first()).toBeVisible({ timeout: 45_000 });
  expect(netra('stop')).toContain('not running');
});

test('the page had no errors and asked nobody else', () => {
  expect(outside.filter((u) => !u.startsWith('http://10.77.0.5:18080/'))).toEqual([]);
  expect(problems.filter((p) => !/ERR_CONNECTION_REFUSED|ERR_INCOMPLETE_CHUNKED|ERR_EMPTY_RESPONSE|401/.test(p))).toEqual([]);
});

test('a program the user put there is neither run nor removed', () => {
  const mine = '#!/bin/sh\ntouch "$HOME/ran"\n';
  const original = readFileSync(program);
  writeFileSync(program + '.new', mine);
  renameSync(program + '.new', program);
  expect(() => install(join(repo, 'bin/netra'))).toThrow(/not from this script/);
  expect(install('--uninstall')).toContain('was left');
  expect(readFileSync(program, 'utf8')).toBe(mine);
  expect(existsSync(join(home, 'ran'))).toBe(false);
  expect(existsSync(desktop)).toBe(false);
  rmSync(program);
  install(join(repo, 'bin/netra'));
  expect(readFileSync(program).equals(original)).toBe(true);
  install(join(repo, 'bin/netra')); // an update replaces its own files
});

test('uninstalling removes the program and keeps the data', () => {
  install('--uninstall');
  expect(existsSync(program)).toBe(false);
  expect(existsSync(desktop)).toBe(false);
  expect(readdirSync(join(home, '.local/state/netra'))).toContain('netra.db');
});
