import { cleanup, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import axe from 'axe-core';
import { expect, test } from 'vitest';
import { App } from '../app/App';
import { approval, device, fakeServer, job, page, plan, run, service, status, type Call } from './server';

const eth = { name: 'eth0', index: 2, kind: 'ethernet', up: true, prefixes: ['10.0.0.2/24'], has_ipv6: false, scannable: true };
const tun = { name: 'tun0', index: 3, kind: 'tunnel', up: true, prefixes: ['10.9.0.2/24'], has_ipv6: false, scannable: false, reason: 'a VPN tunnel' };
const quick = { name: 'quick', description: 'A few ports', ports: [80, 443], methods: ['tcp-connect', 'http'], budget: plan.budget };
const scans = {
  'GET /interfaces': { body: { interfaces: [eth, tun] } },
  'GET /profiles': { body: { profiles: [quick] } },
  'GET /approvals': { body: { approvals: [approval] } },
  'GET /jobs': { body: { jobs: [] } },
  'POST /scopes/preview': { body: plan },
  'POST /scopes/approve': { status: 201, body: approval },
  'POST /scans': { status: 202, body: job },
};

const web = { scheme: 'https', status: 200, title: '<img src=x onerror=alert(1)>', headers: { server: 'nginx' } };
const endpoint = { id: 'e1', network_id: 'n', scheme: 'https', address: '10.0.0.5', port: 8443, url: 'https://10.0.0.5:8443/', state: 'open', web, first_seen: run.started_at, last_seen: run.started_at, last_checked: run.started_at, last_run_id: 'r1' };
const other = { ...endpoint, id: 'e2', port: 9443, url: 'https://10.0.0.5:9443/', web: { ...web, title: 'Wiki' } };
const wiki = { id: 'a1', name: 'Wiki', links: [], tags: ['docs'], bookmarked: false, created_at: run.started_at, updated_at: run.started_at };

function open(hash: string) {
  sessionStorage.setItem('netra-key', 'the-key');
  history.replaceState(null, '', '/#' + hash);
  render(<App />);
}
const sent = (calls: Call[], method: string, path: string) => calls.filter((c) => c.method === method && c.path === path);

test('the launch token leaves the address bar before anything else happens', async () => {
  const calls = fakeServer({});
  history.replaceState(null, '', '/#token=secret-token');
  const before = history.length;
  render(<App />);
  expect(location.href).not.toContain('secret-token');
  expect(history.length).toBe(before);
  await screen.findByRole('heading', { name: 'Overview' });
  expect(sent(calls, 'POST', '/session')).toHaveLength(1);
  expect(sent(calls, 'POST', '/session')[0]?.body).toEqual({ token: 'secret-token' });
  expect(JSON.stringify({ ...sessionStorage, ...localStorage })).not.toContain('secret-token');
  expect(calls.filter((c) => c.path !== '/session').every((c) => c.key === 'the-key')).toBe(true);
});

test('without a session it says how to get one and shows no data', async () => {
  const calls = fakeServer({});
  render(<App />);
  expect(await screen.findByText('netra open')).toBeTruthy();
  expect(screen.queryByRole('navigation')).toBeNull();
  expect(calls).toHaveLength(0);
});

test('a session that ends leads back to the closed page', async () => {
  fakeServer({ 'GET /status': { status: 401, body: { code: 'session', error: 'x' } } });
  open('/devices');
  expect(await screen.findByText('netra open')).toBeTruthy();
  expect(screen.queryByRole('navigation')).toBeNull();
  expect(sessionStorage.getItem('netra-key')).toBeNull();
});

test('a launch link pasted into a closed page opens it', async () => {
  const calls = fakeServer({});
  render(<App />);
  await screen.findByText('netra open');
  location.hash = '#token=pasted';
  expect(await screen.findByRole('navigation')).toBeTruthy();
  expect(location.href).not.toContain('pasted');
  expect(sent(calls, 'POST', '/session')[0]?.body).toEqual({ token: 'pasted' });
});

test('a scan that failed before it began says so', async () => {
  const failed = { ...job, state: 'failed', finished_at: run.started_at, error: 'another Netra process is scanning' };
  fakeServer({ ...scans, 'GET /status': { body: { ...status, jobs: [failed] } } });
  open('/scans');
  const a = await screen.findByRole('alert');
  expect(a.textContent).toContain('another Netra process is scanning');
  await userEvent.click(within(a).getByRole('button', { name: 'Dismiss' }));
  expect(screen.queryByRole('alert')).toBeNull();
});

test('what could not be loaded is not called empty', async () => {
  const broken = { status: 500, body: { code: 'internal', error: 'broken' } };
  fakeServer({ 'GET /runs': { body: page([run]) }, 'GET /findings': broken, 'GET /changes': broken });
  open('/overview');
  await screen.findByText('Latest scans');
  await waitFor(() => expect(screen.getAllByText('broken').length).toBeGreaterThan(1));
  expect(screen.queryByText(/No findings|No changes/)).toBeNull();
});

test('an emptied last page leads to the one before it', async () => {
  const runs = (c: Call) => {
    const offset = Number(new URLSearchParams(c.path.split('?')[1]).get('offset'));
    return { body: { schema_version: 1, items: offset ? [] : [run], total: 25, limit: 25, offset } };
  };
  let total = 26;
  fakeServer({ 'GET /changes': { body: page([]) }, 'GET /baselines': { body: { baselines: {} } }, 'DELETE /runs/r1': () => { total = 25; return { status: 204 }; },
    'GET /runs': (c) => (total === 26 ? { body: { schema_version: 1, items: [run], total, limit: 25, offset: Number(new URLSearchParams(c.path.split('?')[1]).get('offset')) } } : runs(c)) });
  open('/runs');
  await userEvent.click(await screen.findByRole('button', { name: 'Next' }));
  await screen.findByText('26 to 26 of 26');
  await userEvent.click(screen.getByRole('button', { name: /^More for the scan/ }));
  await userEvent.click(screen.getByRole('button', { name: /^Delete the scan/ }));
  await userEvent.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Delete' }));
  await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
  expect(await screen.findByRole('button', { name: /^More for the scan/ })).toBeTruthy();
  expect(screen.queryByText('No scans yet')).toBeNull();
});

test('a cut network map does not claim closed ports', async () => {
  const net = { id: 'n', identity: plan.network, last_run_at: run.started_at, devices: [device], services: [], endpoints: [], total_devices: 1, total_services: 501, total_endpoints: 0 };
  fakeServer({ 'GET /topology': { body: { networks: [net] } }, 'GET /services': { body: page([{ ...service, state: 'open' }]) } });
  open('/map');
  const d = await screen.findByRole('button', { name: /10\.0\.0\.5/ });
  expect(d.textContent).not.toContain('no open port');
  await userEvent.click(d);
  expect(await screen.findByText('redis')).toBeTruthy();
});

test('an approval made before a scan was refused is not repeated', async () => {
  const calls = fakeServer({ ...scans, 'POST /scans': { status: 429, body: { code: 'busy', error: 'too many jobs' } } });
  open('/scans');
  const d = await fillScope();
  await userEvent.click(within(d).getByRole('checkbox', { name: /I am authorised/ }));
  await userEvent.click(within(d).getByRole('button', { name: 'Approve and scan' }));
  expect((await screen.findByRole('alert')).textContent).toContain('too many jobs');
  await waitFor(() => expect(calls.filter((c) => c.path.startsWith('/approvals?')).length).toBeGreaterThan(1));
  expect(screen.queryByRole('dialog')).toBeNull();
  expect(sent(calls, 'POST', '/scopes/approve')).toHaveLength(1);
});

test('a used launch link is explained', async () => {
  fakeServer({ 'POST /session': { status: 401, body: { code: 'session', error: 'The link is not valid any more.' } } });
  history.replaceState(null, '', '/#token=old');
  render(<App />);
  expect(await screen.findByText(/not valid any more/)).toBeTruthy();
});

async function fillScope() {
  await screen.findByRole('option', { name: /eth0/ });
  await userEvent.selectOptions(screen.getByLabelText('Interface'), 'eth0');
  await userEvent.type(screen.getByLabelText('Targets'), '10.0.0.5, 10.0.0.6');
  await userEvent.click(screen.getByRole('button', { name: 'Preview' }));
  return screen.findByRole('dialog');
}

test('a preview sends no scan, and a scan needs the statement', async () => {
  const calls = fakeServer(scans);
  open('/scans');
  const dialog = await fillScope();
  expect(sent(calls, 'POST', '/scopes/preview')).toHaveLength(1);
  expect(within(dialog).getByText(/4 connection attempts/)).toBeTruthy();
  expect(within(dialog).getByText('A test warning')).toBeTruthy();
  const go = within(dialog).getByRole('button', { name: 'Approve and scan' });
  expect(go).toHaveProperty('disabled', true);
  expect(sent(calls, 'POST', '/scopes/approve')).toHaveLength(0);
  expect(sent(calls, 'POST', '/scans')).toHaveLength(0);
  await userEvent.click(within(dialog).getByRole('checkbox', { name: /I am authorised/ }));
  await userEvent.click(go);
  await waitFor(() => expect(sent(calls, 'POST', '/scans')).toHaveLength(1));
  expect(sent(calls, 'POST', '/scopes/approve')[0]?.body).toMatchObject({ digest: 'digest-1', acknowledgement: { authorized: true } });
  expect(sent(calls, 'POST', '/scans')[0]?.body).toEqual({ approval_id: 'ap1' });
});

test('leaving the dialog approves nothing', async () => {
  const calls = fakeServer(scans);
  open('/scans');
  await fillScope();
  await userEvent.click(screen.getByRole('button', { name: 'Cancel' }));
  await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
  expect(sent(calls, 'POST', '/scopes/approve')).toHaveLength(0);
});

test('interfaces Netra refuses cannot be chosen and say why', async () => {
  fakeServer(scans);
  open('/scans');
  const o = await screen.findByRole('option', { name: /tun0/ });
  expect(o).toHaveProperty('disabled', true);
  expect(o.textContent).toContain('a VPN tunnel');
});

test('errors of the API are shown as they are', async () => {
  fakeServer({ ...scans, 'POST /scopes/preview': { status: 400, body: { code: 'input', error: '8.8.8.8 is not inside 10.0.0.0/8' } } });
  open('/scans');
  await screen.findByRole('option', { name: /eth0/ });
  await userEvent.selectOptions(screen.getByLabelText('Interface'), 'eth0');
  await userEvent.type(screen.getByLabelText('Targets'), '8.8.8.8');
  await userEvent.click(screen.getByRole('button', { name: 'Preview' }));
  expect((await screen.findByRole('alert')).textContent).toContain('8.8.8.8 is not inside');
});

test('a running job shows progress and can be cancelled', async () => {
  const calls = fakeServer({ ...scans, 'GET /status': { body: { ...status, jobs: [job] } }, 'POST /jobs/j1/cancel': { status: 204 } });
  open('/scans');
  const bar = await screen.findByRole('progressbar');
  expect(bar.getAttribute('aria-valuenow')).toBe('1');
  await userEvent.click(screen.getByRole('button', { name: 'Cancel scan' }));
  expect(sent(calls, 'POST', '/jobs/j1/cancel')).toHaveLength(1);
});

test('no answer, untested and inferred are not shown as closed, gone or certain', async () => {
  fakeServer({ 'GET /devices': { body: page([device]) }, 'GET /services': { body: page([service]) } });
  open('/devices');
  expect(await screen.findByText('No answer')).toBeTruthy();
  expect(screen.queryByText(/offline|gone|down/i)).toBeNull();
  location.hash = '/services';
  expect(await screen.findByText('Not tested')).toBeTruthy();
  expect(screen.getByText(/Inferred from the port/)).toBeTruthy();
});

test('empty lists say what to do and invent nothing', async () => {
  fakeServer({ 'GET /devices': { body: page([]) } });
  open('/devices');
  expect(await screen.findByText(/No devices yet/)).toBeTruthy();
});

const registry = {
  'GET /endpoints': { body: page([endpoint, other]) }, 'GET /applications': { body: page([wiki]) },
  'GET /suggestions': { body: { suggestions: [{ endpoint_ids: ['e1', 'e2'], reason: 'they have the same title', confidence: 'inferred' }] } },
  'PUT /applications/a1/links/e1': { status: 204 },
};

test('hostile titles are text, and links open only after confirmation', async () => {
  fakeServer(registry);
  open('/applications');
  expect(await screen.findByText('<img src=x onerror=alert(1)>')).toBeTruthy();
  expect(document.querySelector('img')).toBeNull();
  expect(document.querySelector('a[href^="https://10.0.0.5"]')).toBeNull();
  await userEvent.click(screen.getAllByRole('button', { name: /^Open/ })[0] as HTMLElement);
  const link = within(await screen.findByRole('dialog')).getByRole('link', { name: /Open in a new tab/ });
  expect(link.getAttribute('href')).toBe('https://10.0.0.5:8443/');
  expect(link.getAttribute('rel')).toBe('noopener noreferrer');
});

test('unsafe addresses never become links', async () => {
  fakeServer({ ...registry, 'GET /endpoints': { body: page([{ ...endpoint, url: 'javascript:alert(1)' }]) } });
  open('/applications');
  await screen.findByText('<img src=x onerror=alert(1)>');
  expect(screen.queryByRole('button', { name: /^Open/ })).toBeNull();
});

test('endpoints are linked to an application only by the user', async () => {
  const calls = fakeServer(registry);
  open('/applications');
  expect(await screen.findByText(/they have the same title/)).toBeTruthy();
  expect(calls.filter((c) => c.method !== 'GET')).toHaveLength(0);
  await userEvent.click(screen.getAllByRole('button', { name: /^Assign/ })[0] as HTMLElement);
  const d = await screen.findByRole('dialog');
  await userEvent.selectOptions(within(d).getByLabelText('Application'), 'a1');
  await userEvent.type(within(d).getByLabelText('Environment'), 'test');
  await userEvent.click(within(d).getByRole('button', { name: 'Assign' }));
  await waitFor(() => expect(sent(calls, 'PUT', '/applications/a1/links/e1')[0]?.body).toEqual({ environment: 'test' }));
});

test('the schedules show why a schedule is paused and starts only on request', async () => {
  const s = { id: 'x1', name: 'Nightly', approval_id: 'ap1', interval_ns: 36e11, state: 'paused', reason: 'the route changed', created_at: run.started_at, missed: 2 };
  const calls = fakeServer({ 'GET /schedules': { body: { schedules: [s] } }, 'GET /schedules/events': { body: { events: [] } }, 'GET /approvals': { body: { approvals: [approval] } }, 'POST /monitor/start': { status: 204 } });
  open('/schedules');
  expect(await screen.findByText(/the route changed/)).toBeTruthy();
  expect(calls.filter((c) => c.method !== 'GET')).toHaveLength(0);
  await userEvent.click(screen.getByRole('button', { name: 'Start schedules' }));
  await waitFor(() => expect(sent(calls, 'POST', '/monitor/start')).toHaveLength(1));
});

test('a report hides addresses and names unless chosen', async () => {
  const calls = fakeServer({ 'GET /runs': { body: page([run]) }, 'POST /reports': { body: {} } });
  URL.createObjectURL = () => 'blob:x';
  URL.revokeObjectURL = () => undefined;
  open('/reports');
  await userEvent.click(await screen.findByRole('checkbox', { name: /Office/ }));
  await userEvent.click(screen.getByRole('button', { name: 'Preview' }));
  await waitFor(() => expect(sent(calls, 'POST', '/reports')[0]?.body).toEqual({ run_ids: ['r1'], format: 'json', addresses: false, names: false }));
});

const change = { id: 'c1', network_id: 'n', kind: 'unknown', subject: 'service', address: '10.0.0.5', port: 80, detail: 'was open; the later run did not test it', before_run_id: 'r0', after_run_id: 'r1', detected_at: run.started_at, acknowledged: false };
const finding = { id: 'f1', network_id: 'n', rule: 'plaintext-http', rule_revision: 1, level: 'info', title: 'Web page without encryption', address: '10.0.0.5', port: 80, run_id: 'r1', evidence_ids: [], evidence: 'E', confidence: 'observed', observed_at: run.started_at, applicability: 'A', limitation: 'L', recommendation: 'R', acknowledged: false, occurrences: 1 };
const everything = {
  ...scans, ...registry,
  'GET /devices': { body: page([device]) }, 'GET /services': { body: page([service]) }, 'GET /runs': { body: page([run]) }, 'GET /changes': { body: page([change]) }, 'GET /findings': { body: page([finding]) },
  'GET /summary': { body: { services: [{ name: 'redis', count: 1 }], levels: { info: 1 }, new: { devices: 0, services: 0, endpoints: 0 }, attention: 0, unnamed: 0 } },
  'GET /schedules': { body: { schedules: [] } }, 'GET /schedules/events': { body: { events: [] } }, 'GET /doctor': { body: { checks: [{ name: 'storage', ok: true, detail: 'fine' }] } },
  'GET /settings': { body: { version: { version: '1.0.0', commit: 'abc', go: 'go1', platform: 'linux/amd64' }, state_dir: '/x', port: 9878, budget: plan.budget, min_interval_ns: 9e11, adapter: { tool: 'nmap', installed: false, reason: 'import only' }, restart: true, saved: [{ name: 'attempts_per_second', value: '20', default: '20' }, { name: 'run_timeout', value: '10m', default: '10m' }] } },
  'GET /topology': { body: { networks: [{ id: 'n', identity: plan.network, last_run_at: run.started_at, devices: [device], services: [service], endpoints: [endpoint], total_devices: 1 }] } },
};

test('the network map says that it is logical', async () => {
  fakeServer(everything);
  open('/map');
  expect(await screen.findByText(/does not show cables, switches or access points/)).toBeTruthy();
});

test('partial runs and unknown changes are labelled', async () => {
  fakeServer(everything);
  open('/runs');
  expect(await screen.findByText('Partial')).toBeTruthy();
  location.hash = '/changes';
  expect(await screen.findByText('Unknown')).toBeTruthy();
  expect(screen.getByText(/the later run did not test it/)).toBeTruthy();
});

test.each(['overview', 'scans', 'runs', 'schedules', 'devices', 'services', 'applications', 'map', 'findings', 'changes', 'reports', 'settings', 'devices?at=10.0.0.5&network=n', 'runs?run=r1'])('%s has no detectable accessibility problem', async (p) => {
  fakeServer(everything);
  open('/' + p);
  await screen.findByRole('heading', { level: 1 });
  await waitFor(() => expect(screen.queryByText('Loading')).toBeNull());
  expect(document.title).toContain('Netra');
  const r = await axe.run(document.body, { rules: { 'color-contrast': { enabled: false } } }); // checked in a real browser
  expect(r.violations.map((v) => v.id + ': ' + v.nodes.map((n) => n.html).join(' '))).toEqual([]);
});

test('settings are changed only within what the server accepts', async () => {
  let ok = false;
  const calls = fakeServer({ ...everything, 'PUT /settings': () => (ok ? { status: 204 } : { status: 400, body: { code: 'input', error: 'attempts_per_second must be from 1 to 50' } }) });
  open('/settings');
  expect(await screen.findByText(/The saved settings differ/)).toBeTruthy();
  await userEvent.click(screen.getByRole('button', { name: 'Change' }));
  const d = await screen.findByRole('dialog');
  const field = within(d).getByLabelText('Attempts per second');
  await userEvent.clear(field);
  await userEvent.type(field, '500');
  await userEvent.click(within(d).getByRole('button', { name: 'Save' }));
  expect((await screen.findByRole('alert')).textContent).toContain('from 1 to 50');
  ok = true;
  await userEvent.clear(field);
  await userEvent.type(field, '5');
  await userEvent.click(within(d).getByRole('button', { name: 'Save' }));
  await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
  expect(sent(calls, 'PUT', '/settings').at(-1)?.body).toEqual({ attempts_per_second: '5' }); // only what changed
});

test('a network gets a name, and lists use it when there are several', async () => {
  const one = { id: 'n', identity: plan.network, last_run_at: run.started_at, name: 'Head office' };
  const calls = fakeServer({ ...everything, 'GET /networks': { body: { networks: [one, { ...one, id: 'm', name: '' }] } }, 'PUT /networks/n': { status: 204 } });
  open('/map');
  await userEvent.click(await screen.findByRole('button', { name: 'Name 10.0.0.0/24' }));
  await userEvent.type(screen.getByLabelText('Your name for this network'), 'Head office');
  await userEvent.click(screen.getByRole('button', { name: 'Save' }));
  await waitFor(() => expect(sent(calls, 'PUT', '/networks/n')[0]?.body).toEqual({ name: 'Head office' }));
  location.hash = '/devices';
  expect(await screen.findByRole('cell', { name: 'Head office' })).toBeTruthy();
});

test('a schedule that could never run is not offered', async () => {
  const soon = { ...approval, expires_at: new Date(Date.now() + 8 * 36e5).toISOString() };
  fakeServer({ 'GET /schedules': { body: { schedules: [] } }, 'GET /schedules/events': { body: { events: [] } }, 'GET /approvals': { body: { approvals: [soon] } } });
  open('/schedules');
  await userEvent.click(await screen.findByRole('button', { name: 'Add a schedule' }));
  await userEvent.type(screen.getByLabelText('Name'), 'Daily');
  await userEvent.selectOptions(screen.getByLabelText('Approval'), 'ap1');
  const enable = screen.getByRole('button', { name: 'Enable' });
  expect(enable).toHaveProperty('disabled', false);
  await userEvent.selectOptions(screen.getByLabelText('Repeat every'), '1440');
  expect(enable).toHaveProperty('disabled', true);
  expect(screen.getByRole('alert').textContent).toContain('ends before the first scan');
});

test('the menu says what each page is for', async () => {
  fakeServer({ ...everything, 'GET /status': { body: { ...status, open_findings: 2, open_changes: 3 } } });
  open('/overview');
  const menu = await screen.findByRole('navigation');
  expect(within(menu).getAllByRole('list').map((l) => within(l).getAllByRole('link').length)).toEqual([1, 3, 4, 3, 1]);
  for (const g of ['Scan', 'My network', 'Review']) expect(within(menu).getByRole('list', { name: g })).toBeTruthy();
  const link = await within(menu).findByRole('link', { name: 'Findings 2', description: 'Things worth checking' });
  expect(link.getAttribute('href')).toBe('#/findings');
  expect(within(menu).getByRole('link', { name: 'Changes 3' })).toBeTruthy();
});

test.each([['history', 'Past scans'], ['monitoring', 'Scheduled scans'], ['topology', 'Network map'], ['exposure', 'Findings']])('the former address %s still works', async (old, title) => {
  fakeServer(everything);
  open('/' + old);
  expect(await screen.findByRole('heading', { level: 1, name: title })).toBeTruthy();
  expect(screen.getByRole('link', { name: title, current: 'page' })).toBeTruthy();
});

test('a finding leads to its device, and the device to everything about it', async () => {
  const calls = fakeServer(everything);
  open('/findings');
  await userEvent.click(await screen.findByRole('link', { name: '10.0.0.5:80' }));
  const d = await screen.findByRole('dialog', { name: '10.0.0.5' });
  expect(new URLSearchParams(calls.find((c) => c.path.startsWith('/devices?'))?.path.split('?')[1]).get('search')).toBe('10.0.0.5\n'); // not 10.0.0.50
  for (const [name, page] of [['1 finding', 'findings'], ['1 change', 'changes'], ['1 service', 'services'], ['2 web pages', 'applications']] as const) {
    expect((await within(d).findByRole('link', { name })).getAttribute('href')).toBe(`#/${page}?at=10.0.0.5&network=n`);
  }
  await userEvent.click(within(d).getByRole('link', { name: '1 change' }));
  expect(await screen.findByRole('heading', { level: 1, name: 'Changes' })).toBeTruthy();
  expect(screen.queryByRole('dialog')).toBeNull();
  expect(screen.getByText(/Only 10\.0\.0\.5/)).toBeTruthy();
  await userEvent.click(screen.getByRole('link', { name: 'Show all' }));
  await waitFor(() => expect(screen.queryByText(/Only 10\.0\.0\.5/)).toBeNull());
});

test('the dialog of a linked device closes and stays closed', async () => {
  fakeServer(everything);
  open('/devices?at=10.0.0.5&network=n');
  await userEvent.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Close' }));
  expect(screen.queryByRole('dialog')).toBeNull();
  await userEvent.click(screen.getByRole('button', { name: 'Details of 10.0.0.5' }));
  expect(await screen.findByRole('dialog')).toBeTruthy();
});

test('an address that is none narrows nothing', async () => {
  fakeServer(everything);
  open('/findings?at=%3Cimg%20src%3Dx%3E');
  expect(await screen.findByText('Web page without encryption')).toBeTruthy();
  expect(screen.queryByText(/^Only/)).toBeNull();
});

test('a finished scan says what it found and where to look', async () => {
  const done = { ...job, id: 'j3', state: 'completed', finished_at: run.finished_at, run_id: 'r1' };
  const calls = fakeServer({ ...everything, 'GET /status': { body: { ...status, jobs: [done] } }, 'GET /runs/r1': { body: { ...run, state: 'completed', compared_with: 'r0' } } });
  open('/scans');
  const box = await screen.findByRole('status', { name: 'Scan finished' });
  const to = async (name: string) => (await within(box).findByRole('link', { name })).getAttribute('href');
  expect(await to('1 device answered')).toBe('#/devices?network=n');
  expect(await to('1 change')).toBe('#/changes?run=r1');
  expect(await to('1 finding')).toBe('#/findings?run=r1');
  expect(calls.some((c) => c.path.startsWith('/findings?') && c.path.includes('run=r1'))).toBe(true);
  await userEvent.click(within(box).getByRole('button', { name: 'Dismiss' }));
  expect(screen.queryByRole('status', { name: 'Scan finished' })).toBeNull();
});

test('a scan that ended early or was the first does not claim that nothing changed', async () => {
  const done = { ...job, id: 'j2', state: 'cancelled', finished_at: run.finished_at, run_id: 'r1' };
  fakeServer({ ...everything, 'GET /changes': { body: page([]) }, 'GET /status': { body: { ...status, jobs: [done] } }, 'GET /runs/r1': { body: { ...run, state: 'cancelled' } } });
  open('/scans');
  const box = await screen.findByRole('status', { name: 'Scan ended early' });
  expect(await within(box).findByText(/no earlier scan to compare with/)).toBeTruthy();
  expect(within(box).queryByText(/0 changes/)).toBeNull();
});

test('it is dark until another theme is chosen, and the choice stays', async () => {
  fakeServer(everything);
  open('/overview');
  await screen.findByRole('navigation');
  expect(document.documentElement.dataset['theme']).toBe('dark');
  await userEvent.click(screen.getByRole('button', { name: 'Use light colours' }));
  expect(document.documentElement.dataset['theme']).toBe('light');
  expect(localStorage.getItem('netra-theme')).toBe('light');
  expect(screen.getByRole('button', { name: 'Use dark colours' })).toBeTruthy();
});

test('the overview shows the counts of the whole database, in order', async () => {
  fakeServer({ ...everything, 'GET /summary': { body: { services: [{ name: 'http', count: 1200 }, { name: '', count: 3 }], levels: { attention: 1, info: 4 }, new: { devices: 0, services: 0, endpoints: 0 }, attention: 0, unnamed: 0 } } });
  open('/overview');
  const levels = await screen.findByRole('list', { name: 'Findings by level' });
  expect(within(levels).getAllByRole('listitem').map((l) => l.textContent)).toEqual(['Needs attention1', 'Worth a look0', 'For information4']);
  const services = screen.getByRole('list', { name: 'Open services by name' });
  expect(within(services).getAllByRole('listitem').map((l) => l.textContent)).toEqual(['http1200', 'Not identified3']);
});

test('the address map tells what answered from what did not, in words too', async () => {
  const d = (id: string, address: string, state: string, more = {}) => ({ ...device, id, address, state, ...more });
  fakeServer({ ...everything, 'GET /devices': { body: page([d('1', '10.0.0.5', 'reachable'), d('2', '10.0.0.9', 'unresponsive'), d('3', '10.0.0.9', 'reachable', { superseded: true }), d('4', '10.0.1.7', 'reachable', { network_id: 'm' })]) },
    'GET /networks': { body: { networks: [{ id: 'n', identity: plan.network, last_run_at: '2026-01-02T00:00:00Z' }, { id: 'm', identity: plan.network, last_run_at: '2026-01-01T00:00:00Z' }] } } });
  open('/overview');
  expect(await screen.findByText('1 answered, 1 without a current answer')).toBeTruthy(); // the network scanned last
  expect(document.querySelector('a[title^="10.0.0.5"]')?.getAttribute('href')).toBe('#/devices?at=10.0.0.5&network=n');
  await userEvent.selectOptions(screen.getByLabelText('Address range'), 'm 10.0.1');
  expect(await screen.findByText('1 answered')).toBeTruthy();
});

test('the colours of the night watch can be chosen instead of the terminal', async () => {
  fakeServer(everything);
  open('/settings');
  await userEvent.selectOptions(await screen.findByLabelText('Theme'), 'Night watch');
  expect(document.documentElement.dataset['theme']).toBe('night');
  await userEvent.click(screen.getByRole('button', { name: 'Use light colours' }));
  await userEvent.click(screen.getByRole('button', { name: 'Use dark colours' }));
  expect(document.documentElement.dataset['theme']).toBe('night'); // the switch goes back to the dark theme one had
});

test('before the first scan the overview shows where everything will be, and how to begin', async () => {
  const none = { body: page([]) };
  fakeServer({ ...everything, 'GET /runs': none, 'GET /devices': none, 'GET /services': none, 'GET /endpoints': none, 'GET /findings': none, 'GET /changes': none, 'GET /networks': { body: { networks: [] } }, 'GET /summary': { body: { services: [], levels: {}, new: { devices: 0, services: 0, endpoints: 0 }, attention: 0, unnamed: 0 } } });
  open('/overview');
  expect((await screen.findByRole('link', { name: 'Prepare the first scan' })).getAttribute('href')).toBe('#/scans');
  expect(await screen.findByText('No address has answered yet')).toBeTruthy();
  for (const name of ['Open services', 'Worth a look', 'Latest changes', 'Latest scans']) expect(screen.getByRole('heading', { level: 2, name })).toBeTruthy();
});

test('a service address opens the web page itself, and only where a web page answered', async () => {
  const at = (id: string, port: number, name: string, more = {}) => ({ ...service, id, port, state: 'open', hint: { name, confidence: 'observed' }, ...more });
  fakeServer({ ...everything, 'GET /services': { body: page([
    at('s1', 8080, 'http'), at('s2', 443, 'https'), at('s3', 22, 'ssh'),
    at('s4', 8000, 'http', { hint: { name: 'http', confidence: 'inferred' } }), at('s5', 81, 'http', { state: 'closed' }), at('s6', 82, 'http', { address: '10.0.0.5@evil.example' }),
  ]) } });
  open('/services');
  const web = await screen.findByRole('link', { name: 'http://10.0.0.5:8080 (opens in a new tab)' });
  expect(web.getAttribute('href')).toBe('http://10.0.0.5:8080/');
  expect(web.getAttribute('target')).toBe('_blank');
  expect(web.getAttribute('rel')).toBe('noopener noreferrer');
  expect(screen.getByRole('link', { name: 'https://10.0.0.5:443 (opens in a new tab)' }).getAttribute('href')).toBe('https://10.0.0.5/');
  expect(document.querySelectorAll('td a[target="_blank"]')).toHaveLength(2);
  expect(screen.getByText('10.0.0.5:22').closest('a')).toBeNull();
  expect(screen.getByRole('link', { name: 'Device of 10.0.0.5:22' }).getAttribute('href')).toBe('#/devices?at=10.0.0.5&network=n');
});

const identity = { ...plan.network, gateway: '10.0.0.1', gateway_mac: '02:00:00:00:00:01' };
const site = (id: string, name: string, network: string, more = {}) => ({ id, name, networks: [{ id: network, identity, last_run_at: run.started_at }], devices: 1, open_changes: 0, open_findings: 0, schedules_paused: 0, last_run_at: run.started_at, connected: false, ...more });
const office = site('p1', 'Office', 'n', { connected: true, open_findings: 16 });
const home = site('p2', 'Home', 'n2', { open_findings: 2 });
const here = [{ network_id: 'n', place_id: 'p1', identity }];
const sites = (more = {}) => ({ ...everything, 'GET /places': { body: { places: [office, home], here } }, ...more });
const picker = (name: RegExp) => screen.findByRole('button', { name });
const lists = ['/devices', '/services', '/endpoints', '/runs', '/changes', '/findings', '/summary', '/networks', '/topology', '/approvals', '/schedules', '/schedules/events', '/applications', '/suggestions'];
const strays = (calls: Call[], place: string) => calls.filter((c) => c.method === 'GET' && lists.includes(c.path.split('?')[0] ?? '') && new URLSearchParams(c.path.split('?')[1]).get('place') !== place).map((c) => c.path);

test.each(['overview', 'scans', 'runs', 'schedules', 'devices', 'services', 'applications', 'map', 'findings', 'changes', 'reports'])('%s asks for the chosen place only', async (name) => {
  const calls = fakeServer(sites());
  open('/' + name);
  await picker(/^Place: Office/); // the one this computer is connected to
  await waitFor(() => { expect(calls.some((c) => lists.includes(c.path.split('?')[0] ?? ''))).toBe(true); });
  expect(strays(calls, 'p1')).toEqual([]);
  calls.length = 0;
  await userEvent.click(await picker(/^Place: Office/));
  await userEvent.click(screen.getByRole('button', { name: /^Home/ }));
  await picker(/^Place: Home/);
  await waitFor(() => { expect(calls.some((c) => c.path.includes('place=p2'))).toBe(true); });
  expect(strays(calls, 'p2')).toEqual([]);
});

test('the choice stays, and a place that is gone is not kept', async () => {
  localStorage.setItem('netra-place', 'p2');
  sessionStorage.setItem('netra-place', 'p2');
  fakeServer(sites());
  open('/devices');
  await picker(/^Place: Home/);
  cleanup();
  fakeServer(sites({ 'GET /places': { body: { places: [{ ...office, connected: false }], here: [] } } }));
  open('/devices');
  await picker(/^Place: Office/); // the only one left
});

test('all places can be seen together, with the place of each record', async () => {
  const calls = fakeServer(sites());
  open('/devices');
  await userEvent.click(await picker(/^Place: Office/));
  calls.length = 0;
  await userEvent.click(screen.getByRole('button', { name: 'All places' }));
  expect(await screen.findByRole('columnheader', { name: 'Place' })).toBeTruthy();
  expect(screen.getByRole('cell', { name: 'Office' })).toBeTruthy();
  expect(calls.filter((c) => c.path.includes('place='))).toEqual([]);
});

test('a link to a record of another place goes to that place', async () => {
  fakeServer(sites());
  open('/devices?at=10.0.0.5&network=n2');
  await picker(/^Place: Home/);
});

test('counters are those of the place', async () => {
  fakeServer(sites({ 'GET /status': { body: { ...status, open_findings: 18 } } }));
  open('/overview');
  await picker(/^Place: Office/);
  expect(screen.getByRole('link', { name: 'Findings 16' })).toBeTruthy();
});

test('the result of a scan is shown in its own place only', async () => {
  const done = { ...job, id: 'elsewhere', state: 'completed', run_id: 'r1', finished_at: run.finished_at, network_id: 'n2' };
  fakeServer(sites({ 'GET /status': { body: { ...status, jobs: [done] } }, 'GET /runs/r1': { body: { ...run, network_id: 'n2' } } }));
  open('/overview');
  await userEvent.click(await picker(/^Place: Office/));
  expect(screen.queryByRole('status', { name: /^Scan/ })).toBeNull();
  await userEvent.click(screen.getByRole('button', { name: /^Home/ }));
  expect(await screen.findByRole('status', { name: 'Scan finished' })).toBeTruthy();
});

test('a scan of a new network asks where it belongs, and leads there', async () => {
  let places = [home];
  const calls = fakeServer(sites({
    'GET /places': () => ({ body: { places, here: [{ network_id: 'n', identity }] } }),
    'POST /scopes/approve': () => { places = [home, office]; return { status: 201, body: approval }; },
  }));
  open('/scans');
  await screen.findByRole('option', { name: /eth0/ });
  expect(screen.queryByLabelText('Name of the new place')).toBeNull();
  await userEvent.selectOptions(screen.getByLabelText('Interface'), 'eth0');
  await userEvent.type(screen.getByLabelText('Targets'), '10.0.0.5');
  expect(screen.getByRole<HTMLButtonElement>('button', { name: 'Preview' }).disabled).toBe(true); // it has no name yet
  await userEvent.type(screen.getByLabelText('Name of the new place'), 'Office');
  await userEvent.click(screen.getByRole('button', { name: 'Preview' }));
  const dialog = within(await screen.findByRole('dialog'));
  expect(dialog.getByText('Office, a new place')).toBeTruthy();
  await userEvent.click(dialog.getByLabelText(/I am authorised/));
  await userEvent.click(dialog.getByRole('button', { name: 'Approve and scan' }));
  await picker(/^Place: Office/);
  expect(sent(calls, 'POST', '/scopes/approve')[0]?.body).toMatchObject({ place: { name: 'Office' } });
});

test('a new network can join a place there is', async () => {
  const calls = fakeServer(sites({ 'GET /places': { body: { places: [home], here: [{ network_id: 'n', identity }] } } }));
  open('/scans');
  await screen.findByRole('option', { name: /eth0/ });
  await userEvent.selectOptions(screen.getByLabelText('Interface'), 'eth0');
  await userEvent.type(screen.getByLabelText('Targets'), '10.0.0.5');
  await userEvent.click(screen.getByLabelText('Another network of a place I have'));
  await userEvent.selectOptions(screen.getByLabelText('Place'), 'Home');
  await userEvent.click(screen.getByRole('button', { name: 'Preview' }));
  const dialog = within(await screen.findByRole('dialog'));
  await userEvent.click(dialog.getByLabelText(/I am authorised/));
  await userEvent.click(dialog.getByRole('button', { name: 'Approve only' }));
  await waitFor(() => { expect(sent(calls, 'POST', '/scopes/approve')[0]?.body).toMatchObject({ place: { id: 'p2' } }); });
});

test('a known network says where it belongs and does not ask', async () => {
  fakeServer(sites());
  open('/scans');
  await screen.findByRole('option', { name: /eth0/ });
  await userEvent.selectOptions(screen.getByLabelText('Interface'), 'eth0');
  expect(screen.getByText(/This network belongs to/).textContent).toContain('Office');
  expect(screen.queryByLabelText('Name of the new place')).toBeNull();
});

test('places are renamed, and networks moved', async () => {
  const calls = fakeServer(sites({ 'PUT /places/p1': { status: 204 }, 'PUT /networks/n2/place': { status: 204 } }));
  open('/overview');
  await userEvent.click(await picker(/^Place: Office/));
  await userEvent.click(screen.getByRole('button', { name: 'Edit places' }));
  const dialog = within(await screen.findByRole('dialog', { name: 'Places' }));
  const name = dialog.getByLabelText('Name of Office');
  await userEvent.clear(name);
  await userEvent.type(name, 'Head office');
  await userEvent.click(dialog.getByRole('button', { name: 'Save the name Head office' }));
  await userEvent.selectOptions(dialog.getAllByLabelText(/^Place of 10\.0\.0\.0/)[1] as HTMLElement, 'Office');
  await waitFor(() => { expect(sent(calls, 'PUT', '/networks/n2/place')[0]?.body).toEqual({ id: 'p1' }); });
  expect(sent(calls, 'PUT', '/places/p1')[0]?.body).toEqual({ name: 'Head office' });
});

test('the overview says where one is, and what to do next', async () => {
  fakeServer(sites({ 'GET /summary': { body: { services: [], levels: { attention: 2 }, new: { devices: 3, services: 0, endpoints: 0 }, attention: 2, unnamed: 12 } } }));
  open('/overview');
  expect(await screen.findByText('You are connected here now')).toBeTruthy();
  const next = within(await screen.findByRole('list', { name: 'What to do next' }));
  expect(next.getAllByRole('listitem').map((l) => l.textContent)).toEqual([
    expect.stringMatching(/^2 findings need attention/), expect.stringMatching(/^3 devices are new since the last scan/), expect.stringMatching(/^12 devices have no name yet/),
  ]);
  await userEvent.click(await picker(/^Place: Office/));
  await userEvent.click(screen.getByRole('button', { name: /^Home/ }));
  expect(await screen.findByText(/You are connected to Office\. Addresses here may open other machines/)).toBeTruthy();
});

test('a network that cannot be told yet is not taken for a new one', async () => {
  let known = false;
  fakeServer(sites({ 'GET /places': () => ({ body: { places: [office], here: known ? here : [{ identity: { ...identity, gateway_mac: '' } }] } }) }));
  open('/scans');
  await screen.findByRole('option', { name: /eth0/ });
  await userEvent.selectOptions(screen.getByLabelText('Interface'), 'eth0');
  await userEvent.type(screen.getByLabelText('Targets'), '10.0.0.5');
  expect(screen.queryByLabelText('Name of the new place')).toBeNull();
  expect(screen.getByText(/cannot tell yet which network this is/)).toBeTruthy();
  expect(screen.getByRole<HTMLButtonElement>('button', { name: 'Preview' }).disabled).toBe(true);
  known = true;
  await userEvent.click(screen.getByRole('button', { name: 'Check again' }));
  expect(await screen.findByText(/This network belongs to/)).toBeTruthy();
  expect(screen.getByRole<HTMLButtonElement>('button', { name: 'Preview' }).disabled).toBe(false);
});
