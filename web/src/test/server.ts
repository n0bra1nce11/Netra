import { vi } from 'vitest';
import type { Approval, Device, Job, Plan, Run, Service, Status } from '../api/types';

export interface Call {
  method: string;
  path: string;
  body: unknown;
  key: string | null;
}

type Reply = { status?: number; body?: unknown } | ((c: Call) => { status?: number; body?: unknown });

export const status: Status = {
  schema_version: 1, version: 'test', pid: 1, monitoring: false, jobs: [], storage: { used_bytes: 1048576, limit_bytes: 2147483648, backup_bytes: 0 },
  open_changes: 0, open_findings: 0, schedules_enabled: 0, schedules_paused: 0,
};

/** A stand-in for Netra's API. Anything not set up answers 404. */
export function fakeServer(routes: Record<string, Reply>) {
  const calls: Call[] = [];
  const all: Record<string, Reply> = {
    'GET /status': { body: status },
    'GET /places': { body: { places: [], here: [] } },
    'POST /session': { body: { key: 'the-key', expires_at: '2030-01-01T00:00:00Z' } },
    ...routes,
  };
  vi.stubGlobal('fetch', async (url: string, init: RequestInit = {}) => {
    await Promise.resolve();
    const method = init.method ?? 'GET';
    const path = url.replace(/^\/api\/v1/, '');
    const c: Call = { method, path, body: typeof init.body === 'string' ? (JSON.parse(init.body) as unknown) : undefined, key: new Headers(init.headers).get('X-Netra-Key') };
    calls.push(c);
    if (path === '/events') return new Response(null, { status: 503 });
    const r = all[`${method} ${path}`] ?? all[`${method} ${path.split('?')[0] ?? ''}`];
    const { status: code = r ? 200 : 404, body } = (typeof r === 'function' ? r(c) : r) ?? { body: { code: 'absent', error: 'not set up' } };
    return new Response(code === 204 ? null : JSON.stringify(body ?? {}), { status: code, headers: { 'Content-Type': 'application/json' } });
  });
  return calls;
}

export const page = <T,>(items: T[]) => ({ schema_version: 1, items, total: items.length, limit: 100, offset: 0 });

export const plan: Plan = {
  schema_version: 1, name: 'Office', network: { interface: 'eth0', interface_index: 2, prefix: '10.0.0.0/24' }, network_id: 'n', source: '10.0.0.2', routed: false,
  targets: [{ address: '10.0.0.5' }, { address: '10.0.0.6' }], profile: 'quick', ports: [80, 443], methods: ['tcp-connect', 'http'],
  budget: { max_addresses: 256, max_concurrent: 32, attempts_per_second: 20, connect_timeout_ns: 1e9, probe_timeout_ns: 3e9, run_timeout_ns: 6e11 },
  estimate: { connect_attempts: 4, max_probe_attempts: 8, retries: 0, adapter_attempts: 0, minimum_duration_ns: 1e9, likely_truncated: false }, warnings: ['A test warning'], digest: 'digest-1',
};
export const approval: Approval = {
  id: 'ap1', plan, acknowledgement: { authorized: true, valid_for_ns: 1 }, approved_at: '2026-01-01T00:00:00Z', expires_at: '2099-01-01T00:00:00Z', digest: 'x', revoked: false,
};
export const job: Job = { id: 'j1', kind: 'scan', state: 'running', started_at: '2026-01-01T00:00:00Z', planned: 4, attempted: 1, found: 0, approval_id: 'ap1' };
export const run: Run = {
  id: 'r1', source: 'native', state: 'partial', started_at: '2026-01-01T00:00:00Z', finished_at: '2026-01-01T00:01:00Z', network_id: 'n', profile: 'quick', scope_name: 'Office', observations: 3,
  coverage: { interface: 'eth0', vantage: '10.0.0.2 on eth0', methods: ['tcp-connect'], ports: [80, 443], planned: 4, attempted: 2, truncated: true, reason: 'cancelled', targets: [{ address: '10.0.0.5', host_state: 'reachable', open: [80], untested: [443] }] },
};
export const device: Device = {
  id: 'd1', network_id: 'n', address: '10.0.0.5', state: 'unresponsive', reviewed: false, first_seen: '2026-01-01T00:00:00Z', last_seen: '2026-01-01T00:00:00Z', last_checked: '2026-01-02T00:00:00Z',
};
export const service: Service = {
  id: 's1', network_id: 'n', device_id: 'd1', address: '10.0.0.5', port: 6379, protocol: 'tcp', state: 'untested', hint: { name: 'redis', confidence: 'inferred', basis: 'port' }, reviewed: false,
  first_seen: '2026-01-01T00:00:00Z', last_seen: '2026-01-01T00:00:00Z', last_checked: '2026-01-01T00:00:00Z', last_run_id: 'r1',
};
