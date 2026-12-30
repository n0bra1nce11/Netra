import type { Status } from './types';

const base = '/api/v1';
const keyName = 'netra-key';

/** A refusal by the API, with the text Netra wrote for the user. */
export class ApiError extends Error {
  readonly code: string;
  constructor(message: string, code: string) {
    super(message);
    this.code = code;
  }
}

let onSessionEnd: () => void = () => undefined;

export function watchSession(f: () => void) {
  onSessionEnd = f;
  return () => {
    onSessionEnd = () => undefined;
  };
}

/** Takes the one-time token out of the address, before anything can see it. */
export function takeToken(): string | null {
  const m = /^#token=([^&]+)$/.exec(location.hash);
  if (!m?.[1]) return null;
  history.replaceState(null, '', location.pathname);
  return m[1];
}

export const hasKey = () => sessionStorage.getItem(keyName) !== null;

async function call(method: string, path: string, init: RequestInit = {}): Promise<Response> {
  const headers = new Headers(init.headers);
  const key = sessionStorage.getItem(keyName);
  if (key) headers.set('X-Netra-Key', key);
  let r: Response;
  try {
    r = await fetch(base + path, { ...init, method, headers, credentials: 'same-origin', cache: 'no-store', redirect: 'error' });
  } catch (e) {
    if (init.signal?.aborted) throw e;
    throw new ApiError('Netra does not answer. If it was stopped, start it again with: netra open', 'offline');
  }
  if (r.ok) return r;
  let message = `Netra answered with status ${r.status}.`;
  let code = 'unexpected';
  try {
    const p = (await r.json()) as { error?: unknown; code?: unknown };
    if (typeof p.error === 'string') message = p.error;
    if (typeof p.code === 'string') code = p.code;
  } catch {
    // The answer was not from the API; the status has to do.
  }
  if (r.status === 401 && path !== '/session') {
    sessionStorage.removeItem(keyName);
    onSessionEnd();
  }
  throw new ApiError(message, code);
}

export async function login(token: string) {
  const r = await call('POST', '/session', { body: JSON.stringify({ token }), headers: { 'Content-Type': 'application/json' } });
  const { key } = (await r.json()) as { key: string };
  sessionStorage.setItem(keyName, key);
}

export async function logout() {
  await call('DELETE', '/session');
  sessionStorage.removeItem(keyName);
  onSessionEnd();
}

export async function get<T>(path: string, signal?: AbortSignal): Promise<T> {
  const r = await call('GET', path, signal ? { signal } : {});
  return (await r.json()) as T;
}

export async function send<T = undefined>(method: 'POST' | 'PUT' | 'DELETE', path: string, body?: unknown): Promise<T> {
  // Every POST and PUT carries JSON, an empty document if there is nothing to say.
  const init: RequestInit = method === 'DELETE' ? {} : { body: JSON.stringify(body ?? {}), headers: { 'Content-Type': 'application/json' } };
  const r = await call(method, path, init);
  return (r.status === 204 ? undefined : await r.json()) as T;
}

export async function sendFile<T>(path: string, file: Blob): Promise<T> {
  const r = await call('POST', path, { body: file, headers: { 'Content-Type': 'application/xml' } });
  return (await r.json()) as T;
}

export async function download(path: string, body: unknown): Promise<{ blob: Blob; name: string }> {
  const r = await call('POST', path, { body: JSON.stringify(body), headers: { 'Content-Type': 'application/json' } });
  const name = /filename="([\w.-]+)"/.exec(r.headers.get('Content-Disposition') ?? '')?.[1] ?? 'netra-report';
  return { blob: await r.blob(), name };
}

/** Reads the status stream until it ends. A stream made with fetch can carry
 * the key as a header, so no credential is ever part of an address. */
export async function stream(onStatus: (s: Status) => void, signal: AbortSignal) {
  const r = await call('GET', '/events', { signal });
  const reader = r.body?.pipeThrough(new TextDecoderStream()).getReader();
  if (!reader) return;
  let rest = '';
  for (;;) {
    const { done, value } = await reader.read();
    if (done) return;
    rest += value;
    const messages = rest.split('\n\n');
    rest = messages.pop() ?? '';
    for (const m of messages) {
      const data = m.split('\n').find((l) => l.startsWith('data: '));
      if (data) onStatus(JSON.parse(data.slice(6)) as Status);
    }
  }
}

export function query(path: string, params: Record<string, string | number | undefined>) {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== '') q.set(k, String(v));
  const s = q.toString();
  return s ? `${path}?${s}` : path;
}
