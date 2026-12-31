export function when(t: string | undefined) {
  if (!t || t.startsWith('0001-')) return '–';
  const d = new Date(t);
  return Number.isNaN(d.getTime()) ? '–' : d.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
}

/** A time in few characters, for where the full one stands in the title. */
export function brief(t: string | undefined) {
  const d = new Date(t ?? '');
  return Number.isNaN(d.getTime()) ? '–' : d.toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}

export function duration(ns: number) {
  if (ns < 1e9) return 'less than a second';
  const s = Math.round(ns / 1e9);
  if (s < 90) return `${s} s`;
  const m = Math.round(s / 60);
  if (m < 90 && m !== 60) return `${m} min`;
  const h = Math.round((s / 3600) * 10) / 10;
  if (h === 1) return '1 hour';
  return h < 48 ? `${h} hours` : `${Math.round(h / 2.4) / 10} days`;
}

export function bytes(n: number) {
  if (n < 1024 * 1024) return `${Math.round(n / 1024)} KiB`;
  if (n < 1024 ** 3) return `${(n / 1024 / 1024).toFixed(1)} MiB`;
  return `${(n / 1024 ** 3).toFixed(1)} GiB`;
}

export const count = (n: number, one: string, many = one + 's') => `${n} ${n === 1 ? one : many}`;

export const where = (x: { address: string; port?: number; hostname?: string }) =>
  (x.address || 'Whole scan') + (x.port ? `:${x.port}` : '') + (x.hostname ? ` (${x.hostname})` : '');

/** The address of an endpoint if it is safe to open: HTTP or HTTPS, without
 * credentials, and to exactly the host and port that were observed. */
export function safeUrl(e: { url: string; scheme: string; address: string; hostname?: string; port: number }): string | undefined {
  try {
    const u = new URL(e.url);
    const port = u.port === '' ? (u.protocol === 'https:' ? 443 : 80) : Number(u.port);
    const host = e.hostname && e.hostname !== '' ? e.hostname : e.address;
    if (u.protocol !== `${e.scheme}:` || !['http:', 'https:'].includes(u.protocol) || u.username || u.password || u.hostname !== host || port !== e.port) return undefined;
    return u.href;
  } catch {
    return undefined;
  }
}
