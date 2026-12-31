import { useState } from 'react';
import type { Device, Level, Network, Page, Summary } from '../api/types';
import { count } from './format';
import { to } from './links';
import { LevelMark } from './states';
import { Empty } from './ui';

/** A share of a whole. The words beside it say the same. */
export function Meter({ part, whole }: { part: number; whole: number }) {
  return (
    <span aria-hidden="true" className="block h-1.5 w-full overflow-hidden rounded-full bg-track">
      <span className="block h-full rounded-full bg-accent" style={{ width: `${whole ? Math.min(100, (part / whole) * 100) : 0}%` }} />
    </span>
  );
}

const levels: [Level, string][] = [['attention', 'bg-serious'], ['review', 'bg-warning'], ['info', 'bg-neutral']];

/** How many current findings there are of each level. */
export function Levels({ summary }: { summary: Summary }) {
  const of = (l: Level) => summary.levels[l] ?? 0;
  const any = levels.some(([l]) => of(l) > 0);
  return (
    <div>
      <div aria-hidden="true" className="flex h-3 gap-0.5 overflow-hidden rounded-sm bg-panel">
        {any ? levels.map(([l, colour]) => of(l) > 0 && <span key={l} className={`min-w-1.5 ${colour}`} style={{ flexGrow: of(l), flexBasis: 0 }} />) : <span className="grow bg-track" />}
      </div>
      <ul aria-label="Findings by level" className="mt-3 flex flex-wrap gap-x-6 gap-y-2 text-sm">
        {levels.map(([l]) => <li key={l} className="flex items-center gap-2"><LevelMark level={l} /><span className="mono text-base font-semibold">{of(l)}</span></li>)}
      </ul>
    </div>
  );
}

/** The services that are open now, the most common first. */
export function Ranking({ summary: { services } }: { summary: Summary }) {
  const most = services[0]?.count ?? 0;
  if (!services.length) return <Empty title="No open services" />;
  return (
    <div className="px-4 py-4">
      <ul aria-label="Open services by name" className="space-y-2.5 text-sm">
        {services.slice(0, 7).map(({ name, count: n }) => (
          <li key={name} className="grid grid-cols-[minmax(0,7rem)_1fr_3rem] items-center gap-3">
            <span className="truncate" title={name}>{name || 'Not identified'}</span><Meter part={n} whole={most} /><span className="mono text-right font-semibold">{n}</span>
          </li>
        ))}
      </ul>
      {services.length > 7 && <p className="mt-3 text-xs text-soft">And {count(services.length - 7, 'more name', 'more names')}.</p>}
    </div>
  );
}

const answered = (d: Device) => d.state === 'reachable';

/** The 256 addresses around the devices, each in its place. The cells are a
 * short way for the mouse; the sentence and the device list say the same. */
export function AddressMap({ devices: p, networks }: { devices: Page<Device>; networks: Network[] }) {
  const [picked, setPicked] = useState('');
  const ranges = new Map<string, Device[]>();
  for (const d of p.items) {
    if (d.superseded) continue;
    const key = `${d.network_id} ${d.address.split('.').slice(0, 3).join('.')}`;
    ranges.set(key, [...(ranges.get(key) ?? []), d]);
  }
  const net = (key: string) => networks.find((n) => n.id === key.split(' ')[0]);
  // The network scanned last comes first, and in it the fullest range.
  const keys = [...ranges.keys()].sort((a, b) => (net(b)?.last_run_at ?? '').localeCompare(net(a)?.last_run_at ?? '') || (ranges.get(b)?.length ?? 0) - (ranges.get(a)?.length ?? 0));
  const key = ranges.has(picked) ? picked : keys[0];
  if (!key) return <Empty title="No devices yet" />;
  const base = key.split(' ')[1] ?? '';
  const here = ranges.get(key) ?? [];
  const at = new Map(here.map((d) => [Number(d.address.split('.')[3]), d]));
  const up = here.filter(answered).length;
  const nameOf = (k: string) => `${k.split(' ')[1] ?? ''}.0 to .255${net(k)?.name ? `, ${net(k)?.name ?? ''}` : networks.length > 1 ? ` on ${net(k)?.identity.interface ?? 'another network'}` : ''}`;
  return (
    <div className="px-4 py-4">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2 text-sm">
        <p className="font-medium">{[up && `${up} answered`, here.length > up && `${here.length - up} without a current answer`].filter(Boolean).join(', ')}</p>
        {keys.length > 1 ? (
          <select aria-label="Address range" value={key} onChange={(e) => { setPicked(e.target.value); }} className="mono min-h-9 max-w-full rounded-md border border-control bg-panel px-2 text-sm">
            {keys.map((k) => <option key={k} value={k}>{nameOf(k)}</option>)}
          </select>
        ) : <span className="mono text-soft">{nameOf(key)}</span>}
      </div>
      <div aria-hidden="true" className="grid grid-cols-16 gap-1 sm:grid-cols-32 sm:gap-[3px]">
        {Array.from({ length: 256 }, (_, i) => {
          const d = at.get(i);
          const look = 'block aspect-square rounded-[3px]';
          return d ? <a key={i} tabIndex={-1} href={to('devices', { at: d.address, network: d.network_id })} title={`${d.address}${d.label ? `, ${d.label}` : ''}: ${answered(d) ? 'answered' : 'no current answer'}`} className={`${look} hover:outline-2 hover:outline-offset-1 hover:outline-ink ${answered(d) ? 'bg-accent' : 'border-2 border-accent'}`} />
            : <span key={i} title={`${base}.${i}: nothing recorded`} className={`${look} bg-track`} />;
        })}
      </div>
      <p className="mt-3 flex flex-wrap gap-x-5 gap-y-1 text-xs text-soft">
        <span className="flex items-center gap-1.5"><span aria-hidden="true" className="size-3 rounded-[3px] bg-accent" />Answered</span>
        <span className="flex items-center gap-1.5"><span aria-hidden="true" className="size-3 rounded-[3px] border-2 border-accent" />No current answer</span>
        <span className="flex items-center gap-1.5"><span aria-hidden="true" className="size-3 rounded-[3px] bg-track" />Nothing recorded, which does not mean unused</span>
      </p>
      {p.total > p.items.length && <p className="mt-3 text-xs text-soft">Drawn from the first {p.items.length} of {p.total} devices.</p>}
    </div>
  );
}
