import { useContext, useEffect, useRef, useState, useSyncExternalStore, type ComponentType } from 'react';
import { hasKey, login, takeToken, watchSession } from '../api/client';
import { messageOf } from '../api/hooks';
import { Icon } from '../components/icons';
import { PlaceMark, PlaceMenu } from '../components/PlaceMenu';
import { State } from '../components/states';
import { Button, Loading } from '../components/ui';
import { Applications } from '../pages/Applications';
import { Changes } from '../pages/Changes';
import { Devices } from '../pages/Devices';
import { Findings } from '../pages/Findings';
import { NetworkMap } from '../pages/NetworkMap';
import { Overview } from '../pages/Overview';
import { Reports } from '../pages/Reports';
import { Runs } from '../pages/Runs';
import { Scans } from '../pages/Scans';
import { Schedules } from '../pages/Schedules';
import { Services } from '../pages/Services';
import { Settings } from '../pages/Settings';
import { Live, LiveProvider } from './live';
import { PlaceProvider } from './place';
import { usePlaces } from './placeContext';
import { applyTheme, switchTheme, useDark } from './theme';

interface Entry {
  id: string;
  name: string;
  about: string;
  page: ComponentType;
}

// Grouped by the question a person has: look at my network, what is on it, and
// what needs attention.
const pages: { group?: string; items: Entry[] }[] = [
  { items: [{ id: 'overview', name: 'Overview', about: 'The latest at a glance', page: Overview }] },
  { group: 'Scan', items: [
    { id: 'scans', name: 'New scan', about: 'Look at a network now', page: Scans },
    { id: 'runs', name: 'Past scans', about: 'Results, compare, baseline', page: Runs },
    { id: 'schedules', name: 'Scheduled scans', about: 'Repeat a scan regularly', page: Schedules },
  ] },
  { group: 'My network', items: [
    { id: 'devices', name: 'Devices', about: 'What answered', page: Devices },
    { id: 'services', name: 'Services', about: 'Open ports and programs', page: Services },
    { id: 'applications', name: 'Applications', about: 'Web pages and their owners', page: Applications },
    { id: 'map', name: 'Network map', about: 'A picture of it all', page: NetworkMap },
  ] },
  { group: 'Review', items: [
    { id: 'findings', name: 'Findings', about: 'Things worth checking', page: Findings },
    { id: 'changes', name: 'Changes', about: 'What is different now', page: Changes },
    { id: 'reports', name: 'Reports', about: 'Export and share', page: Reports },
  ] },
  { items: [{ id: 'settings', name: 'Settings', about: 'Limits, theme, self-check', page: Settings }] },
];
const all = pages.flatMap((g) => g.items);
const first = all[0] as Entry;
// Addresses of version 1.0, which may be bookmarked.
const former: Record<string, string> = { history: 'runs', monitoring: 'schedules', topology: 'map', exposure: 'findings' };

const watchHash = (f: () => void) => {
  addEventListener('hashchange', f);
  return () => {
    removeEventListener('hashchange', f);
  };
};

function Mark() {
  return (
    <svg aria-hidden="true" viewBox="0 0 32 32" className="size-8 shrink-0">
      <path d="M3 16c4.5-6.5 8.5-9 13-9s8.5 2.5 13 9c-4.5 6.5-8.5 9-13 9S7.5 22.5 3 16Z" fill="none" stroke="currentColor" strokeWidth="2" className="text-bright" />
      <circle cx="16" cy="16" r="3.5" className="fill-signal" />
      <path d="M16 7v5M16 20v5M12 16H4.5M27.5 16H20" className="stroke-signal" strokeWidth="1.5" />
    </svg>
  );
}

function Shell() {
  const hash = useSyncExternalStore(watchHash, () => location.hash);
  const { status, offline } = useContext(Live);
  const { places, place, ready } = usePlaces();
  const main = useRef<HTMLElement>(null);
  const [menu, setMenu] = useState(false);
  const asked = /^#\/([a-z]+)/.exec(hash)?.[1] ?? '';
  const { id, name: title, page: Page } = all.find((p) => p.id === (former[asked] ?? asked)) ?? first;
  const shown = useRef(hash);
  useEffect(() => {
    document.title = `${title} – Netra`;
    if (shown.current !== hash) { // a new page starts at its heading, for the keyboard and for screen readers
      shown.current = hash;
      window.scrollTo(0, 0);
      main.current?.querySelector('h1')?.focus();
    }
  }, [hash, title]);
  const dark = useDark();
  const group = pages.find((g) => g.items.some((p) => p.id === id))?.group;
  const job = status?.jobs.find((j) => j.state === 'running');
  const running = status?.jobs.filter((j) => j.state === 'running' || j.state === 'queued').length ?? 0;
  const badge: Record<string, number | undefined> = { scans: running, changes: (place ?? status)?.open_changes, findings: (place ?? status)?.open_findings, schedules: (place ?? status)?.schedules_paused };
  return (
    <div className="min-h-dvh md:grid md:grid-cols-[15.5rem_minmax(0,1fr)]">
      <button type="button" onClick={() => { main.current?.focus(); }} className="sr-only focus:not-sr-only focus:absolute focus:z-10 focus:m-2 focus:rounded-md focus:bg-panel focus:px-3 focus:py-2">Skip to content</button>
      <header className="border-rail-line bg-rail text-rail-ink md:sticky md:border-r md:top-0 md:flex md:h-dvh md:flex-col">
        <div className="flex items-center gap-2.5 px-4 py-3.5">
          <Mark />
          <span className="text-lg font-semibold tracking-tight text-bright">Netra</span>
          <button type="button" aria-expanded={menu} aria-controls="menu" onClick={() => { setMenu(!menu); }} className="ml-auto min-h-9 border border-rail-ink px-3 text-sm md:hidden">Menu</button>
        </div>
        <div id="menu" className={`${menu ? '' : 'hidden'} md:flex md:min-h-0 md:flex-1 md:flex-col md:overflow-y-auto`}>
        <PlaceMenu onChosen={() => { setMenu(false); }} />
        <nav aria-label="Pages" className="px-2 pb-4">
          {pages.map((g, i) => (
            <div key={i} className={i ? 'mt-4' : ''}>
              {g.group && <p id={`nav-${i}`} className="px-2.5 pb-1 text-xs font-semibold text-signal">{g.group}</p>}
              <ul aria-labelledby={g.group && `nav-${i}`}>
                {g.items.map(({ id: p, name, about }) => (
                  // The description is read out and shown on hover; the list itself stays short.
                  <li key={p} title={about} className="has-[a[aria-current=page]]:bg-rail-on hover:bg-rail-on">
                    <a href={'#/' + p} aria-describedby={`nav-${p}-about`} aria-current={p === id ? 'page' : undefined} onClick={() => { setMenu(false); }}
                      className="group flex min-h-8 items-center gap-2 px-2.5 py-1 text-sm focus-visible:-outline-offset-2 aria-[current=page]:font-semibold aria-[current=page]:text-bright">
                      <span aria-hidden="true" className="invisible text-signal group-aria-[current=page]:visible">&gt;</span>
                      {name}{' '}
                      {badge[p] ? <span className="ml-auto font-bold text-badge"><span aria-hidden="true">[</span>{badge[p]}<span aria-hidden="true">]</span></span> : null}
                    </a>
                    <span id={`nav-${p}-about`} hidden>{about}</span>
                  </li>
                ))}
              </ul>
            </div>
          ))}
        </nav>
        </div>
        <p className={`${menu ? '' : 'hidden'} border-t border-rail-line px-4 py-3 text-xs md:block`}>
          {status ? <State look={status.monitoring ? 'good' : 'open'}>{status.monitoring ? 'Schedules are on' : 'Schedules are off'}</State> : 'Connecting'}
        </p>
      </header>
      <div className="min-w-0">
      <section aria-label="Shortcuts" className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 border-b border-line bg-panel px-4 py-2 md:sticky md:top-0 md:z-10 md:px-8">
        <p className="flex flex-wrap items-center gap-x-2 text-sm text-soft">{places.length > 0 && <><PlaceMark place={place} /><span>{place?.name ?? 'All places'}</span> <span aria-hidden="true">/</span> </>}{group ? <>{group} <span aria-hidden="true">/</span> </> : null}<span className="font-semibold text-ink">{title}</span></p>
        <div className="flex items-center gap-2">
          {job && <a href="#/scans" className="inline-flex min-h-9 items-center gap-2 px-2 text-sm text-ink hover:bg-accent-wash"><span aria-hidden="true" className="working size-2 rounded-full bg-accent" />Scanning, <span className="mono">{job.planned ? Math.round((job.attempted / job.planned) * 100) : 0}%</span></a>}
          <Button aria-label={dark ? 'Use light colours' : 'Use dark colours'} title={dark ? 'Use light colours' : 'Use dark colours'} className="w-9 px-0!" onClick={() => { switchTheme(!dark); }}><Icon name={dark ? 'light' : 'dark'} /></Button>
          {id !== 'scans' && <a href="#/scans" className="inline-flex min-h-9 items-center gap-1.5 bg-accent px-3 text-sm font-semibold text-accent-ink hover:brightness-110"><Icon name="add" className="size-4" />Scan a network</a>}
        </div>
      </section>
      <main ref={main} tabIndex={-1} className="w-full px-4 py-6 outline-none md:px-8">
        {offline && (
          <p role="status" className="mb-4 border border-warning bg-panel px-3 py-2 text-sm">
            Netra does not answer, so what you see may be old. If it was stopped, start it with <code>netra open</code>.
          </p>
        )}
        {ready ? <Page key={`${place?.id ?? ''} ${hash}`} /> : <Loading />}
      </main>
      </div>
    </div>
  );
}

function Closed({ message }: { message: string | undefined }) {
  return (
    <main className="grid min-h-dvh place-items-center bg-rail p-6 text-rail-ink">
      <div className="max-w-md">
        <Mark />
        <h1 className="mt-4 text-bright">Open the dashboard from a terminal</h1>
        {message && <p role="alert" className="mt-3 border border-rail-ink px-3 py-2 text-sm">{message}</p>}
        <p className="mt-3">This page needs a session, so that other programs and websites cannot read your network data. Run this command and it opens a new page:</p>
        <p className="mt-3 bg-rail-on px-3 py-2 text-bright"><code>netra open</code></p>
      </div>
    </main>
  );
}

export function App() {
  // Runs during the first render: the token must not stay in the address while
  // anything loads.
  const [token, setToken] = useState(takeToken);
  const [state, setState] = useState<'starting' | 'in' | 'out'>(() => (token ? 'starting' : hasKey() ? 'in' : 'out'));
  const [message, setMessage] = useState<string>();
  useEffect(applyTheme, []);
  useEffect(() => watchSession(() => { setState('out'); }), []);
  useEffect(() => watchHash(() => { // a launch link pasted into this very page
    const t = takeToken();
    if (!t) return;
    setToken(t);
    setState('starting');
  }), []);
  const used = useRef<string>(undefined);
  useEffect(() => {
    if (!token || used.current === token) return;
    used.current = token; // it works once
    login(token).then(
      () => { setState('in'); },
      (e: unknown) => {
        setMessage(messageOf(e));
        setState('out');
      },
    );
  }, [token]);
  if (state === 'starting') return <main className="p-8"><p role="status">Opening</p></main>;
  if (state === 'out') return <Closed message={message} />;
  return <LiveProvider><PlaceProvider><Shell /></PlaceProvider></LiveProvider>;
}
