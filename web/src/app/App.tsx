import { useContext, useEffect, useRef, useState, useSyncExternalStore, type ComponentType } from 'react';
import { hasKey, login, takeToken, watchSession } from '../api/client';
import { messageOf } from '../api/hooks';
import { State } from '../components/states';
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
import { applyTheme } from './theme';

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
      <path d="M3 16c4.5-6.5 8.5-9 13-9s8.5 2.5 13 9c-4.5 6.5-8.5 9-13 9S7.5 22.5 3 16Z" fill="none" stroke="#e6fbff" strokeWidth="2" />
      <circle cx="16" cy="16" r="3.5" fill="#7fe3d4" />
      <path d="M16 7v5M16 20v5M12 16H4.5M27.5 16H20" stroke="#7fe3d4" strokeWidth="1.5" />
    </svg>
  );
}

function Shell() {
  const hash = useSyncExternalStore(watchHash, () => location.hash);
  const { status, offline } = useContext(Live);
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
  const running = status?.jobs.filter((j) => j.state === 'running' || j.state === 'queued').length ?? 0;
  const badge: Record<string, number | undefined> = { scans: running, changes: status?.open_changes, findings: status?.open_findings, schedules: status?.schedules_paused };
  return (
    <div className="min-h-dvh md:grid md:grid-cols-[13.5rem_minmax(0,1fr)]">
      <button type="button" onClick={() => { main.current?.focus(); }} className="sr-only focus:not-sr-only focus:absolute focus:z-10 focus:m-2 focus:rounded-lg focus:bg-panel focus:px-3 focus:py-2">Skip to content</button>
      <header className="bg-rail text-rail-ink md:sticky md:top-0 md:flex md:h-dvh md:flex-col">
        <div className="flex items-center gap-2.5 px-4 py-3.5">
          <Mark />
          <span className="text-lg font-semibold tracking-tight text-[#e6fbff]">Netra</span>
          <button type="button" aria-expanded={menu} aria-controls="menu" onClick={() => { setMenu(!menu); }} className="ml-auto min-h-9 rounded-lg border border-rail-ink px-3 text-sm md:hidden">Menu</button>
        </div>
        <nav id="menu" aria-label="Pages" className={`${menu ? '' : 'hidden'} px-2 pb-4 md:block md:min-h-0 md:flex-1 md:overflow-y-auto`}>
          {pages.map((g, i) => (
            <div key={i} className={i ? 'mt-3 border-t border-rail-on pt-2' : ''}>
              {g.group && <p id={`nav-${i}`} className="px-2.5 pb-1 text-xs font-semibold tracking-wide">{g.group}</p>}
              <ul aria-labelledby={g.group && `nav-${i}`}>
                {g.items.map(({ id: p, name, about }) => (
                  // The link covers its description too, but is named by its own text alone.
                  <li key={p} className="relative rounded-lg px-2.5 py-1 hover:bg-rail-on has-[a[aria-current=page]]:bg-rail-on">
                    <a href={'#/' + p} aria-describedby={`nav-${p}-about`} aria-current={p === id ? 'page' : undefined} onClick={() => { setMenu(false); }}
                      className="flex items-center justify-between gap-2 text-sm leading-tight outline-none after:absolute after:inset-0 after:rounded-lg focus-visible:after:outline-2 focus-visible:after:-outline-offset-2 focus-visible:after:outline-[#7fe3d4] aria-[current=page]:font-semibold aria-[current=page]:text-[#e6fbff]">
                      {name}{' '}
                      {badge[p] ? <span className="rounded-full bg-[#7fe3d4] px-1.5 text-xs font-semibold text-[#06222a] tabular-nums">{badge[p]}</span> : null}
                    </a>
                    <p id={`nav-${p}-about`} className="text-xs">{about}</p>
                  </li>
                ))}
              </ul>
            </div>
          ))}
        </nav>
        <p className={`${menu ? '' : 'hidden'} border-t border-rail-on px-4 py-3 text-xs md:block`}>
          {status ? <State look={status.monitoring ? 'good' : 'open'}>{status.monitoring ? 'Schedules are on' : 'Schedules are off'}</State> : 'Connecting'}
        </p>
      </header>
      <main ref={main} tabIndex={-1} className="mx-auto w-full max-w-7xl min-w-0 px-4 py-6 outline-none md:px-8">
        {offline && (
          <p role="status" className="mb-4 rounded-lg border border-warning bg-panel px-3 py-2 text-sm">
            Netra does not answer, so what you see may be old. If it was stopped, start it with <code>netra open</code>.
          </p>
        )}
        <Page key={hash} />
      </main>
    </div>
  );
}

function Closed({ message }: { message: string | undefined }) {
  return (
    <main className="grid min-h-dvh place-items-center bg-rail p-6 text-rail-ink">
      <div className="max-w-md">
        <Mark />
        <h1 className="mt-4 text-[#e6fbff]">Open the dashboard from a terminal</h1>
        {message && <p role="alert" className="mt-3 rounded-lg border border-rail-ink px-3 py-2 text-sm">{message}</p>}
        <p className="mt-3">This page needs a session, so that other programs and websites cannot read your network data. Run this command and it opens a new page:</p>
        <p className="mt-3 rounded-lg bg-rail-on px-3 py-2 text-[#e6fbff]"><code>netra open</code></p>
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
  return <LiveProvider><Shell /></LiveProvider>;
}
