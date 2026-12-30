import { useContext, useEffect, useRef, useState, useSyncExternalStore, type ComponentType } from 'react';
import { hasKey, login, takeToken, watchSession } from '../api/client';
import { messageOf } from '../api/hooks';
import { State } from '../components/states';
import { Applications } from '../pages/Applications';
import { Devices } from '../pages/Devices';
import { Exposure } from '../pages/Exposure';
import { History } from '../pages/History';
import { Monitoring } from '../pages/Monitoring';
import { Overview } from '../pages/Overview';
import { Reports } from '../pages/Reports';
import { Scans } from '../pages/Scans';
import { Services } from '../pages/Services';
import { Settings } from '../pages/Settings';
import { Topology } from '../pages/Topology';
import { Live, LiveProvider } from './live';
import { applyTheme } from './theme';

const pages: { group: string; items: [string, string, ComponentType][] }[] = [
  { group: 'Discover', items: [['overview', 'Overview', Overview], ['scans', 'Scans', Scans], ['monitoring', 'Monitoring', Monitoring]] },
  { group: 'Inventory', items: [['devices', 'Devices', Devices], ['services', 'Services', Services], ['applications', 'Applications', Applications], ['topology', 'Topology', Topology]] },
  { group: 'Assess', items: [['history', 'History', History], ['exposure', 'Exposure', Exposure], ['reports', 'Reports', Reports]] },
  { group: 'Netra', items: [['settings', 'Settings', Settings]] },
];
const all = pages.flatMap((g) => g.items);
const first = all[0] as (typeof all)[number];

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
  const [id, title, Page] = all.find(([p]) => hash === '#/' + p) ?? first;
  const shown = useRef(id);
  useEffect(() => {
    document.title = `${title} – Netra`;
    if (shown.current !== id) { // a new page starts at its heading, for the keyboard and for screen readers
      shown.current = id;
      window.scrollTo(0, 0);
      main.current?.querySelector('h1')?.focus();
    }
  }, [id, title]);
  const running = status?.jobs.filter((j) => j.state === 'running' || j.state === 'queued').length ?? 0;
  const badge: Record<string, number | undefined> = { scans: running, history: status?.open_changes, exposure: status?.open_findings, monitoring: status?.schedules_paused };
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
          {pages.map((g) => (
            <div key={g.group} className="mt-3">
              <p id={'nav-' + g.group} className="px-2.5 pb-1 text-xs">{g.group}</p>
              <ul aria-labelledby={'nav-' + g.group}>
                {g.items.map(([p, name]) => (
                  <li key={p}>
                    <a href={'#/' + p} aria-current={p === id ? 'page' : undefined} onClick={() => { setMenu(false); }}
                      className="flex min-h-9 items-center justify-between rounded-lg px-2.5 text-sm hover:bg-rail-on aria-[current=page]:bg-rail-on aria-[current=page]:font-semibold aria-[current=page]:text-[#e6fbff]">
                      {name}
                      {badge[p] ? <span className="rounded-full bg-[#7fe3d4] px-1.5 text-xs font-semibold text-[#06222a] tabular-nums">{badge[p]}</span> : null}
                    </a>
                  </li>
                ))}
              </ul>
            </div>
          ))}
        </nav>
        <p className={`${menu ? '' : 'hidden'} border-t border-rail-on px-4 py-3 text-xs md:block`}>
          {status ? <State look={status.monitoring ? 'good' : 'open'}>{status.monitoring ? 'Monitoring is on' : 'Monitoring is off'}</State> : 'Connecting'}
        </p>
      </header>
      <main ref={main} tabIndex={-1} className="mx-auto w-full max-w-7xl min-w-0 px-4 py-6 outline-none md:px-8">
        {offline && (
          <p role="status" className="mb-4 rounded-lg border border-warning bg-panel px-3 py-2 text-sm">
            Netra does not answer, so what you see may be old. If it was stopped, start it with <code>netra open</code>.
          </p>
        )}
        <Page key={id} />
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
