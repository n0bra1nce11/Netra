import { useContext, type ReactNode } from 'react';
import { useApi } from '../api/hooks';
import type { Change, Device, Endpoint, Finding, Network, Page, Place, Run, Service, Summary } from '../api/types';
import { colourOf, usePlaces } from '../app/placeContext';
import { Live } from '../app/live';
import { AddressMap, Levels, Meter, Ranking } from '../components/charts';
import { brief, count, when, where } from '../components/format';
import { Jobs } from '../components/Jobs';
import { DeviceLink, PageLink } from '../components/links';
import { called, PlaceMark } from '../components/PlaceMenu';
import { Kind, LevelMark, RunState, State } from '../components/states';
import { Button, Empty, Heading, Loading, Panel, Problem, Table } from '../components/ui';

function Figure({ name, value, href, note, added = 0 }: { name: string; value: number | undefined; href: string; note: string; added?: number | undefined }) {
  return (
    <a href={href} className="plain block border border-line border-t-3 border-t-accent bg-panel px-4 py-3.5 transition-colors hover:bg-accent-wash">
      <span className="block text-sm">{name}</span>
      <span className="block py-0.5 text-4xl font-bold tabular-nums">{value ?? '–'}</span>
      <span className="block text-xs text-soft">{added > 0 ? <span className="font-bold text-accent">+{added} since the last scan</span> : note}</span>
    </a>
  );
}

const button = 'plain inline-flex min-h-9 items-center border px-3 text-sm font-semibold';

/** Which place this is, and whether what is listed can be reached from here. */
function Band({ place: p }: { place: Place }) {
  const { places } = usePlaces();
  const other = places.find((x) => x.connected);
  return (
    <header className="mb-3.5 flex flex-wrap items-center justify-between gap-x-8 gap-y-3 border border-l-5 border-line bg-panel px-5 py-4 text-sm" style={{ borderLeftColor: colourOf(places, p), backgroundImage: `linear-gradient(100deg, color-mix(in srgb, ${colourOf(places, p)} 16%, transparent), transparent 60%)` }}>
      <div className="min-w-0">
        <h1 tabIndex={-1} className="break-words outline-none"><span aria-hidden="true" className="font-normal text-soft">netra:~/</span>{p.name}<span className="sr-only">, Overview</span></h1>
        <p className="mt-1 text-soft">{p.networks.map(called).join('; ')}. {p.last_run_at ? `Last scan ${when(p.last_run_at)}.` : 'Not scanned yet.'}</p>
        <p className="mt-1">{p.connected ? <State prose look="good">You are connected here now</State> : <State prose look="warning">{other ? `You are connected to ${other.name}.` : 'You are not connected here.'} Addresses here may open other machines.</State>}</p>
      </div>
      {p.connected ? <a href="#/scans" className={`${button} border-transparent bg-accent text-accent-ink hover:brightness-110`}>Scan again</a> : <p className="text-soft">Connect to {p.name} to scan it</p>}
    </header>
  );
}

/** The next steps in plain words, the most pressing first. */
function Next({ summary: s, titles }: { summary: Summary; titles: string[] }) {
  const n = s.new.services + s.new.endpoints;
  const steps: [ReactNode, string, string, string][] = [];
  if (s.attention) steps.push([<State prose look="serious">{count(s.attention, 'finding')} {s.attention === 1 ? 'needs' : 'need'} attention{titles.length ? `: ${titles.join(', ')}` : ''}</State>, 'findings', 'Look at findings', 'attention']);
  if (s.new.devices) steps.push([<State prose look="warning">{count(s.new.devices, 'device')} {s.new.devices === 1 ? 'is' : 'are'} new since the last scan</State>, 'changes', 'Check who they are', 'devices']);
  if (n) steps.push([<State prose look="warning">{count(s.new.services, 'service')} and {count(s.new.endpoints, 'web page')} are new since the last scan</State>, 'changes', 'See what changed', 'services']);
  if (s.unnamed) steps.push([<State prose look="open">{count(s.unnamed, 'device')} {s.unnamed === 1 ? 'has' : 'have'} no name yet</State>, 'devices', 'Name devices', 'unnamed']);
  return (
    <Panel title="What to do next">
      {!steps.length ? <p className="px-4 py-3 text-sm"><State prose look="good">Nothing here needs you now</State></p> : (
        <ul aria-label="What to do next" className="divide-y divide-line text-sm">
          {steps.map(([text, page, label, key]) => <li key={key} className="flex flex-wrap items-center md:flex-nowrap justify-between gap-x-4 gap-y-2 px-4 py-2.5"><span className="min-w-0">{text}</span><a href={'#/' + page} className={`${button} shrink-0 border-control hover:bg-accent-wash`}>{label}</a></li>)}
        </ul>
      )}
    </Panel>
  );
}

/** Every place with its state, to choose one. */
function Every() {
  const { places, choose } = usePlaces();
  return (
    <Panel title="Places">
      <Table name="Places" rows={places} columns={[
        { head: 'Site', cell: (p) => <span className="flex flex-wrap items-center gap-2.5"><PlaceMark place={p} /><span className="font-bold">{p.name}</span>{p.connected && <State look="good">Connected</State>}</span> },
        { head: 'Networks', wide: true, cell: (p) => p.networks.map(called).join('; ') },
        { head: 'Devices', cell: (p) => p.devices },
        { head: 'To review', cell: (p) => p.open_findings + p.open_changes },
        { head: 'Last scan', wide: true, cell: (p) => when(p.last_run_at) },
        { head: 'Actions', cell: (p) => <Button aria-label={`Show ${p.name}`} onClick={() => { choose(p.id); }}>Show</Button> },
      ]} />
    </Panel>
  );
}

function Rows<T extends { id: string }>({ items, row }: { items: T[]; row: (x: T) => ReactNode }) {
  return <ul className="divide-y divide-line">{items.map((x) => <li key={x.id} className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1 px-4 py-1.5 text-sm">{row(x)}</li>)}</ul>;
}

function Begin() {
  return (
    <Panel title="Three steps to a first inventory" actions={<a href="#/scans" className="font-semibold text-accent">Prepare the first scan</a>}>
      <ol className="grid gap-4 px-4 py-4 text-sm lg:grid-cols-3">
        {[
          ['Choose a scope', 'Pick the interface and enter private addresses you are authorised to scan.'],
          ['Read the preview', 'It lists every address, port and limit. Nothing is sent until you approve it.'],
          ['Look at what answered', 'Name devices, assign web endpoints to applications, and set a baseline to notice changes.'],
        ].map(([t, d], i) => (
          <li key={t} className="flex gap-3">
            <span aria-hidden="true" className="grid size-6 shrink-0 place-items-center border border-accent text-xs font-bold text-accent">{i + 1}</span>
            <span><span className="block font-semibold">{t}</span><span className="block text-soft">{d}</span></span>
          </li>
        ))}
      </ol>
    </Panel>
  );
}

export function Overview() {
  const { status } = useContext(Live);
  const { places, place } = usePlaces();
  const open = place ?? status;
  const devices = useApi<Page<Device>>('/devices?limit=500');
  const services = useApi<Page<Service>>('/services?limit=1');
  const endpoints = useApi<Page<Endpoint>>('/endpoints?limit=1');
  const runs = useApi<Page<Run>>('/runs?limit=5');
  const changes = useApi<Page<Change>>('/changes?limit=6');
  const summary = useApi<Summary>('/summary');
  const networks = useApi<{ networks: Network[] }>('/networks');
  const findings = useApi<Page<Finding>>('/findings?limit=6');
  const first = runs.data?.total === 0;
  const fresh = findings.data?.items.filter((f) => !f.stale) ?? [];
  return (
    <>
      {place ? <Band place={place} /> : <Heading title="Overview">{first ? 'Nothing has been scanned from this computer yet.' : 'What answered this computer in past scans, and what changed since.'}</Heading>}
      <div className="space-y-3.5">
        <Problem text={devices.error ?? services.error ?? endpoints.error ?? runs.error} />
        <Jobs />
        {!place && places.length > 1 && <Every />}
        {first ? <Begin /> : summary.data && <Next summary={summary.data} titles={fresh.filter((f) => f.level === 'attention' && !f.acknowledged).slice(0, 2).map((f) => f.title.toLowerCase())} />}
        <div className="grid grid-cols-2 gap-3.5 lg:grid-cols-4">
          <Figure name="Devices" value={devices.data?.total} href="#/devices" added={summary.data?.new.devices} note={place ? 'recorded here' : 'recorded, on all networks'} />
          <Figure name="Services" value={services.data?.total} href="#/services" added={summary.data?.new.services} note="ports that were open once" />
          <Figure name="Web endpoints" value={endpoints.data?.total} href="#/applications" added={summary.data?.new.endpoints} note="pages that answered" />
          <Figure name="To review" value={open ? open.open_findings + open.open_changes : undefined} href="#/findings" note={open ? `${count(open.open_findings, 'finding')}, ${count(open.open_changes, 'change')}` : ''} />
        </div>
        <div className="grid items-start gap-3.5 xl:grid-cols-[minmax(0,1.6fr)_minmax(0,1fr)]">
          <div className="min-w-0 space-y-3.5">
            <Panel title="Address map" actions={<PageLink page="map">Network map</PageLink>}>
            {!devices.data || (!networks.data && !networks.error) ? !devices.error && <Loading /> : <AddressMap devices={devices.data} networks={networks.data?.networks ?? []} />}
          </Panel>
            <Panel title="Worth a look" actions={<PageLink page="findings">All findings</PageLink>}>
            {summary.data && <div className="border-b border-dashed border-line px-4 py-4"><Levels summary={summary.data} /></div>}
            {findings.error ? <div className="p-4"><Problem text={findings.error} /></div> : !findings.data ? <Loading /> : fresh.length === 0 ? <Empty title="No findings">Findings point at things a person should look at. They are not a security verdict.</Empty> :
              <Rows items={fresh} row={(f) => <><span className="flex min-w-0 flex-wrap gap-x-2 break-words"><span className="font-bold">{f.title}</span> <DeviceLink address={f.address} network={f.network_id}>{where(f)}</DeviceLink></span><LevelMark level={f.level} /></>} />}
          </Panel>
          </div>
          <div className="min-w-0 space-y-3.5">
            <Panel title="Open services" actions={<PageLink page="services">All services</PageLink>}>
            {summary.error ? <div className="p-4"><Problem text={summary.error} /></div> : !summary.data ? <Loading /> : <Ranking summary={summary.data} />}
          </Panel>
            <Panel title="Latest changes" actions={<PageLink page="changes">All changes</PageLink>}>
            {changes.error ? <div className="p-4"><Problem text={changes.error} /></div> : !changes.data ? <Loading /> : !changes.data.items.length ? <Empty title="No changes">Changes appear after the second scan of the same scope.</Empty> :
              <Rows items={changes.data.items} row={(c) => <><span className="min-w-0 break-words"><DeviceLink address={c.address} network={c.network_id}>{where(c)}</DeviceLink></span><span className="flex items-center gap-3"><span className="text-xs text-soft" title={when(c.detected_at)}>{brief(c.detected_at)}</span><Kind kind={c.kind} /></span></>} />}
          </Panel>
            <Panel title="Latest scans" actions={<PageLink page="runs">All scans</PageLink>}>
          {!runs.data ? !runs.error && <Loading /> : first ? <Empty title="No scans">Each scan is listed here with how complete it was.</Empty> : <Rows items={runs.data.items} row={(r) => (
            <>
              <span className="flex gap-2"><PageLink page="runs" narrow={{ run: r.id }}>{r.scope_name || r.profile || 'Scan'}</PageLink> <span className="text-soft" title={when(r.started_at)}>{brief(r.started_at)}</span></span><RunState state={r.state} />
              <span className="flex w-full items-center gap-3 text-xs text-soft"><Meter part={r.coverage.attempted} whole={r.coverage.planned} /><span className="whitespace-nowrap">{r.coverage.attempted} of {r.coverage.planned} attempts</span></span>
            </>
          )} />}
        </Panel>
          </div>
        </div>
      </div>
    </>
  );
}
