import { useContext, type ReactNode } from 'react';
import { useApi } from '../api/hooks';
import type { Change, Device, Endpoint, Finding, Network, Page, Run, Service, Summary } from '../api/types';
import { Live } from '../app/live';
import { AddressMap, Levels, Meter, Ranking } from '../components/charts';
import { count, when, where } from '../components/format';
import { Icon, type IconName } from '../components/icons';
import { Jobs } from '../components/Jobs';
import { DeviceLink, PageLink } from '../components/links';
import { Kind, LevelMark, RunState } from '../components/states';
import { Empty, Heading, Loading, Panel, Problem } from '../components/ui';

function Figure({ name, icon, value, href, note }: { name: string; icon: IconName; value: number | undefined; href: string; note: string }) {
  return (
    <a href={href} className="relative block bg-panel px-4 py-3.5 transition-colors hover:bg-accent-wash">
      <Icon name={icon} className="absolute top-3.5 right-4 size-5 text-accent" />
      <span className="block pr-7 text-sm text-soft">{name}</span>
      <span className="block py-0.5 font-mono text-3xl font-semibold tabular-nums">{value ?? '–'}</span>
      <span className="block text-xs text-soft">{note}</span>
    </a>
  );
}

function Rows<T extends { id: string }>({ items, row }: { items: T[]; row: (x: T) => ReactNode }) {
  return <ul className="divide-y divide-line">{items.map((x) => <li key={x.id} className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1 px-4 py-2.5 text-sm">{row(x)}</li>)}</ul>;
}

export function Overview() {
  const { status } = useContext(Live);
  const devices = useApi<Page<Device>>('/devices?limit=500');
  const services = useApi<Page<Service>>('/services?limit=1');
  const endpoints = useApi<Page<Endpoint>>('/endpoints?limit=1');
  const runs = useApi<Page<Run>>('/runs?limit=5');
  const changes = useApi<Page<Change>>('/changes?limit=6');
  const summary = useApi<Summary>('/summary');
  const networks = useApi<{ networks: Network[] }>('/networks');
  const findings = useApi<Page<Finding>>('/findings?limit=6');
  const fresh = findings.data?.items.filter((f) => !f.stale) ?? [];
  if (runs.data?.total === 0) {
    return (
      <>
        <Heading title="Overview">Nothing has been scanned from this computer yet.</Heading>
        <Jobs />
        <Panel title="Three steps to a first inventory">
          <ol className="divide-y divide-line">
            {[
              ['Choose a scope', 'Pick the interface and enter private addresses you are authorised to scan.'],
              ['Read the preview', 'It lists every address, port and limit. Nothing is sent until you approve it.'],
              ['Look at what answered', 'Name devices, assign web endpoints to applications, and set a baseline to notice changes.'],
            ].map(([t, d], i) => (
              <li key={t} className="flex gap-4 px-4 py-4">
                <span aria-hidden="true" className="grid size-7 shrink-0 place-items-center rounded-full bg-accent-wash font-mono text-sm font-semibold">{i + 1}</span>
                <span><span className="block font-medium">{t}</span><span className="block text-sm text-soft">{d}</span></span>
              </li>
            ))}
          </ol>
          <p className="border-t border-line px-4 py-3"><a href="#/scans" className="font-medium text-accent underline">Prepare the first scan</a></p>
        </Panel>
      </>
    );
  }
  return (
    <>
      <Heading title="Overview">What answered this computer in past scans, and what changed since.</Heading>
      <div className="space-y-5">
        <Problem text={devices.error ?? services.error ?? endpoints.error ?? runs.error} />
        <Jobs />
        <div className="grid grid-cols-2 gap-px overflow-hidden rounded-lg border border-line bg-line lg:grid-cols-4">
          <Figure name="Devices" icon="devices" value={devices.data?.total} href="#/devices" note="recorded, on all networks" />
          <Figure name="Services" icon="services" value={services.data?.total} href="#/services" note="ports that were open once" />
          <Figure name="Web endpoints" icon="applications" value={endpoints.data?.total} href="#/applications" note="pages that answered" />
          <Figure name="To review" icon="findings" value={status ? status.open_findings + status.open_changes : undefined} href="#/findings" note={status ? `${count(status.open_findings, 'finding')}, ${count(status.open_changes, 'change')}` : ''} />
        </div>
        <div className="grid items-start gap-5 xl:grid-cols-[minmax(0,1.6fr)_minmax(0,1fr)]">
          <div className="min-w-0 space-y-5">
            <Panel title="Address map" actions={<PageLink page="map">Network map</PageLink>}>
            {!devices.data || (!networks.data && !networks.error) ? !devices.error && <Loading /> : <AddressMap devices={devices.data} networks={networks.data?.networks ?? []} />}
          </Panel>
            <Panel title="Worth a look" actions={<PageLink page="findings">All findings</PageLink>}>
            {summary.data && fresh.length > 0 && <div className="border-b border-line px-4 py-4"><Levels summary={summary.data} /></div>}
            {findings.error ? <div className="p-4"><Problem text={findings.error} /></div> : !findings.data ? <Loading /> : fresh.length === 0 ? <Empty title="No findings">Findings point at things a person should look at. They are not a security verdict.</Empty> :
              <Rows items={fresh} row={(f) => <><span className="min-w-0 break-words"><span className="font-medium">{f.title}</span> <DeviceLink address={f.address} network={f.network_id}>{where(f)}</DeviceLink></span><LevelMark level={f.level} /></>} />}
          </Panel>
          </div>
          <div className="min-w-0 space-y-5">
            <Panel title="Open services" actions={<PageLink page="services">All services</PageLink>}>
            {summary.error ? <div className="p-4"><Problem text={summary.error} /></div> : !summary.data ? <Loading /> : <Ranking summary={summary.data} />}
          </Panel>
            <Panel title="Latest changes" actions={<PageLink page="changes">All changes</PageLink>}>
            {changes.error ? <div className="p-4"><Problem text={changes.error} /></div> : !changes.data ? <Loading /> : !changes.data.items.length ? <Empty title="No changes">Changes appear after the second scan of the same scope.</Empty> :
              <Rows items={changes.data.items} row={(c) => <><span className="min-w-0 break-words"><DeviceLink address={c.address} network={c.network_id}>{where(c)}</DeviceLink></span><span className="flex gap-3 text-soft"><Kind kind={c.kind} /><span>{when(c.detected_at)}</span></span></>} />}
          </Panel>
            <Panel title="Latest scans" actions={<PageLink page="runs">All scans</PageLink>}>
          {!runs.data ? !runs.error && <Loading /> : <Rows items={runs.data.items} row={(r) => (
            <>
              <span><PageLink page="runs" narrow={{ run: r.id }}>{r.scope_name || r.profile || 'Scan'}</PageLink> <span className="text-soft">{when(r.started_at)}</span></span><RunState state={r.state} />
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
