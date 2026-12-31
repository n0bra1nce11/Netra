import { useState } from 'react';
import { query, send } from '../api/client';
import { useAction, useApi } from '../api/hooks';
import type { Device, Endpoint, Page, Service, TopologyNetwork } from '../api/types';
import { placeOf, usePlaces } from '../app/placeContext';
import { count, when } from '../components/format';
import { DeviceLink } from '../components/links';
import { Host, Port, ServiceName } from '../components/states';
import { Button, Dialog, Empty, Facts, Heading, Input, Loading, Notice, Panel, Problem } from '../components/ui';

const row = 46;
const step = 40;
const cut = (s: string, n: number) => (s.length > n ? s.slice(0, n - 1) + '…' : s);

/** A logical picture: this computer, the interface and network it looked
 * through, and what answered there. */
function Graph({ net, devices, chosen, onChoose }: { net: TopologyNetwork; devices: Device[]; chosen: string | undefined; onChoose: (id: string) => void }) {
  const height = Math.max(devices.length * row + 16, 150);
  const mid = height / 2;
  const cutShort = (net.total_services ?? 0) > net.services.length;
  const y = (i: number) => (height - devices.length * row) / 2 + i * row + row / 2;
  return (
    <div className="dots overflow-x-auto p-4" tabIndex={0} role="region" aria-label="Picture of the network">
      <svg viewBox={`0 0 860 ${height}`} width="860" height={height} role="group" aria-label={`${net.identity.prefix} seen from this computer`} className="mx-auto block min-w-[860px] text-[13px]">
        <g className="fill-transparent stroke-control" strokeWidth="1.5">
          <path d={`M170 ${mid}H230`} />
          {devices.map((d, i) => <path key={d.id} d={`M430 ${mid}C485 ${mid} 485 ${y(i)} 540 ${y(i)}`} strokeDasharray={d.state === 'reachable' ? undefined : '4 5'} className={d.id === chosen || d.state === 'reachable' ? 'stroke-accent' : ''} strokeWidth={d.id === chosen ? 3 : undefined} />)}
        </g>
        <g>
          <rect data-node x="10" y={mid - 27} width="160" height="54" className="fill-accent" />
          <text x="90" y={mid - 3} textAnchor="middle" className="fill-accent-ink font-semibold">This computer</text>
          <text x="90" y={mid + 15} textAnchor="middle" className="fill-accent-ink">{cut(`via ${net.identity.interface}`, 20)}</text>
        </g>
        <g>
          <rect data-node x="230" y={mid - 36} width="200" height="72" className="fill-accent-wash stroke-accent" />
          <text x="330" y={mid - 13} textAnchor="middle" className="fill-ink font-semibold">Network</text>
          <text x="330" y={mid + 6} textAnchor="middle" className="fill-ink font-mono text-[12px]">{cut(net.identity.prefix, 26)}</text>
          <text x="330" y={mid + 24} textAnchor="middle" className="fill-ink text-[12px]">{net.identity.gateway ? `gateway ${net.identity.gateway}` : 'no gateway'}</text>
        </g>
        {devices.map((d, i) => {
          const open = net.services.filter((s) => s.device_id === d.id && s.state === 'open').map((s) => s.port);
          const on = d.id === chosen;
          const name = cut(d.label || d.address, 20);
          const ports = cut(open.length ? open.join(' ') : cutShort ? 'choose to see' : 'no open port', 20);
          return (
            <g key={d.id} role="button" tabIndex={0} aria-pressed={on} aria-label={`${name} ${ports}, address ${d.address}, ${cutShort ? 'ports not loaded' : count(open.length, 'open port')}`} className="cursor-pointer"
              onClick={() => { onChoose(d.id); }} onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); onChoose(d.id); } }}>
              <rect data-node x="540" y={y(i) - 19} width="310" height="38" className={on ? 'fill-accent-wash stroke-accent' : 'fill-sunken stroke-line'} strokeWidth={on ? 2 : 1} />
              <circle cx="556" cy={y(i)} r="4.5" strokeWidth="2" className={d.state === 'reachable' ? 'fill-accent stroke-accent' : 'fill-transparent stroke-control'} />
              <text x="570" y={y(i) + 4} className="fill-ink font-semibold">{name}</text>{' '}
              <text x="838" y={y(i) + 4} textAnchor="end" className="fill-soft font-mono text-[12px]">{ports}</text>
            </g>
          );
        })}
      </svg>
    </div>
  );
}

/** The device's own services, asked for one by one: the picture holds only the
 * first ones of a large network. */
function Chosen({ device: d }: { device: Device }) {
  const search = { search: d.address + ':', network: d.network_id, limit: 500 };
  const all = useApi<Page<Service>>(query('/services', search));
  const ends = useApi<Page<Endpoint>>(query('/endpoints', search));
  const services = all.data?.items.filter((s) => s.device_id === d.id) ?? [];
  const pages = ends.data?.items.filter((e) => e.device_id === d.id) ?? [];
  return (
    <div className="grid gap-3.5 border-t border-line bg-sunken px-4 py-4 md:grid-cols-2" aria-live="polite">
      <div><h3 className="mb-2">{d.label || d.address}</h3><Facts rows={[['Address', <DeviceLink address={d.address} network={d.network_id}>{d.address}</DeviceLink>], ['State', <Host state={d.state} />], ['MAC address', d.mac && <span className="mono">{d.mac}</span>], ['Last seen', when(d.last_seen)]]} /></div>
      <div>
        <h3 className="mb-2">Services and pages</h3>
        <Problem text={all.error ?? ends.error} />
        <ul className="space-y-1.5 text-sm">
          {services.map((s) => <li key={s.id} className="flex justify-between gap-3"><span className="mono w-16">{s.port}</span><span className="flex-1"><ServiceName hint={s.hint} /></span><Port state={s.state} /></li>)}
          {pages.map((e) => <li key={e.id} className="mono text-xs break-all text-soft">{e.url} {e.web.title}</li>)}
          {all.data && !services.length && <li className="text-soft">No open port was found in the ports that were tried.</li>}
        </ul>
      </div>
    </div>
  );
}

function Rename({ net, onClose, onSaved }: { net: TopologyNetwork; onClose: () => void; onSaved: () => void }) {
  const [name, setName] = useState(net.name ?? '');
  const act = useAction();
  return (
    <Dialog title={`Name ${net.identity.prefix || net.id}`} onClose={onClose} footer={
      <><Button onClick={onClose}>Close</Button><Button tone="main" disabled={act.busy} onClick={() => void act.run(async () => { await send('PUT', `/networks/${encodeURIComponent(net.id)}`, { name }); onSaved(); })}>Save</Button></>
    }>
      <Input label="Your name for this network" value={name} maxLength={60} onChange={(e) => { setName(e.target.value); }} hint="Many places use the same private addresses. A name tells them apart. Leave it empty to remove it." />
      <Facts rows={[['Interface', net.identity.interface], ['Gateway', net.identity.gateway], ['Gateway MAC address', net.identity.gateway_mac && <span className="mono">{net.identity.gateway_mac}</span>]]} />
      <Problem text={act.error} />
    </Dialog>
  );
}

function Network({ net, onSaved }: { net: TopologyNetwork; onSaved: () => void }) {
  const [naming, setNaming] = useState(false);
  const [shown, setShown] = useState(step);
  const [chosen, setChosen] = useState<string>();
  const { places, place } = usePlaces();
  const site = place ? undefined : placeOf(places, net.id);
  const owner = site ? `${site.name}: ` : '';
  const present = net.devices.filter((d) => !d.superseded);
  const d = present.find((x) => x.id === chosen);
  return (
    <Panel title={owner + (net.name ? `${net.name}, ${net.identity.prefix}` : net.identity.prefix || net.id)} actions={<Button aria-label={`${net.name ? 'Rename' : 'Name'} ${net.name || net.identity.prefix}`} onClick={() => { setNaming(true); }}>{net.name ? 'Rename' : 'Name'}</Button>} note={`${count(net.total_devices, 'device')}, latest scan ${when(net.last_run_at)}, through ${net.identity.interface}`}>
      {!present.length ? <Empty title="Nothing answered on this network" /> : <Graph net={net} devices={present.slice(0, shown)} chosen={chosen} onChoose={setChosen} />}
      {present.length > shown && <p className="border-t border-line px-4 py-3 text-center"><Button onClick={() => { setShown(shown + step); }}>Show {Math.min(step, present.length - shown)} more of {present.length}</Button></p>}
      {net.total_devices > net.devices.length && <p className="border-t border-line px-4 py-2 text-sm text-soft">The first {net.devices.length} of {net.total_devices} devices are included. The device list has all of them.</p>}
      {d && <Chosen key={d.id} device={d} />}
      {naming && <Rename net={net} onClose={() => { setNaming(false); }} onSaved={() => { setNaming(false); onSaved(); }} />}
    </Panel>
  );
}

export function NetworkMap() {
  const list = useApi<{ networks: TopologyNetwork[] }>('/topology');
  return (
    <>
      <Heading title="Network map">A picture of each network and the devices seen on it. Choose a device to see what it offers.</Heading>
      <div className="space-y-3.5">
        <Notice>This is a logical view. It does not show cables, switches or access points, because a scan cannot see them. A dashed line means that the device did not answer the latest scan, or that the scan did not try it.</Notice>
        <Problem text={list.error} />
        {!list.data ? !list.error && <Loading /> : !list.data.networks.length ? <Panel><Empty title="No networks yet">A network appears here after its first scan. <a className="text-accent" href="#/scans">Prepare a scan</a></Empty></Panel> : list.data.networks.map((n) => <Network key={n.id} net={n} onSaved={list.reload} />)}
      </div>
    </>
  );
}
