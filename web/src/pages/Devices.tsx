import { useState } from 'react';
import { query, send } from '../api/client';
import { useAction, useApi, useNetworks } from '../api/hooks';
import type { Annotation, Device, Page, Service } from '../api/types';
import { when } from '../components/format';
import { Host, Port, ServiceName, State } from '../components/states';
import { Button, Check, Dialog, Empty, Facts, Heading, Input, Listing, Notice, Panel, Problem, Search, Table } from '../components/ui';

function identity(d: Device) {
  if (d.superseded) return 'Another device answers at this address now.';
  if (d.uncertain) return `Uncertain: ${d.identity_note ?? 'it cannot be told apart from others'}.`;
  return 'Matched by hardware address.';
}

function Details({ device: d, onClose, onSaved }: { device: Device; onClose: () => void; onSaved: () => void }) {
  const [label, setLabel] = useState(d.label ?? '');
  const [reviewed, setReviewed] = useState(d.reviewed);
  const services = useApi<Page<Service>>(query('/services', { search: d.address + ':', network: d.network_id, limit: 500 }));
  const history = useApi<{ entries: Annotation[] }>(query('/history', { subject: 'device:' + d.id }));
  const act = useAction();
  const networks = useNetworks();
  // The suspicion comes from the hardware address, so that finds the other one.
  const twins = useApi<Page<Device>>(query('/devices', { search: d.mac || d.address, network: d.network_id, limit: 50 }));
  const twin = twins.data?.items.find((x) => x.id === d.possibly_device);
  const own = services.data?.items.filter((s) => s.device_id === d.id) ?? [];
  return (
    <Dialog wide title={d.label ? `${d.label}, ${d.address}` : d.address} onClose={onClose} footer={
      <><Button onClick={onClose}>Close</Button><Button tone="main" disabled={act.busy} onClick={() => void act.run(async () => { await send('PUT', `/devices/${encodeURIComponent(d.id)}`, { label, reviewed }); onSaved(); })}>Save</Button></>
    }>
      <div className="grid items-end gap-3 sm:grid-cols-2">
        <Input label="Your label" value={label} maxLength={100} onChange={(e) => { setLabel(e.target.value); }} />
        <Check label="I know this device" checked={reviewed} onChange={(e) => { setReviewed(e.target.checked); }} />
      </div>
      <Problem text={act.error} />
      <Facts rows={[
        ['State', <Host state={d.state} />], ['Identity', identity(d)], ['MAC address', d.mac && <span className="mono">{d.mac}{d.randomized_mac ? ' (locally administered, may change)' : ''}</span>],
        ['Maybe the same as', d.possibly_device && (twin ? twin.label || <span className="mono">{twin.address}</span> : 'an earlier device of this network')], ['First seen', when(d.first_seen)], ['Last seen', when(d.last_seen)], ['Last checked', when(d.last_checked)], ['Network', networks.nameOf(d.network_id)],
      ]} />
      <div>
        <h3 className="mb-1">Services</h3>
        <Problem text={services.error} />
        {own.length ? <ul className="divide-y divide-line rounded-lg border border-line">{own.map((s) => <li key={s.id} className="flex items-start justify-between gap-4 px-3 py-2 text-sm"><span className="mono w-20">{s.port}/{s.protocol}</span><span className="flex-1"><ServiceName hint={s.hint} /></span><Port state={s.state} /></li>)}</ul> :
          <p className="text-sm text-soft">{services.error ? 'The services could not be loaded.' : services.loading ? 'Loading' : 'No open port was found in the ports that were tried.'}</p>}
      </div>
      {history.data?.entries.length ? <div><h3 className="mb-1">What you recorded</h3><ul className="text-sm text-soft">{history.data.entries.slice(0, 20).map((h, i) => <li key={i}>{when(h.at)}: {h.detail}</li>)}</ul></div> : null}
    </Dialog>
  );
}

export function Devices() {
  const [search, setSearch] = useState('');
  const [offset, setOffset] = useState(0);
  const [shown, setShown] = useState<Device>();
  const networks = useNetworks();
  const list = useApi<Page<Device>>(query('/devices', { search, offset, limit: 50 }));
  return (
    <>
      <Heading title="Devices" actions={<Search label="Search devices" value={search} onChange={(v) => { setSearch(v); setOffset(0); }} />}>Addresses that answered, or that the operating system knew, on every network you scanned.</Heading>
      <Panel>
        <Listing list={list} onMove={setOffset} empty={search ? <Empty title="Nothing matches">Try a part of an address, a label or a hardware address.</Empty> : <Empty title="No devices yet">They appear here after a scan. <a className="text-accent underline" href="#/scans">Prepare a scan</a></Empty>}>
          {(items) => (
            <Table name="Devices" rows={items} columns={[
              { head: 'Address', cell: (d) => <span className="mono font-medium">{d.address}</span> },
              { head: 'Label', cell: (d) => <>{d.label || <span className="text-soft">Not named</span>}{d.reviewed && <span className="block text-xs text-soft">Known to you</span>}</> },
              { head: 'State', cell: (d) => d.superseded ? <State look="neutral">Replaced</State> : <Host state={d.state} /> },
              ...(networks.several ? [{ head: 'Network', cell: (d: Device) => networks.nameOf(d.network_id) }] : []),
              { head: 'MAC address', wide: true, cell: (d) => d.mac ? <span className="mono">{d.mac}</span> : <span className="text-soft">Not known</span> },
              { head: 'Last seen', wide: true, cell: (d) => when(d.last_seen) },
              { head: 'Details', cell: (d) => <Button aria-label={`Details of ${d.address}`} onClick={() => { setShown(d); }}>Details</Button> },
            ]} />
          )}
        </Listing>
      </Panel>
      <div className="mt-4"><Notice>A device that does not answer may still be present. Firewalls, sleep and client isolation all look the same from here.</Notice></div>
      {shown && <Details device={shown} onClose={() => { setShown(undefined); }} onSaved={() => { setShown(undefined); list.reload(); }} />}
    </>
  );
}
