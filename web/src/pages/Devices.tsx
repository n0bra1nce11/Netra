import { useState } from 'react';
import { query, send } from '../api/client';
import { useAction, useApi, useNetworks } from '../api/hooks';
import type { Annotation, Change, Device, Endpoint, Finding, Page, Service } from '../api/types';
import { count, when } from '../components/format';
import { exactly, Narrowed, PageLink, useNarrow } from '../components/links';
import { Host, Port, ServiceName, State } from '../components/states';
import { Button, Check, Dialog, Empty, Facts, Heading, Input, Listing, Notice, Panel, Problem, Search, Table } from '../components/ui';

function identity(d: Device) {
  if (d.superseded) return 'Another device answers at this address now.';
  if (d.uncertain) return `Uncertain: ${d.identity_note ?? 'it cannot be told apart from others'}.`;
  return 'Matched by hardware address.';
}

/** How much there is about the address, and the way to it. */
function Related({ device: d }: { device: Device }) {
  const line = { search: exactly(d.address, '\n'), network: d.network_id, limit: 1 };
  const port = { ...line, search: exactly(d.address, ':') };
  const findings = useApi<Page<Finding>>(query('/findings', line));
  const changes = useApi<Page<Change>>(query('/changes', line));
  const services = useApi<Page<Service>>(query('/services', port));
  const ends = useApi<Page<Endpoint>>(query('/endpoints', port));
  const lists = [['findings', findings, 'finding'], ['changes', changes, 'change'], ['services', services, 'service'], ['applications', ends, 'web page']] as const;
  return (
    <div>
      <h3 className="mb-1">At this address</h3>
      <Problem text={lists.find(([, l]) => l.error)?.[1].error} />
      <ul className="flex flex-wrap gap-x-5 gap-y-1 text-sm">
        {lists.map(([page, l, one]) => l.data && <li key={page}>{l.data.total ? <PageLink page={page} narrow={{ at: d.address, network: d.network_id }}>{count(l.data.total, one)}</PageLink> : <span className="text-soft">No {one}s</span>}</li>)}
      </ul>
    </div>
  );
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
        {own.length ? <ul className="divide-y divide-line rounded-md border border-line">{own.map((s) => <li key={s.id} className="flex items-start justify-between gap-4 px-3 py-2 text-sm"><span className="mono w-20">{s.port}/{s.protocol}</span><span className="flex-1"><ServiceName hint={s.hint} /></span><Port state={s.state} /></li>)}</ul> :
          <p className="text-sm text-soft">{services.error ? 'The services could not be loaded.' : services.loading ? 'Loading' : 'No open port was found in the ports that were tried.'}</p>}
      </div>
      <Related device={d} />
      {history.data?.entries.length ? <div><h3 className="mb-1">What you recorded</h3><ul className="text-sm text-soft">{history.data.entries.slice(0, 20).map((h, i) => <li key={i}>{when(h.at)}: {h.detail}</li>)}</ul></div> : null}
    </Dialog>
  );
}

export function Devices() {
  const narrow = useNarrow();
  const [search, setSearch] = useState('');
  const [offset, setOffset] = useState(0);
  const [shown, setShown] = useState<Device>();
  const networks = useNetworks();
  const list = useApi<Page<Device>>(query('/devices', { search: exactly(narrow.at, '\n') ?? search, network: narrow.network, offset, limit: 50 }));
  // A link to one device opens it, until it is closed.
  const [left, setLeft] = useState(false);
  const linked = narrow.at && !left ? (list.data?.items.find((d) => !d.superseded) ?? list.data?.items[0]) : undefined;
  const open = shown ?? linked;
  const close = () => { setShown(undefined); setLeft(true); };
  return (
    <>
      <Heading title="Devices" actions={!narrow.at && <Search label="Search devices" value={search} onChange={(v) => { setSearch(v); setOffset(0); }} />}>Addresses that answered, or that the operating system knew, on every network you scanned.</Heading>
      <Narrowed page="devices" by={narrow} />
      <Panel>
        <Listing list={list} onMove={setOffset} empty={search || narrow.at ? <Empty title="Nothing matches">Try a part of an address, a label or a hardware address.</Empty> : <Empty title="No devices yet">They appear here after a scan. <a className="text-accent underline" href="#/scans">Prepare a scan</a></Empty>}>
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
      {open && <Details key={open.id} device={open} onClose={close} onSaved={() => { close(); list.reload(); }} />}
    </>
  );
}
