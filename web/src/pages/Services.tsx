import { useState } from 'react';
import { query, send } from '../api/client';
import { useAction, useApi, useNetworks } from '../api/hooks';
import type { Page, Service } from '../api/types';
import { when } from '../components/format';
import { DeviceLink, exactly, Narrowed, useNarrow } from '../components/links';
import { Port, ServiceName } from '../components/states';
import { Empty, Heading, Listing, Panel, Problem, Search, Table } from '../components/ui';

export function Services() {
  const narrow = useNarrow();
  const [search, setSearch] = useState('');
  const [offset, setOffset] = useState(0);
  const list = useApi<Page<Service>>(query('/services', { search: exactly(narrow.at, ':') ?? search, network: narrow.network, offset, limit: 50 }));
  const act = useAction();
  const networks = useNetworks();
  return (
    <>
      <Heading title="Services" actions={!narrow.at && <Search label="Search services" value={search} onChange={(v) => { setSearch(v); setOffset(0); }} />}>Ports that accepted a connection, and what is known about the program behind them.</Heading>
      <Narrowed page="services" by={narrow} />
      <div className="mb-3"><Problem text={act.error} /></div>
      <Panel>
        <Listing list={list} onMove={setOffset} empty={search || narrow.at ? <Empty title="Nothing matches">Try an address, a port as :8080, or a product.</Empty> : <Empty title="No services yet">Open ports appear here after a scan. <a className="text-accent underline" href="#/scans">Prepare a scan</a></Empty>}>
          {(items) => (
            <Table name="Services" rows={items} columns={[
              { head: 'Address', cell: (s) => <DeviceLink address={s.address} network={s.network_id}>{`${s.address}:${s.port}`}</DeviceLink> },
              { head: 'Service', cell: (s) => <ServiceName hint={s.hint} /> },
              { head: 'State', cell: (s) => <Port state={s.state} /> },
              ...(networks.several ? [{ head: 'Network', cell: (s: Service) => networks.nameOf(s.network_id) }] : []),
              { head: 'Evidence', wide: true, cell: (s) => s.hint.basis || '–' },
              { head: 'Last seen', wide: true, cell: (s) => when(s.last_seen) },
              { head: 'Known to you', cell: (s) => (
                <input type="checkbox" className="size-4 accent-accent" aria-label={`I know ${s.address}:${s.port}`} checked={s.reviewed} disabled={act.busy}
                  onChange={(e) => void act.run(async () => { await send('PUT', `/services/${encodeURIComponent(s.id)}`, { reviewed: e.target.checked }); list.reload(); })} />
              ) },
            ]} />
          )}
        </Listing>
      </Panel>
    </>
  );
}
