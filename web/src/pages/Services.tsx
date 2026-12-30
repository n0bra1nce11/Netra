import { useState } from 'react';
import { query, send } from '../api/client';
import { useAction, useApi } from '../api/hooks';
import type { Page, Service } from '../api/types';
import { when } from '../components/format';
import { Port, ServiceName } from '../components/states';
import { Empty, Heading, Loading, Pager, Panel, Problem, Search, Table } from '../components/ui';

export function Services() {
  const [search, setSearch] = useState('');
  const [offset, setOffset] = useState(0);
  const list = useApi<Page<Service>>(query('/services', { search, offset, limit: 50 }));
  const act = useAction();
  return (
    <>
      <Heading title="Services" actions={<Search label="Search services" value={search} onChange={(v) => { setSearch(v); setOffset(0); }} />}>Ports that accepted a connection, and what is known about the program behind them.</Heading>
      <div className="mb-3"><Problem text={act.error} /></div>
      <Panel>
        {list.error ? <div className="p-4"><Problem text={list.error} /></div> : !list.data ? <Loading /> : !list.data.items.length ? (
          search ? <Empty title="Nothing matches">Try an address, a port as :8080, or a product.</Empty> : <Empty title="No services yet">Open ports appear here after a scan. <a className="text-accent underline" href="#/scans">Prepare a scan</a></Empty>
        ) : (
          <>
            <Table name="Services" rows={list.data.items} columns={[
              { head: 'Address', cell: (s) => <span className="mono font-medium">{s.address}:{s.port}</span> },
              { head: 'Service', cell: (s) => <ServiceName hint={s.hint} /> },
              { head: 'State', cell: (s) => <Port state={s.state} /> },
              { head: 'Evidence', wide: true, cell: (s) => s.hint.basis || '–' },
              { head: 'Last seen', wide: true, cell: (s) => when(s.last_seen) },
              { head: 'Known to you', cell: (s) => (
                <input type="checkbox" className="size-4 accent-accent" aria-label={`I know ${s.address}:${s.port}`} checked={s.reviewed} disabled={act.busy}
                  onChange={(e) => void act.run(async () => { await send('PUT', `/services/${encodeURIComponent(s.id)}`, { reviewed: e.target.checked }); list.reload(); })} />
              ) },
            ]} />
            <Pager page={list.data} onMove={setOffset} />
          </>
        )}
      </Panel>
    </>
  );
}
