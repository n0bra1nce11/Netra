import { useContext, useState } from 'react';
import { query, send } from '../api/client';
import { useAction, useApi } from '../api/hooks';
import type { Change, Page } from '../api/types';
import { Live } from '../app/live';
import { ChangeTable } from '../components/ChangeTable';
import { exactly, Narrowed, PageLink, useNarrow } from '../components/links';
import { Empty, Heading, Listing, Panel, Problem, Search } from '../components/ui';

export function Changes() {
  const narrow = useNarrow();
  const [search, setSearch] = useState('');
  const [offset, setOffset] = useState(0);
  const list = useApi<Page<Change>>(query('/changes', { search: exactly(narrow.at, '\n') ?? search, network: narrow.network, run: narrow.run, offset, limit: 50 }));
  const act = useAction();
  const { refresh } = useContext(Live);
  return (
    <>
      <Heading title="Changes" actions={!narrow.at && <Search label="Search changes" value={search} onChange={(v) => { setSearch(v); setOffset(0); }} />}>
        What is different from the scan before. A difference is reported only where both scans looked. To compare any two scans, see <PageLink page="runs">Past scans</PageLink>.
      </Heading>
      <Narrowed page="changes" by={narrow} />
      <div className="space-y-3.5">
        <Problem text={act.error} />
        <Panel>
          <Listing list={list} onMove={setOffset} empty={search || narrow.at || narrow.run ? <Empty title="No changes here" /> : <Empty title="No changes yet">Scan the same scope again to see what changed.</Empty>}>
            {(items) => <ChangeTable changes={items} onSeen={(c) => void act.run(async () => { await send('POST', `/changes/${encodeURIComponent(c.id)}/acknowledge`); list.reload(); refresh(); })} />}
          </Listing>
        </Panel>
      </div>
    </>
  );
}
