import { useContext, useState } from 'react';
import { query, send } from '../api/client';
import { useAction, useApi } from '../api/hooks';
import type { Finding, Page } from '../api/types';
import { Live } from '../app/live';
import { when, where } from '../components/format';
import { confidence, LevelMark, State } from '../components/states';
import { Button, Empty, Facts, Heading, Loading, Notice, Pager, Panel, Problem, Search } from '../components/ui';

function Item({ f, onSeen, busy }: { f: Finding; onSeen: () => void; busy: boolean }) {
  return (
    <li className="px-4 py-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <h3 className="text-[15px]">{f.title}</h3>
          <p className="mono text-sm break-all text-soft">{where(f)}</p>
        </div>
        <div className="flex items-center gap-3 text-sm">
          {f.stale ? <State look="neutral" title="A later scan looked again and this did not apply any more.">No longer observed</State> : <LevelMark level={f.level} />}
          {f.acknowledged ? <span className="text-soft">Seen</span> : !f.stale && <Button disabled={busy} aria-label={`Mark as seen: ${f.title}, ${where(f)}`} onClick={onSeen}>Mark as seen</Button>}
        </div>
      </div>
      <p className="mt-2 max-w-3xl text-sm">{f.evidence}</p>
      <details className="mt-2 text-sm">
        <summary className="font-medium text-accent">What this means and what to do</summary>
        <div className="mt-2 max-w-3xl"><Facts rows={[['What to do', f.recommendation], ['Matters for', f.applicability], ['Limits', f.limitation], ['Known by', confidence(f.confidence)], ['Observed', `${when(f.observed_at)}${f.occurrences > 1 ? `, in ${f.occurrences} runs` : ''}`], ['Rule', <span className="mono">{f.rule}</span>], ['Run', <span className="mono">{f.run_id}</span>]]} /></div>
      </details>
    </li>
  );
}

export function Exposure() {
  const [search, setSearch] = useState('');
  const [offset, setOffset] = useState(0);
  const list = useApi<Page<Finding>>(query('/findings', { search, offset, limit: 50 }));
  const act = useAction();
  const { refresh } = useContext(Live);
  return (
    <>
      <Heading title="Exposure" actions={<Search label="Search findings" value={search} onChange={(v) => { setSearch(v); setOffset(0); }} />}>Observations a person should look at, each with its evidence and its limits.</Heading>
      <div className="space-y-5">
        <Notice>A finding is not a vulnerability, and an empty list does not mean that a network is secure. There is no overall score.</Notice>
        <Problem text={act.error} />
        <Panel title="Findings">
          {list.error ? <div className="p-4"><Problem text={list.error} /></div> : !list.data ? <Loading /> : !list.data.items.length ? <Empty title={search ? 'Nothing matches' : 'No findings'}>{search ? undefined : 'Findings appear here when a scan observes something its rules point at.'}</Empty> : (
            <><ul className="divide-y divide-line">{list.data.items.map((f) => <Item key={f.id} f={f} busy={act.busy} onSeen={() => void act.run(async () => { await send('POST', `/findings/${encodeURIComponent(f.id)}/acknowledge`); list.reload(); refresh(); })} />)}</ul><Pager page={list.data} onMove={setOffset} /></>
          )}
        </Panel>
      </div>
    </>
  );
}
