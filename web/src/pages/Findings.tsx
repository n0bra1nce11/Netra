import { useContext, useState } from 'react';
import { query, send } from '../api/client';
import { useAction, useApi } from '../api/hooks';
import type { Finding, Page, Summary } from '../api/types';
import { Live } from '../app/live';
import { Levels } from '../components/charts';
import { when, where } from '../components/format';
import { DeviceLink, exactly, Narrowed, PageLink, useNarrow } from '../components/links';
import { confidence, LevelMark, State } from '../components/states';
import { Button, Empty, Facts, Heading, Listing, Notice, Panel, Problem, Search } from '../components/ui';

function Item({ f, onSeen, busy }: { f: Finding; onSeen: () => void; busy: boolean }) {
  return (
    <li className={`border-l-4 px-4 py-4 ${f.stale ? 'border-l-line' : { attention: 'border-l-serious', review: 'border-l-warning', info: 'border-l-neutral' }[f.level]}`}>
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <h2 className="text-[15px]">{f.title}</h2>
          <p className="text-sm break-all"><DeviceLink address={f.address} network={f.network_id}>{where(f)}</DeviceLink></p>
        </div>
        <div className="flex items-center gap-3 text-sm">
          {f.stale ? <State look="neutral" title="A later scan looked again and this did not apply any more.">No longer observed</State> : <LevelMark level={f.level} />}
          {f.acknowledged ? <span className="text-soft">Seen</span> : !f.stale && <Button disabled={busy} aria-label={`Mark as seen: ${f.title}, ${where(f)}`} onClick={onSeen}>Mark as seen</Button>}
        </div>
      </div>
      <p className="mt-2 max-w-3xl text-sm">{f.evidence}</p>
      <details className="mt-2 text-sm">
        <summary className="font-semibold text-accent">What this means and what to do</summary>
        <div className="mt-2 max-w-3xl"><Facts rows={[['What to do', f.recommendation], ['Matters for', f.applicability], ['Limits', f.limitation], ['Known by', confidence(f.confidence)], ['Observed', `${when(f.observed_at)}${f.occurrences > 1 ? `, in ${f.occurrences} scans` : ''}`], ['Rule', <span className="mono">{f.rule}</span>], ['Scan', <PageLink page="runs" narrow={{ run: f.run_id }}>Show the scan</PageLink>]]} /></div>
      </details>
    </li>
  );
}

export function Findings() {
  const narrow = useNarrow();
  const [search, setSearch] = useState('');
  const [offset, setOffset] = useState(0);
  const list = useApi<Page<Finding>>(query('/findings', { search: exactly(narrow.at, '\n') ?? search, network: narrow.network, run: narrow.run, offset, limit: 50 }));
  const whole = !narrow.at && !narrow.network && !narrow.run && !search;
  const summary = useApi<Summary>('/summary');
  const act = useAction();
  const { refresh } = useContext(Live);
  return (
    <>
      <Heading title="Findings" actions={!narrow.at && <Search label="Search findings" value={search} onChange={(v) => { setSearch(v); setOffset(0); }} />}>Things worth checking, each with its evidence, its limits and what to do.</Heading>
      <Narrowed page="findings" by={narrow} />
      <div className="space-y-3.5">
        <Notice>A finding is not a vulnerability, and an empty list does not mean that a network is secure. There is no overall score.</Notice>
        {whole && summary.data && (list.data?.total ?? 0) > 0 && <Panel title="By level"><div className="px-4 py-4"><Levels summary={summary.data} /></div></Panel>}
        <Problem text={act.error} />
        <Panel>
          <Listing list={list} onMove={setOffset} empty={<Empty title={search ? 'Nothing matches' : 'No findings'}>{search || narrow.at || narrow.run ? undefined : 'Findings appear here when a scan observes something its rules point at.'}</Empty>}>
            {(items) => <ul className="divide-y divide-line">{items.map((f) => <Item key={f.id} f={f} busy={act.busy} onSeen={() => void act.run(async () => { await send('POST', `/findings/${encodeURIComponent(f.id)}/acknowledge`); list.reload(); refresh(); })} />)}</ul>}
          </Listing>
        </Panel>
      </div>
    </>
  );
}
