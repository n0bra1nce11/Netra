import { useState } from 'react';
import { get, query, send, sendFile } from '../api/client';
import { useAction, useApi } from '../api/hooks';
import type { Change, Observation, Page, Run } from '../api/types';
import { count, when, where } from '../components/format';
import { confidence, Host, Kind, RunState } from '../components/states';
import { Button, Confirm, Dialog, Empty, Facts, Heading, Listing, Loading, Notice, Panel, Problem, Select, Table } from '../components/ui';

const nameOf = (r: Run) => r.scope_name || r.profile || 'Scan';

function ChangeTable({ changes, onSeen }: { changes: Change[]; onSeen?: (c: Change) => void }) {
  return (
    <Table name="Changes" rows={changes} columns={[
      { head: 'What', cell: (c) => <Kind kind={c.kind} /> },
      { head: 'Where', cell: (c) => <span className="mono">{where(c)}</span> },
      { head: 'Evidence', cell: (c) => <><span>{c.detail}</span>{(c.before || c.after) && <span className="block text-xs text-soft">before: {c.before || 'nothing'}; after: {c.after || 'nothing'}</span>}</> },
      { head: 'When', wide: true, cell: (c) => when(c.detected_at) },
      ...(onSeen ? [{ head: 'Seen', cell: (c: Change) => c.acknowledged ? <span className="text-soft">Seen</span> : <Button aria-label={`Mark as seen: ${where(c)}`} onClick={() => { onSeen(c); }}>Mark as seen</Button> }] : []),
    ]} />
  );
}

function RunDetails({ id, onClose }: { id: string; onClose: () => void }) {
  const run = useApi<Run>(`/runs/${encodeURIComponent(id)}`);
  const obs = useApi<{ observations: Observation[] }>(`/runs/${encodeURIComponent(id)}/observations`);
  const r = run.data;
  const c = r?.coverage;
  const shown = obs.data?.observations.slice(0, 500) ?? [];
  return (
    <Dialog wide title={r ? `${nameOf(r)}, ${when(r.started_at)}` : 'Run'} onClose={onClose}>
      <Problem text={run.error ?? obs.error} />
      {!r || !c ? !run.error && <Loading /> : (
        <>
          <Facts rows={[
            ['State', <RunState state={r.state} />], ['Coverage', `${c.attempted} of ${c.planned} planned attempts${c.reason ? `; ${c.reason}` : ''}`], ['Seen from', <span className="mono">{c.vantage}</span>],
            ['Ports', <span className="mono">{c.ports?.join(', ')}</span>], ['Methods', c.methods?.join(', ')], ['Compared with', r.source === 'native' && (r.compared_with ? <span className="mono">{r.compared_with}</span> : 'No earlier run asked the same, so no changes were looked for')],
            ['Error', r.error], ['Run', <span className="mono">{r.id}</span>],
          ]} />
          <div><h3 className="mb-1">Addresses</h3>
            <ul className="max-h-56 divide-y divide-line overflow-y-auto rounded-lg border border-line text-sm" tabIndex={0} aria-label="Addresses">
              {c.targets?.map((t) => <li key={t.address} className="flex flex-wrap items-baseline gap-x-4 px-3 py-1.5"><span className="mono w-32">{t.address}</span><Host state={t.host_state} /><span className="text-soft">{[t.open?.length && `open ${t.open.join(', ')}`, t.closed?.length && `${t.closed.length} refused`, t.no_response?.length && `${t.no_response.length} without an answer`, t.untested?.length && `${t.untested.length} untried`, t.errors?.length && `${t.errors.length} failed here`].filter(Boolean).join('; ')}</span></li>)}
            </ul>
          </div>
          <div><h3 className="mb-1">Evidence</h3>
            <ul className="max-h-72 divide-y divide-line overflow-y-auto rounded-lg border border-line text-sm" tabIndex={0} aria-label="Evidence">
              {shown.map((o) => <li key={o.id} className="px-3 py-1.5"><span className="mono">{where({ address: o.address, port: o.port ?? 0, hostname: o.hostname ?? '' })}</span> {o.web ? `${o.web.scheme} ${o.web.status} ${o.web.title ?? ''}` : o.service ? [o.service.name, o.service.product, o.service.version].filter(Boolean).join(' ') : ''}<span className="block text-xs text-soft">{confidence(o.service?.confidence ?? o.evidence.confidence)} by {o.evidence.method}, {when(o.evidence.observed_at)}{o.evidence.redacted ? ', parts removed before storage' : ''}{o.evidence.note ? `, ${o.evidence.note}` : ''}</span></li>)}
              {!shown.length && <li className="px-3 py-2 text-soft">{obs.loading ? 'Loading' : 'Nothing answered.'}</li>}
            </ul>
            {(obs.data?.observations.length ?? 0) > shown.length && <p className="mt-1 text-xs text-soft">The first {shown.length} of {obs.data?.observations.length} are shown. A report has all of them.</p>}
          </div>
        </>
      )}
    </Dialog>
  );
}

function Compare() {
  const all = useApi<Page<Run>>(query('/runs', { limit: 500 }));
  const runs = all.data?.items ?? [];
  const [before, setBefore] = useState('');
  const [after, setAfter] = useState('');
  const [out, setOut] = useState<Change[]>();
  const act = useAction();
  const time = (id: string) => runs.find((r) => r.id === id)?.started_at ?? '';
  const swapped = before !== '' && after !== '' && time(before) > time(after);
  const options = <><option value="">Choose a run</option>{runs.map((r) => <option key={r.id} value={r.id}>{when(r.started_at)}, {nameOf(r)}</option>)}</>;
  const go = () => void act.run(async () => {
    setOut(undefined);
    setOut((await get<{ changes: Change[] }>(query('/compare', { before, after }))).changes);
  });
  return (
    <>
      <div className="grid items-end gap-3 px-4 py-4 md:grid-cols-[1fr_1fr_auto]">
        <Select label="Earlier run" value={before} onChange={(e) => { setBefore(e.target.value); setOut(undefined); }}>{options}</Select>
        <Select label="Later run" value={after} onChange={(e) => { setAfter(e.target.value); setOut(undefined); }}>{options}</Select>
        <Button disabled={!before || !after || before === after || swapped || act.busy} onClick={go}>Compare</Button>
      </div>
      {swapped && <p className="px-4 pb-4 text-sm">The earlier run started after the later one. Choose them the other way round.</p>}
      {(all.error ?? act.error) && <div className="px-4 pb-4"><Problem text={all.error ?? act.error} /></div>}
      {out && (out.length ? <ChangeTable changes={out} /> : <Empty title="No differences">In what both runs looked at, nothing differs.</Empty>)}
    </>
  );
}

export function History() {
  const [runOffset, setRunOffset] = useState(0);
  const [offset, setOffset] = useState(0);
  const runs = useApi<Page<Run>>(query('/runs', { offset: runOffset, limit: 25 }));
  const changes = useApi<Page<Change>>(query('/changes', { offset, limit: 50 }));
  const baselines = useApi<{ baselines: Record<string, string> | null }>('/baselines');
  const act = useAction();
  const [shown, setShown] = useState<string>();
  const [removing, setRemoving] = useState<Run>();
  const [imported, setImported] = useState<Run>();
  const isBase = (r: Run) => baselines.data?.baselines?.[r.network_id] === r.id;
  const toggle = (r: Run) => void act.run(async () => {
    await (isBase(r) ? send('DELETE', `/baselines/${encodeURIComponent(r.network_id)}`) : send('POST', `/runs/${encodeURIComponent(r.id)}/baseline`));
    baselines.reload();
  });
  const take = (f: File | undefined) => {
    if (f) void act.run(async () => { setImported(undefined); setImported(await sendFile<Run>('/import', f)); runs.reload(); });
  };
  return (
    <>
      <Heading title="History" actions={
        <label className="inline-flex min-h-9 cursor-pointer items-center rounded-lg border border-control bg-panel px-3 text-sm font-medium focus-within:outline-2 focus-within:outline-offset-2 focus-within:outline-accent hover:bg-accent-wash">
          Import Nmap XML
          <input type="file" accept=".xml,application/xml,text/xml" className="sr-only" disabled={act.busy} onChange={(e) => { take(e.target.files?.[0]); e.target.value = ''; }} />
        </label>
      }>Past runs and the differences between them. A difference is reported only where both runs looked.</Heading>
      <div className="space-y-5">
        {!removing && <Problem text={act.error} />}
        {imported && <Notice>Imported {count(imported.observations, 'observation')}. They stay separate from live results.{imported.coverage.reason ? ` Note: ${imported.coverage.reason}.` : ''}</Notice>}
        <Panel title="Changes">
          <Listing list={changes} onMove={setOffset} empty={<Empty title="No changes yet">Scan the same scope again to see what changed.</Empty>}>
            {(items) => <ChangeTable changes={items} onSeen={(c) => void act.run(async () => { await send('POST', `/changes/${encodeURIComponent(c.id)}/acknowledge`); changes.reload(); })} />}
          </Listing>
        </Panel>
        <Panel title="Runs" note="A baseline is the run you accept as normal. Later differences from it become findings.">
          <Listing list={runs} onMove={setRunOffset} empty={<Empty title="No runs yet"><a className="text-accent underline" href="#/scans">Prepare a scan</a></Empty>}>
            {(items) => (
              <Table name="Runs" rows={items} columns={[
                { head: 'Run', cell: (r) => <><span className="font-medium">{nameOf(r)}</span><span className="block text-xs text-soft">{when(r.started_at)}{r.source === 'import' ? ', imported' : ''}{isBase(r) ? ', baseline' : ''}</span></> },
                { head: 'State', cell: (r) => <RunState state={r.state} /> },
                { head: 'Coverage', wide: true, cell: (r) => `${r.coverage.attempted} of ${r.coverage.planned} attempts` },
                { head: 'Observations', wide: true, cell: (r) => r.observations },
                { head: 'Actions', cell: (r) => (
                  <span className="flex flex-wrap gap-2">
                    <Button aria-label={`Details of the run ${when(r.started_at)}`} onClick={() => { setShown(r.id); }}>Details</Button>
                    {r.source === 'native' && <Button disabled={act.busy} aria-label={`${isBase(r) ? 'Remove baseline' : 'Use as baseline'}: run ${when(r.started_at)}`} onClick={() => { toggle(r); }}>{isBase(r) ? 'Remove baseline' : 'Use as baseline'}</Button>}
                    <Button aria-label={`Delete the run ${when(r.started_at)}`} disabled={isBase(r)} title={isBase(r) ? 'Remove the baseline first' : undefined} onClick={() => { act.clear(); setRemoving(r); }}>Delete</Button>
                  </span>) },
              ]} />
            )}
          </Listing>
        </Panel>
        {(runs.data?.items.length ?? 0) > 1 && <Panel title="Compare two runs"><Compare /></Panel>}
      </div>
      {shown && <RunDetails id={shown} onClose={() => { setShown(undefined); }} />}
      {removing && <Confirm title="Delete this run?" action="Delete" busy={act.busy} error={act.error} onClose={() => { setRemoving(undefined); }}
        onConfirm={() => void act.run(async () => { await send('DELETE', `/runs/${encodeURIComponent(removing.id)}`); setRemoving(undefined); runs.reload(); changes.reload(); })}>
        The evidence and changes of {nameOf(removing)}, {when(removing.started_at)}, are deleted for good. Devices, services and your labels stay.
      </Confirm>}
    </>
  );
}
