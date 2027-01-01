import { useContext, useState } from 'react';
import { get, query, send, sendFile } from '../api/client';
import { useAction, useApi } from '../api/hooks';
import type { Change, Observation, Page, Run } from '../api/types';
import { usePlaces } from '../app/placeContext';
import { Live } from '../app/live';
import { ChangeTable } from '../components/ChangeTable';
import { Meter } from '../components/charts';
import { count, when, where } from '../components/format';
import { DeviceLink, PageLink, useNarrow } from '../components/links';
import { confidence, Host, RunState } from '../components/states';
import { Button, Confirm, Dialog, Empty, Facts, Heading, Listing, Loading, Notice, Panel, Problem, Select, Table } from '../components/ui';

const nameOf = (r: Run) => r.scope_name || r.profile || 'Scan';

/** An imported scan names no network, so the user says where it belongs. */
function ImportPlace({ run }: { run: string }) {
  const { places, reload } = usePlaces();
  const act = useAction();
  return (
    <>
      <select aria-label="Place of this imported scan" className="min-h-9 border border-control bg-panel px-2 text-sm" disabled={act.busy} value={places.find((p) => p.imports?.includes(run))?.id ?? ''}
        onChange={(e) => void act.run(async () => { await send('PUT', `/runs/${encodeURIComponent(run)}/place`, { id: e.target.value }); reload(); })}>
        <option value="" disabled>None yet</option>{places.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
      </select>
      <Problem text={act.error} />
    </>
  );
}

function RunDetails({ id, onClose }: { id: string; onClose: () => void }) {
  const run = useApi<Run>(`/runs/${encodeURIComponent(id)}`);
  const obs = useApi<{ observations: Observation[] }>(`/runs/${encodeURIComponent(id)}/observations`);
  const { places } = usePlaces();
  const r = run.data;
  const c = r?.coverage;
  const shown = obs.data?.observations.slice(0, 500) ?? [];
  return (
    <Dialog wide title={r ? `${nameOf(r)}, ${when(r.started_at)}` : 'Scan'} onClose={onClose}>
      <Problem text={run.error ?? obs.error} />
      {!r || !c ? !run.error && <Loading /> : (
        <>
          <Facts rows={[
            ['State', <RunState state={r.state} />], ['Coverage', `${c.attempted} of ${c.planned} planned attempts${c.reason ? `; ${c.reason}` : ''}`], ['Seen from', <span className="mono">{c.vantage}</span>],
            ['Ports', <span className="mono">{c.ports?.join(', ')}</span>], ['Methods', c.methods?.join(', ')], ['Compared with', r.source === 'native' && (r.compared_with ? <span className="mono">{r.compared_with}</span> : 'No earlier scan asked the same, so no changes were looked for')],
            ['Changes', r.source === 'native' && r.compared_with && <PageLink page="changes" narrow={{ run: r.id }}>What changed since then</PageLink>],
            ['Place', r.source === 'import' && places.length > 0 && <ImportPlace run={r.id} />],
            ['Error', r.error], ['Scan', <span className="mono">{r.id}</span>],
          ]} />
          <div><h3 className="mb-1">Addresses</h3>
            <ul className="max-h-56 divide-y divide-line overflow-y-auto border border-line text-sm" tabIndex={0} aria-label="Addresses">
              {c.targets?.map((t) => <li key={t.address} className="flex flex-wrap items-baseline gap-x-4 px-3 py-1.5"><span className="w-32"><DeviceLink address={t.host_state === 'reachable' ? t.address : ''} network={r.source === 'native' ? r.network_id : undefined}>{t.address}</DeviceLink></span><Host state={t.host_state} /><span className="text-soft">{[t.open?.length && `open ${t.open.join(', ')}`, t.closed?.length && `${t.closed.length} refused`, t.no_response?.length && `${t.no_response.length} without an answer`, t.untested?.length && `${t.untested.length} untried`, t.errors?.length && `${t.errors.length} failed here`].filter(Boolean).join('; ')}</span></li>)}
            </ul>
          </div>
          <div><h3 className="mb-1">Evidence</h3>
            <ul className="max-h-72 divide-y divide-line overflow-y-auto border border-line text-sm" tabIndex={0} aria-label="Evidence">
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
  const options = <><option value="">Choose a scan</option>{runs.map((r) => <option key={r.id} value={r.id}>{when(r.started_at)}, {nameOf(r)}</option>)}</>;
  const go = () => void act.run(async () => {
    setOut(undefined);
    setOut((await get<{ changes: Change[] }>(query('/compare', { before, after }))).changes);
  });
  return (
    <>
      <div className="grid items-end gap-3 px-4 py-4 md:grid-cols-[1fr_1fr_auto]">
        <Select label="Earlier scan" value={before} onChange={(e) => { setBefore(e.target.value); setOut(undefined); }}>{options}</Select>
        <Select label="Later scan" value={after} onChange={(e) => { setAfter(e.target.value); setOut(undefined); }}>{options}</Select>
        <Button disabled={!before || !after || before === after || swapped || act.busy} onClick={go}>Compare</Button>
      </div>
      {swapped && <p className="px-4 pb-4 text-sm">The earlier scan started after the later one. Choose them the other way round.</p>}
      {(all.error ?? act.error) && <div className="px-4 pb-4"><Problem text={all.error ?? act.error} /></div>}
      {out && (out.length ? <ChangeTable changes={out} /> : <Empty title="No differences">In what both scans looked at, nothing differs.</Empty>)}
    </>
  );
}

export function Runs() {
  const narrow = useNarrow();
  const { refresh } = useContext(Live);
  const { place } = usePlaces();
  const [more, setMore] = useState<string>();
  const [offset, setOffset] = useState(0);
  const runs = useApi<Page<Run>>(query('/runs', { offset, limit: 25 }));
  const baselines = useApi<{ baselines: Record<string, string> | null }>('/baselines');
  const act = useAction();
  const [shown, setShown] = useState(narrow.run);
  const [removing, setRemoving] = useState<Run>();
  const [imported, setImported] = useState<Run>();
  const isBase = (r: Run) => baselines.data?.baselines?.[r.network_id] === r.id;
  const toggle = (r: Run) => void act.run(async () => {
    await (isBase(r) ? send('DELETE', `/baselines/${encodeURIComponent(r.network_id)}`) : send('POST', `/runs/${encodeURIComponent(r.id)}/baseline`));
    baselines.reload();
  });
  const take = (f: File | undefined) => {
    if (f) void act.run(async () => { setImported(undefined); setImported(await sendFile<Run>(query('/import', { place: place?.id }), f)); runs.reload(); });
  };
  return (
    <>
      <Heading title="Past scans" actions={
        <label className="inline-flex min-h-9 cursor-pointer items-center border border-control bg-panel px-3 text-sm font-semibold focus-within:outline-2 focus-within:outline-offset-2 focus-within:outline-accent hover:bg-accent-wash">
          Import Nmap XML
          <input type="file" accept=".xml,application/xml,text/xml" className="sr-only" disabled={act.busy} onChange={(e) => { take(e.target.files?.[0]); e.target.value = ''; }} />
        </label>
      }>Every scan with its evidence. Compare two of them, or choose one as the baseline.</Heading>
      <div className="space-y-3.5">
        {!removing && <Problem text={act.error} />}
        {imported && <Notice>Imported {count(imported.observations, 'observation')}. They stay separate from live results.{imported.coverage.reason ? ` Note: ${imported.coverage.reason}.` : ''}</Notice>}
        <Panel title="Scans" note="A baseline is the scan you accept as normal. Later differences from it become findings.">
          <Listing list={runs} onMove={setOffset} empty={<Empty title="No scans yet"><a className="text-accent" href="#/scans">Prepare a scan</a></Empty>}>
            {(items) => (
              <Table name="Scans" rows={items} columns={[
                { head: 'Scan', cell: (r) => <><span className="font-semibold">{nameOf(r)}</span><span className="block min-w-24 text-xs text-soft">{when(r.started_at)}{r.source === 'import' ? ', imported' : ''}{isBase(r) ? ', baseline' : ''}</span></> },
                { head: 'State', cell: (r) => <RunState state={r.state} /> },
                { head: 'Coverage', wide: true, cell: (r) => <span className="block w-40"><span className="mb-1.5 block">{r.coverage.attempted} of {r.coverage.planned} attempts</span><Meter part={r.coverage.attempted} whole={r.coverage.planned} /></span> },
                { head: 'Observations', wide: true, cell: (r) => r.observations },
                { head: 'Actions', cell: (r) => (
                  <span className="flex flex-wrap gap-2">
                    <Button aria-label={`Details of the scan ${when(r.started_at)}`} onClick={() => { setShown(r.id); }}>Details</Button>
                    <Button aria-expanded={more === r.id} aria-label={`More for the scan ${when(r.started_at)}`} onClick={() => { setMore(more === r.id ? undefined : r.id); }}>{more === r.id ? 'Less' : 'More'}</Button>
                    {more === r.id && r.source === 'native' && <Button disabled={act.busy} aria-label={`${isBase(r) ? 'Remove baseline' : 'Use as baseline'}: scan ${when(r.started_at)}`} onClick={() => { toggle(r); }}>{isBase(r) ? 'Remove baseline' : 'Use as baseline'}</Button>}
                    {more === r.id && <Button aria-label={`Delete the scan ${when(r.started_at)}`} disabled={isBase(r)} title={isBase(r) ? 'Remove the baseline first' : undefined} onClick={() => { act.clear(); setRemoving(r); }}>Delete</Button>}
                  </span>) },
              ]} />
            )}
          </Listing>
        </Panel>
        {(runs.data?.items.length ?? 0) > 1 && <Panel title="Compare two scans"><Compare /></Panel>}
      </div>
      {shown && <RunDetails id={shown} onClose={() => { setShown(undefined); }} />}
      {removing && <Confirm title="Delete this scan?" action="Delete" busy={act.busy} error={act.error} onClose={() => { setRemoving(undefined); }}
        onConfirm={() => void act.run(async () => { await send('DELETE', `/runs/${encodeURIComponent(removing.id)}`); setRemoving(undefined); runs.reload(); refresh(); })}>
        The evidence and changes of {nameOf(removing)}, {when(removing.started_at)}, are deleted for good. Devices, services and your labels stay.
      </Confirm>}
    </>
  );
}
