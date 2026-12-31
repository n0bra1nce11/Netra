import { useRef, useState } from 'react';
import { download, query } from '../api/client';
import { useAction, useApi } from '../api/hooks';
import type { Change, Finding, Observation, Page, Run } from '../api/types';
import { count, when, where } from '../components/format';
import { LevelMark, RunState } from '../components/states';
import { Button, Check, Empty, Heading, Listing, Notice, Panel, Problem, Select } from '../components/ui';

interface Report {
  minimized?: boolean;
  runs?: Run[];
  observations?: Observation[];
  findings?: Finding[];
  changes?: Change[];
  applications?: { id: string; name: string }[];
  limitations?: string[];
}

export function Reports() {
  const [offset, setOffset] = useState(0);
  const runs = useApi<Page<Run>>(query('/runs', { offset, limit: 25 }));
  const [chosen, setChosen] = useState<string[]>([]);
  const [format, setFormat] = useState('html');
  const [addresses, setAddresses] = useState(false);
  const [names, setNames] = useState(false);
  const [preview, setPreview] = useState<Report>();
  const act = useAction();
  const body = (f: string) => ({ run_ids: chosen, format: f, addresses, names });
  const version = useRef(0); // a preview of an earlier choice must not stand beside the new one
  const change = (f: () => void) => { version.current++; setPreview(undefined); f(); };
  const show = () => void act.run(async () => {
    const asked = version.current;
    const r = JSON.parse(await (await download('/reports', body('json'))).blob.text()) as Report;
    if (asked === version.current) setPreview(r);
  });
  const save = () => void act.run(async () => {
    const { blob, name } = await download('/reports', body(format));
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = name;
    a.click();
    setTimeout(() => { URL.revokeObjectURL(a.href); }, 10000);
  });
  return (
    <>
      <Heading title="Reports">Export the evidence of chosen scans. What is private stays out unless you include it.</Heading>
      <div className="grid items-start gap-5 lg:grid-cols-[1fr_20rem]">
        <Panel title="Scans to include" note="Up to 10">
          <Listing list={runs} onMove={setOffset} empty={<Empty title="No scans yet"><a className="text-accent underline" href="#/scans">Prepare a scan</a></Empty>}>
            {(items) => (
              <ul className="divide-y divide-line">
                {items.map((r) => (
                  <li key={r.id} className="flex flex-wrap items-center justify-between gap-3 px-4 py-2.5">
                    <Check label={`${r.scope_name || r.profile || 'Scan'}, ${when(r.started_at)}`} checked={chosen.includes(r.id)} disabled={chosen.length >= 10 && !chosen.includes(r.id)}
                      onChange={(e) => { change(() => { setChosen(e.target.checked ? [...chosen, r.id] : chosen.filter((x) => x !== r.id)); }); }} />
                    <span className="text-sm"><RunState state={r.state} /></span>
                  </li>
                ))}
              </ul>
            )}
          </Listing>
        </Panel>
        <Panel title="Contents">
          <div className="space-y-4 px-4 py-4">
            <Check label="Show addresses and host names" checked={addresses} onChange={(e) => { change(() => { setAddresses(e.target.checked); }); }} hint="Off, hosts are called host-1, host-2 and so on." />
            <Check label="Show titles, owners and your names" checked={names} onChange={(e) => { change(() => { setNames(e.target.checked); }); }} hint="Off, page titles, scope names and applications are left out." />
            <Select label="Format" value={format} onChange={(e) => { setFormat(e.target.value); }}><option value="html">HTML, to read or print</option><option value="csv">CSV, for a spreadsheet</option><option value="json">JSON, for programs</option></Select>
            {(addresses || names) && <Notice>The file will show details of your network. Keep it where only the right people can read it.</Notice>}
            <Problem text={act.error} />
            <div className="flex gap-2"><Button disabled={!chosen.length || act.busy} onClick={show}>Preview</Button><Button tone="main" disabled={!chosen.length || act.busy} onClick={save}>Export</Button></div>
          </div>
        </Panel>
      </div>
      {preview && (
        <div className="mt-5" aria-live="polite">
          <Panel title="Preview" note={`${count(preview.runs?.length ?? 0, 'scan')}, ${count(preview.observations?.length ?? 0, 'observation')}, ${count(preview.findings?.length ?? 0, 'finding')}, ${count(preview.changes?.length ?? 0, 'change')}${preview.applications?.length ? `, ${count(preview.applications.length, 'application')}` : ''}`}>
            <div className="grid gap-5 px-4 py-4 md:grid-cols-2">
              <div><h3 className="mb-1">Observations</h3><ul className="text-sm">{preview.observations?.slice(0, 12).map((o) => <li key={o.id} className="break-words"><span className="mono">{where({ address: o.address, port: o.port ?? 0, hostname: o.hostname ?? '' })}</span> {o.service?.name ?? o.web?.title ?? ''}</li>)}</ul></div>
              <div><h3 className="mb-1">Findings</h3><ul className="space-y-1 text-sm">{preview.findings?.slice(0, 12).map((f) => <li key={f.id + f.run_id} className="flex flex-wrap justify-between gap-2"><span>{f.title} <span className="mono text-soft">{where(f)}</span></span><LevelMark level={f.level} /></li>)}</ul></div>
            </div>
            <div className="border-t border-line px-4 py-3 text-sm"><h3>Limits every copy states</h3><ul className="mt-1 list-disc pl-5 text-soft">{preview.limitations?.map((l) => <li key={l}>{l}</li>)}</ul></div>
          </Panel>
        </div>
      )}
    </>
  );
}
