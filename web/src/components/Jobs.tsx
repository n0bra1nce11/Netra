import { useContext, useState } from 'react';
import { query, send } from '../api/client';
import { useAction, useApi } from '../api/hooks';
import { Live } from '../app/live';
import { placeOf, usePlaces } from '../app/placeContext';
import type { Change, Finding, Job, Page, Run } from '../api/types';
import { count, when } from './format';
import { PageLink } from './links';
import { Button, Problem } from './ui';

// Until the page is loaded again; the process forgets old jobs by itself.
const dismissed = new Set<string>();

/** What the latest scan found, with the way to each part. */
function Outcome({ job: j, runId, onDismiss }: { job: Job; runId: string; onDismiss: () => void }) {
  const run = useApi<Run>(`/runs/${encodeURIComponent(runId)}`).data;
  const changes = useApi<Page<Change>>(query('/changes', { run: runId, limit: 1 })).data;
  const findings = useApi<Page<Finding>>(query('/findings', { run: runId, limit: 1 })).data;
  const answered = run?.coverage.targets?.filter((t) => t.host_state === 'reachable').length ?? 0;
  const title = j.state === 'completed' ? 'Scan finished' : 'Scan ended early';
  if (!run) return null; // deleted meanwhile, or not loaded yet
  return (
    <section role="status" aria-label={title} className="flex flex-wrap items-center justify-between gap-3 border border-line border-l-4 border-l-accent bg-panel px-4 py-3 text-sm">
      <div className="min-w-0">
        <p><span className="font-semibold">{title}</span> <span className="text-soft">{run.scope_name || run.profile}, {when(run.finished_at)}{j.state === 'completed' ? '' : '. What it did not reach is unknown.'}</span></p>
        <ul className="mt-1 flex flex-wrap gap-x-5 gap-y-1">
          <li><PageLink page="devices" narrow={{ network: run.network_id }}>{count(answered, 'device')} answered</PageLink></li>
          {changes && <li>{run.compared_with ? <PageLink page="changes" narrow={{ run: run.id }}>{count(changes.total, 'change')}</PageLink> : <span className="text-soft">There is no earlier scan to compare with</span>}</li>}
          {findings && <li><PageLink page="findings" narrow={{ run: run.id }}>{count(findings.total, 'finding')}</PageLink></li>}
          <li><PageLink page="runs" narrow={{ run: run.id }}>Details</PageLink></li>
        </ul>
      </div>
      <Button onClick={onDismiss}>Dismiss</Button>
    </section>
  );
}

/** The jobs in progress, with a way to stop each, and those that failed: a scan
 * that never began leaves no run that would tell of it. When none is in progress,
 * the outcome of the latest one. */
export function Jobs() {
  const { status, refresh } = useContext(Live);
  const { places, place } = usePlaces();
  // What ended elsewhere is told there. A scan at work is shown everywhere, to
  // be stopped, and with the name of its place.
  const mine = (j: Job) => !place || !j.network_id || placeOf(places, j.network_id)?.id === place.id;
  const stop = useAction();
  const jobs = status?.jobs.filter((j) => j.state === 'running' || j.state === 'queued') ?? [];
  const [, redraw] = useState(0);
  const failed = status?.jobs.filter((j) => mine(j) && (j.state === 'failed' || (j.state === 'cancelled' && !j.run_id)) && !dismissed.has(j.id)) ?? [];
  const dismiss = (id: string) => { dismissed.add(id); redraw((n) => n + 1); };
  const done = jobs.length ? undefined : status?.jobs.filter((j) => mine(j) && j.run_id && j.finished_at && j.state !== 'failed').sort((a, b) => (b.finished_at ?? '').localeCompare(a.finished_at ?? ''))[0];
  const last = done && !dismissed.has(done.id) ? done : undefined;
  if (!jobs.length && !failed.length && !stop.error && !last) return null;
  return (
    <div className="mb-5 space-y-3">
      <Problem text={stop.error} />
      {failed.map((j) => (
        <div key={j.id} role="alert" className="flex flex-wrap items-center justify-between gap-3 border border-critical bg-panel px-3 py-2 text-sm">
          <span className="min-w-0 break-words"><span className="font-semibold">A scan {j.state === 'failed' ? 'failed' : 'was cancelled before it began'}, {when(j.finished_at)}.</span> {j.error}</span>
          <Button onClick={() => { dismiss(j.id); }}>Dismiss</Button>
        </div>
      ))}
      {last?.run_id && <Outcome key={last.id} job={last} runId={last.run_id} onDismiss={() => { dismiss(last.id); }} />}
      {jobs.map((j) => {
        const share = j.planned ? Math.round((j.attempted / j.planned) * 100) : 0;
        return (
          <div key={j.id} className=" border border-line bg-panel px-4 py-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <p className="text-sm"><span className="font-semibold">{j.kind === 'scan' ? 'Scan in progress' : 'Scheduled scan in progress'}{!mine(j) && `, ${placeOf(places, j.network_id)?.name ?? 'another place'}`}</span> <span className="text-soft">{j.attempted} of {j.planned} attempts, {j.found} open so far</span></p>
              <Button disabled={stop.busy} onClick={() => void stop.run(async () => { await send('POST', `/jobs/${encodeURIComponent(j.id)}/cancel`); refresh(); })}>Cancel scan</Button>
            </div>
            <div role="progressbar" aria-label="Attempts made" aria-valuemin={0} aria-valuemax={j.planned} aria-valuenow={j.attempted} className="segments mt-2.5 h-3 overflow-hidden bg-track">
              <div className="working h-full bg-accent" style={{ width: `${share}%` }} />
            </div>
          </div>
        );
      })}
    </div>
  );
}
