import { useContext, useState } from 'react';
import { send } from '../api/client';
import { useAction } from '../api/hooks';
import { Live } from '../app/live';
import { when } from './format';
import { Button, Problem } from './ui';

// Until the page is loaded again; the process forgets old jobs by itself.
const dismissed = new Set<string>();

/** The jobs in progress, with a way to stop each, and those that failed: a scan
 * that never began leaves no run that would tell of it. */
export function Jobs() {
  const { status, refresh } = useContext(Live);
  const stop = useAction();
  const jobs = status?.jobs.filter((j) => j.state === 'running' || j.state === 'queued') ?? [];
  const [, redraw] = useState(0);
  const failed = status?.jobs.filter((j) => (j.state === 'failed' || (j.state === 'cancelled' && !j.run_id)) && !dismissed.has(j.id)) ?? [];
  if (!jobs.length && !failed.length && !stop.error) return null;
  return (
    <div className="mb-5 space-y-3">
      <Problem text={stop.error} />
      {failed.map((j) => (
        <div key={j.id} role="alert" className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-critical bg-panel px-3 py-2 text-sm">
          <span className="min-w-0 break-words"><span className="font-medium">A scan {j.state === 'failed' ? 'failed' : 'was cancelled before it began'}, {when(j.finished_at)}.</span> {j.error}</span>
          <Button onClick={() => { dismissed.add(j.id); redraw((n) => n + 1); }}>Dismiss</Button>
        </div>
      ))}
      {jobs.map((j) => {
        const share = j.planned ? Math.round((j.attempted / j.planned) * 100) : 0;
        return (
          <div key={j.id} className="rounded-xl border border-line bg-panel px-4 py-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <p className="text-sm"><span className="font-medium">{j.kind === 'scan' ? 'Scan in progress' : 'Scheduled scan in progress'}</span> <span className="text-soft">{j.attempted} of {j.planned} attempts, {j.found} open so far</span></p>
              <Button disabled={stop.busy} onClick={() => void stop.run(async () => { await send('POST', `/jobs/${encodeURIComponent(j.id)}/cancel`); refresh(); })}>Cancel scan</Button>
            </div>
            <div role="progressbar" aria-label="Attempts made" aria-valuemin={0} aria-valuemax={j.planned} aria-valuenow={j.attempted} className="mt-2.5 h-2 overflow-hidden rounded-full bg-accent-wash">
              <div className="h-full rounded-full bg-accent transition-[width]" style={{ width: `${share}%` }} />
            </div>
          </div>
        );
      })}
    </div>
  );
}
