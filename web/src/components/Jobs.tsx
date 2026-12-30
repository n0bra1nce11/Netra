import { useContext } from 'react';
import { send } from '../api/client';
import { useAction } from '../api/hooks';
import { Live } from '../app/live';
import { Button, Problem } from './ui';

/** The jobs in progress, with a way to stop each. */
export function Jobs() {
  const { status, refresh } = useContext(Live);
  const stop = useAction();
  const jobs = status?.jobs.filter((j) => j.state === 'running' || j.state === 'queued') ?? [];
  if (!jobs.length && !stop.error) return null;
  return (
    <div className="mb-5 space-y-3">
      <Problem text={stop.error} />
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
