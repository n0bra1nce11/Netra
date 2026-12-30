import { useContext } from 'react';
import { logout } from '../api/client';
import { useAction, useApi } from '../api/hooks';
import type { Settings as Values } from '../api/types';
import { Live } from '../app/live';
import { setTheme, useTheme, type Theme } from '../app/theme';
import { bytes, duration } from '../components/format';
import { State } from '../components/states';
import { Button, Facts, Heading, Loading, Panel, Problem, Select } from '../components/ui';

export function Settings() {
  const { status } = useContext(Live);
  const settings = useApi<Values>('/settings');
  const doctor = useApi<{ checks: { name: string; ok: boolean; detail: string }[] }>('/doctor');
  const theme = useTheme();
  const act = useAction();
  const v = settings.data;
  return (
    <>
      <Heading title="Settings" actions={<Button disabled={act.busy} onClick={() => void act.run(logout)}>Sign out of this page</Button>}>Netra keeps everything on this computer and sends nothing about you anywhere.</Heading>
      <div className="grid items-start gap-5 lg:grid-cols-2">
        <Panel title="Appearance">
          <div className="max-w-xs px-4 py-4"><Select label="Theme" value={theme} onChange={(e) => { setTheme(e.target.value as Theme); }}><option value="system">Same as the system</option><option value="light">Light</option><option value="dark">Dark</option></Select></div>
        </Panel>
        <Panel title="Installation">
          <div className="space-y-4 px-4 py-4">
            <Problem text={act.error ?? settings.error} />
            {!v ? !settings.error && <Loading /> : <Facts rows={[['Version', v.version.version], ['Commit', <span className="mono">{v.version.commit}</span>], ['Platform', `${v.version.platform}, ${v.version.go}`], ['Data directory', <span className="mono break-all">{v.state_dir}</span>], ['Address', <span className="mono">127.0.0.1:{v.port}</span>],
              ['Storage', status && `${bytes(status.storage.used_bytes)} of ${bytes(status.storage.limit_bytes)}, ${bytes(status.storage.backup_bytes)} of backups`], ['External scanner', `${v.adapter.tool}: ${v.adapter.installed ? 'installed' : 'not installed'}; Netra only imports its files`]]} />}
          </div>
        </Panel>
        <Panel title="Limits" note="They hold for all scans together. Change them in config.json in the data directory, then restart Netra.">
          <div className="px-4 py-4">{!v ? <Loading /> : <Facts rows={[['Addresses per scan', String(v.budget.max_addresses)], ['Attempts per second', String(v.budget.attempts_per_second)], ['At the same time', String(v.budget.max_concurrent)], ['Wait for a connection', duration(v.budget.connect_timeout_ns)], ['Longest scan', duration(v.budget.run_timeout_ns)], ['Shortest interval', duration(v.min_interval_ns)]]} />}</div>
        </Panel>
        <Panel title="Self-check" note="Sends no traffic" actions={<Button onClick={doctor.reload}>Check again</Button>}>
          {doctor.error ? <div className="p-4"><Problem text={doctor.error} /></div> : !doctor.data ? <Loading /> : <ul className="divide-y divide-line">{doctor.data.checks.map((c) => <li key={c.name} className="px-4 py-2.5 text-sm"><span className="flex justify-between gap-3"><span className="font-medium">{c.name}</span><State look={c.ok ? 'good' : 'warning'}>{c.ok ? 'Fine' : 'Look at this'}</State></span><span className="text-soft">{c.detail}</span></li>)}</ul>}
        </Panel>
      </div>
    </>
  );
}
