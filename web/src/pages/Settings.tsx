import { useContext, useState } from 'react';
import { logout, send } from '../api/client';
import { useAction, useApi } from '../api/hooks';
import type { Settings as Values } from '../api/types';
import { Live } from '../app/live';
import { setTheme, useTheme, type Theme } from '../app/theme';
import { bytes, duration } from '../components/format';
import { State } from '../components/states';
import { Button, Dialog, Facts, Heading, Input, Loading, Notice, Panel, Problem, Select } from '../components/ui';

export function Settings() {
  const { status } = useContext(Live);
  const settings = useApi<Values>('/settings');
  const doctor = useApi<{ checks: { name: string; ok: boolean; detail: string }[] }>('/doctor');
  const theme = useTheme();
  const act = useAction();
  const [editing, setEditing] = useState(false);
  const v = settings.data;
  return (
    <>
      <Heading title="Settings" actions={<Button disabled={act.busy} onClick={() => void act.run(logout)}>Sign out of this page</Button>}>Netra keeps everything on this computer and sends nothing about you anywhere.</Heading>
      <div className="grid items-start gap-3.5 lg:grid-cols-2">
        <Panel title="Appearance">
          <div className="max-w-xs px-4 py-4"><Select label="Theme" value={theme} onChange={(e) => { setTheme(e.target.value as Theme); }}><option value="system">Same as the system</option><option value="dark">Terminal</option><option value="night">Night watch</option><option value="light">Light</option></Select></div>
        </Panel>
        <Panel title="Installation">
          <div className="space-y-4 px-4 py-4">
            <Problem text={act.error ?? settings.error} />
            {!v ? !settings.error && <Loading /> : <Facts rows={[['Version', v.version.version], ['Commit', <span className="mono">{v.version.commit}</span>], ['Platform', `${v.version.platform}, ${v.version.go}`], ['Data directory', <span className="mono break-all">{v.state_dir}</span>], ['Address', <span className="mono">127.0.0.1:{v.port}</span>],
              ['Storage', status && `${bytes(status.storage.used_bytes)} of ${bytes(status.storage.limit_bytes)}, ${bytes(status.storage.backup_bytes)} of backups`], ['External scanner', `${v.adapter.tool}: ${v.adapter.installed ? 'installed' : 'not installed'}; Netra only imports its files`]]} />}
          </div>
        </Panel>
        <Panel title="Limits" note="In use now. They hold for all scans together." actions={<Button disabled={!v} onClick={() => { setEditing(true); }}>Change</Button>}>
          {v?.restart && <div className="px-4 pt-4"><Notice>The saved settings differ from the ones in use. They apply after <span className="mono">netra stop</span> and a new start.</Notice></div>}
          <div className="px-4 py-4">{!v ? <Loading /> : <Facts rows={[['Addresses per scan', String(v.budget.max_addresses)], ['Attempts per second', String(v.budget.attempts_per_second)], ['At the same time', String(v.budget.max_concurrent)], ['Wait for a connection', duration(v.budget.connect_timeout_ns)], ['Longest scan', duration(v.budget.run_timeout_ns)], ['Shortest interval', duration(v.min_interval_ns)]]} />}</div>
        </Panel>
        <Panel title="Self-check" note="Sends no traffic" actions={<Button onClick={doctor.reload}>Check again</Button>}>
          {doctor.error ? <div className="p-4"><Problem text={doctor.error} /></div> : !doctor.data ? <Loading /> : <ul className="divide-y divide-line">{doctor.data.checks.map((c) => <li key={c.name} className="px-4 py-2.5 text-sm"><span className="flex justify-between gap-3"><span className="font-semibold">{c.name}</span><State look={c.ok ? 'good' : 'warning'}>{c.ok ? 'Fine' : 'Look at this'}</State></span><span className="text-soft">{c.detail}</span></li>)}</ul>}
        </Panel>
      </div>
      {editing && v && <Limits saved={v.saved} onClose={() => { setEditing(false); }} onSaved={() => { setEditing(false); settings.reload(); }} />}
    </>
  );
}

const names: Record<string, [string, string?]> = {
  port: ['Port of this dashboard'], max_addresses: ['Addresses per scan', 'At most 1024'], max_concurrent: ['Connections at the same time', 'At most 64'], attempts_per_second: ['Attempts per second', 'At most 50'],
  connect_timeout: ['Wait for a connection', 'Such as 1s; at most 5s'], probe_timeout: ['Wait for a service to identify itself', 'Such as 3s; at most 10s'], run_timeout: ['Longest scan', 'Such as 10m; at most 1h'],
  min_interval: ['Shortest interval of a schedule', 'Such as 1h; at least 15m'], max_database_bytes: ['Storage in bytes'],
};

function Limits({ saved, onClose, onSaved }: { saved: Values['saved']; onClose: () => void; onSaved: () => void }) {
  const [x, setX] = useState<Record<string, string>>(() => Object.fromEntries(saved.map((s) => [s.name, s.value])));
  const act = useAction();
  const changed = Object.fromEntries(saved.filter((s) => (x[s.name] ?? '').trim() !== s.value).map((s) => [s.name, x[s.name]?.trim() ?? '']));
  return (
    <Dialog wide title="Change limits" onClose={onClose} footer={
      <><Button onClick={onClose}>Close</Button><Button tone="main" disabled={act.busy || !Object.keys(changed).length} onClick={() => void act.run(async () => { await send('PUT', '/settings', changed); onSaved(); })}>Save</Button></>
    }>
      <p className="text-sm text-soft">They apply after the next start of Netra. Approvals keep their number of addresses and timeouts. An empty field goes back to the default.</p>
      <div className="grid gap-3 sm:grid-cols-2">
        {saved.map((s) => <Input key={s.name} label={names[s.name]?.[0] ?? s.name} value={x[s.name] ?? ''} placeholder={s.default} hint={names[s.name]?.[1] ?? ''} onChange={(e) => { setX({ ...x, [s.name]: e.target.value }); }} />)}
      </div>
      <Problem text={act.error} />
    </Dialog>
  );
}
