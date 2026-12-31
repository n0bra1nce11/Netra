import { useContext, useState } from 'react';
import { send } from '../api/client';
import { useAction, useApi, useNow } from '../api/hooks';
import type { Approval, Schedule, ScheduleEvent } from '../api/types';
import { Live } from '../app/live';
import { count, duration, when } from '../components/format';
import { Jobs } from '../components/Jobs';
import { State } from '../components/states';
import { Button, Confirm, Dialog, Empty, Heading, Input, Loading, Notice, Panel, Problem, Select, Table } from '../components/ui';

const intervals: [number, string][] = [[15, '15 minutes'], [30, '30 minutes'], [60, '1 hour'], [240, '4 hours'], [720, '12 hours'], [1440, '1 day'], [10080, '7 days']];

function Edit({ schedule: s, approvals, onClose, onSaved }: { schedule: Schedule | undefined; approvals: Approval[]; onClose: () => void; onSaved: () => void }) {
  const now = useNow();
  const valid = approvals.filter((a) => !a.revoked && new Date(a.expires_at).getTime() > now);
  const [name, setName] = useState(s?.name ?? '');
  const [minutes, setMinutes] = useState(String(s ? Math.round(s.interval_ns / 6e10) : 60));
  const [approval, setApproval] = useState(valid.some((a) => a.id === s?.approval_id) ? (s?.approval_id ?? '') : '');
  const act = useAction();
  const known = intervals.some(([m]) => String(m) === minutes);
  const until = valid.find((a) => a.id === approval)?.expires_at;
  const tooLate = until !== undefined && now + Number(minutes) * 60000 >= new Date(until).getTime();
  return (
    <Dialog title={s ? `Enable ${s.name}` : 'Add a schedule'} onClose={onClose} footer={
      <><Button onClick={onClose}>Close</Button><Button tone="main" disabled={act.busy || !name.trim() || !approval || tooLate} onClick={() => void act.run(async () => {
        const body = { name, interval_minutes: Number(minutes), approval_id: approval };
        await (s ? send('PUT', `/schedules/${encodeURIComponent(s.id)}`, body) : send('POST', '/schedules', body));
        onSaved();
      })}>Enable</Button></>
    }>
      <Input label="Name" value={name} maxLength={100} onChange={(e) => { setName(e.target.value); }} />
      <Select label="Repeat every" value={minutes} onChange={(e) => { setMinutes(e.target.value); }}>
        {!known && <option value={minutes}>{duration(Number(minutes) * 6e10)}</option>}
        {intervals.map(([m, t]) => <option key={m} value={m}>{t}</option>)}
      </Select>
      {valid.length ? (
        <Select label="Approval" value={approval} onChange={(e) => { setApproval(e.target.value); }} hint={until ? `The schedule pauses when the approval ends, ${when(until)}.` : 'The schedule repeats exactly this plan.'}>
          <option value="">Choose one</option>
          {valid.map((a) => <option key={a.id} value={a.id}>{a.plan.name || 'Unnamed scope'}, {count(a.plan.targets.length, 'address', 'addresses')}, until {when(a.expires_at)}</option>)}
        </Select>
      ) : <Notice>There is no valid approval. Prepare a scan and choose “Approve only” first.</Notice>}
      <Problem text={tooLate ? 'This approval ends before the first scan. Choose a shorter interval, or approve the scope for longer.' : act.error} />
    </Dialog>
  );
}

export function Schedules() {
  const { status, refresh } = useContext(Live);
  const list = useApi<{ schedules: Schedule[] }>('/schedules');
  const events = useApi<{ events: ScheduleEvent[] }>('/schedules/events');
  const approvals = useApi<{ approvals: Approval[] }>('/approvals');
  const act = useAction();
  const [editing, setEditing] = useState<{ schedule?: Schedule }>();
  const [removing, setRemoving] = useState<Schedule>();
  const on = status?.monitoring ?? false;
  const reload = () => { list.reload(); events.reload(); refresh(); };
  const names = new Map(list.data?.schedules.map((s) => [s.id, s.name]));
  return (
    <>
      <Heading title="Scheduled scans" actions={<Button onClick={() => { setEditing({}); }}>Add a schedule</Button>}>Repeat approved scans and notice changes while Netra runs.</Heading>
      <Jobs />
      <div className="space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-4 rounded-lg border border-line bg-panel px-4 py-4">
          <div>
            <p className="font-medium"><State look={on ? 'good' : 'open'}>{on ? 'Schedules are running' : 'Schedules are not running'}</State></p>
            <p className="mt-0.5 max-w-xl text-sm text-soft">{on ? `Since ${when(status?.monitoring_since)}. You can close this page. It goes on until you stop it or this computer shuts off, on most systems also after you log out.` : 'Nothing is scanned by itself. Netra never starts on login.'}</p>
          </div>
          <Button tone={on ? 'plain' : 'main'} disabled={act.busy || !status} onClick={() => void act.run(async () => { await send('POST', on ? '/monitor/stop' : '/monitor/start'); reload(); })}>{on ? 'Stop schedules' : 'Start schedules'}</Button>
        </div>
        {!removing && <Problem text={act.error} />}
        <Panel title="Schedules">
          {list.error ? <div className="p-4"><Problem text={list.error} /></div> : !list.data ? <Loading /> : !list.data.schedules.length ? <Empty title="No schedules yet">A schedule repeats one approved plan. It pauses if the network, the route or the approval changes.</Empty> : (
            <Table name="Schedules" rows={list.data.schedules} columns={[
              { head: 'Schedule', cell: (s) => <><span className="font-medium">{s.name}</span><span className="block text-xs text-soft">every {duration(s.interval_ns)}</span></> },
              { head: 'State', cell: (s) => <><State look={s.state === 'enabled' ? 'good' : s.state === 'paused' ? 'warning' : 'neutral'}>{{ enabled: 'Enabled', paused: 'Paused', disabled: 'Disabled' }[s.state]}</State>{s.reason && <span className="block text-xs">{s.reason}</span>}</> },
              { head: 'Last result', wide: true, cell: (s) => <>{s.last_result || 'Not run yet'}{s.last_run_at && <span className="block text-xs text-soft">{when(s.last_run_at)}</span>}</> },
              { head: 'Next', cell: (s) => <>{when(s.next_run_at)}{s.missed > 0 && <span className="block text-xs text-soft">{count(s.missed, 'scan')} missed</span>}</> },
              { head: 'Actions', cell: (s) => (
                <span className="flex flex-wrap gap-2">
                  {s.state === 'enabled' ? <Button disabled={act.busy} aria-label={`Disable ${s.name}`} onClick={() => void act.run(async () => { await send('POST', `/schedules/${encodeURIComponent(s.id)}/disable`); reload(); })}>Disable</Button> : <Button aria-label={`Enable ${s.name}`} onClick={() => { setEditing({ schedule: s }); }}>Enable</Button>}
                  <Button aria-label={`Delete ${s.name}`} onClick={() => { act.clear(); setRemoving(s); }}>Delete</Button>
                </span>) },
            ]} />
          )}
        </Panel>
        {events.data?.events.length ? (
          <Panel title="What happened">
            <ul className="max-h-80 divide-y divide-line overflow-y-auto" tabIndex={0} aria-label="What happened">
              {events.data.events.map((e, i) => <li key={i} className="flex flex-wrap gap-x-4 px-4 py-2 text-sm"><span className="w-44 text-soft">{when(e.at)}</span><span className="font-medium">{names.get(e.schedule_id) ?? 'Deleted schedule'}</span><span>{e.event}</span>{e.detail && <span className="text-soft">{e.detail}</span>}</li>)}
            </ul>
          </Panel>
        ) : null}
      </div>
      {editing && <Edit schedule={editing.schedule} approvals={approvals.data?.approvals ?? []} onClose={() => { setEditing(undefined); }} onSaved={() => { setEditing(undefined); reload(); }} />}
      {removing && <Confirm title={`Delete ${removing.name}?`} action="Delete" busy={act.busy} error={act.error} onClose={() => { setRemoving(undefined); }}
        onConfirm={() => void act.run(async () => { await send('DELETE', `/schedules/${encodeURIComponent(removing.id)}`); setRemoving(undefined); reload(); })}>
        Its scan in progress stops. The scans it made stay in Past scans.
      </Confirm>}
    </>
  );
}
