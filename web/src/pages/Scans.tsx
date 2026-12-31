import { useContext, useState } from 'react';
import { send } from '../api/client';
import { messageOf, useAction, useApi, useNow } from '../api/hooks';
import type { Approval, HostMapping, Job, NetInterface, Plan, PlaceChoice, Profile, Scope } from '../api/types';
import { Live } from '../app/live';
import { usePlaces } from '../app/placeContext';
import { count, duration, when } from '../components/format';
import { Jobs } from '../components/Jobs';
import { State } from '../components/states';
import { Area, Button, Check, Confirm, Dialog, Empty, Facts, Heading, Input, Loading, Notice, Panel, Problem, Select, Table } from '../components/ui';

const split = (s: string) => s.split(/[\s,]+/).filter(Boolean);

function mappings(s: string): HostMapping[] {
  return s.split('\n').map((l) => l.trim()).filter(Boolean).map((l) => {
    const [name = '', address = '', ...rest] = l.split(/[\s=]+/);
    if (!name || !address || rest.length) throw new Error(`“${l}” is not a host name and an address, such as wiki.example 10.0.0.5`);
    return { name, address };
  });
}

function ports(s: string): number[] {
  return split(s).flatMap((p) => {
    const m = /^(\d{1,5})(?:-(\d{1,5}))?$/.exec(p);
    const from = Number(m?.[1]);
    const to = Number(m?.[2] ?? m?.[1]);
    if (!m || from < 1 || to > 65535 || to < from) throw new Error(`“${p}” is not a port or a range such as 8000-8010`);
    if (to - from >= 1024) throw new Error('A scan can have at most 1024 ports');
    return Array.from({ length: to - from + 1 }, (_, i) => from + i);
  });
}

interface Draft {
  scope: Scope;
  profile: Profile;
  /** Where a network without a place goes. */
  place?: PlaceChoice;
}

function Review({ draft, plan, onClose, onDone }: { draft: Draft; plan: Plan; onClose: () => void; onDone: (problem?: string) => void }) {
  const [agreed, setAgreed] = useState(false);
  const [hours, setHours] = useState('8');
  const [reference, setReference] = useState('');
  const act = useAction();
  const { refresh } = useContext(Live);
  const { places, here, follow } = usePlaces();
  const known = here.find((h) => h.network_id === plan.network_id)?.place_id;
  const belongs = draft.place ? ('name' in draft.place ? `${draft.place.name}, a new place` : places.find((p) => p.id === (draft.place as { id: string }).id)?.name) : places.find((p) => p.id === known)?.name;
  const approve = (scan: boolean) =>
    void act.run(async () => {
      const a = await send<Approval>('POST', '/scopes/approve', { ...draft, digest: plan.digest, acknowledgement: { authorized: agreed, reference, valid_for_ns: Number(hours) * 3600e9 } });
      // The approval stands whatever becomes of the scan, so the form is done.
      let problem: string | undefined;
      try {
        if (scan) await send<Job>('POST', '/scans', { approval_id: a.id });
      } catch (e) {
        problem = `The scope is approved, but the scan did not start: ${messageOf(e)}`;
      }
      refresh();
      onDone(problem);
      if (!problem) follow(a.plan.network_id);
    });
  const e = plan.estimate;
  return (
    <Dialog wide title="Check what will be sent" onClose={onClose} footer={
      <>
        <Button onClick={onClose}>Cancel</Button>
        <Button disabled={!agreed || act.busy} onClick={() => { approve(false); }}>Approve only</Button>
        <Button tone="main" disabled={!agreed || act.busy} onClick={() => { approve(true); }}>Approve and scan</Button>
      </>
    }>
      <p className="text-sm">
        <strong>{count(e.connect_attempts, 'connection attempt')}</strong> to {count(plan.targets.length, 'address', 'addresses')} and {count(plan.ports.length, 'port')}, at most {plan.budget.attempts_per_second} a second, so it takes {e.minimum_duration_ns < 1e9 ? 'about a second' : `at least ${duration(e.minimum_duration_ns)}`}.
        Open ports can cause up to {e.max_probe_attempts} more connections to identify them.
      </p>
      {plan.warnings?.map((w) => <Notice key={w}>{w}</Notice>)}
      <Facts rows={[
        ['Place', belongs && <strong>{belongs}</strong>],
        ['Through', <span className="mono">{plan.source} on {plan.network.interface}</span>],
        ['Network', <span className="mono">{plan.network.prefix}{plan.network.gateway ? `, gateway ${plan.network.gateway}` : ', no gateway'}</span>],
        ['Ports', <span className="mono">{plan.ports.join(', ')}</span>],
        ['Methods', plan.methods.join(', ')],
        ['Host names', plan.hostnames?.map((h) => `${h.name} at ${h.address}`).join(', ')],
        ['Routed', plan.routed ? 'Some addresses are behind a gateway' : undefined],
      ]} />
      <details className=" border border-line px-3 py-2 text-sm">
        <summary className="font-semibold">Every address{plan.excluded?.length ? ` and ${plan.excluded.length} left out` : ''}</summary>
        <p className="mono mt-2 max-h-40 overflow-y-auto" tabIndex={0} role="region" aria-label="Addresses">{plan.targets.map((t) => t.address).join(', ')}</p>
        {plan.excluded?.length ? <ul className="mt-2 max-h-32 overflow-y-auto text-soft">{plan.excluded.map((x) => <li key={x.address}><span className="mono">{x.address}</span>: {x.reason}</li>)}</ul> : null}
      </details>
      <div className="grid gap-3 sm:grid-cols-2">
        <Select label="Approval is valid for" value={hours} onChange={(x) => { setHours(x.target.value); }}>
          <option value="1">1 hour</option><option value="8">8 hours</option><option value="24">1 day</option><option value="168">7 days</option><option value="720">30 days, the longest</option>
        </Select>
        <Input label="Reference" hint="Optional, such as a ticket" maxLength={200} value={reference} onChange={(x) => { setReference(x.target.value); }} />
      </div>
      <div className=" border border-line bg-sunken px-3 py-3">
        <Check checked={agreed} onChange={(x) => { setAgreed(x.target.checked); }} label="I am authorised to scan these addresses" hint="Netra records this statement. It cannot check it." />
      </div>
      <Problem text={act.error} />
    </Dialog>
  );
}

function ScopeForm({ onPreview }: { onPreview: (d: Draft, p: Plan) => void }) {
  const interfaces = useApi<{ interfaces: NetInterface[] }>('/interfaces');
  const profiles = useApi<{ profiles: Profile[] }>('/profiles');
  const act = useAction();
  const [iface, setIface] = useState('');
  const [targets, setTargets] = useState('');
  const [profile, setProfile] = useState('');
  const [custom, setCustom] = useState('');
  const [name, setName] = useState('');
  const [exclusions, setExclusions] = useState('');
  const [names, setNames] = useState('');
  const [routed, setRouted] = useState(false);
  const { places, here, reload } = usePlaces();
  const at = here.find((h) => h.identity.interface === iface);
  const known = places.find((p) => p.id === at?.place_id);
  const untold = at !== undefined && !at.network_id;
  const asks = at !== undefined && !untold && !known;
  const [joins, setJoins] = useState(false);
  const [site, setSite] = useState('');
  const [joined, setJoined] = useState('');
  const place: PlaceChoice | undefined = !asks ? undefined : joins ? { id: joined } : { name: site.trim() };
  const homeless = asks && !(joins ? joined : site.trim());
  const chosen = profiles.data?.profiles.find((p) => p.name === (profile || 'standard')) ?? profiles.data?.profiles[0];
  const preview = () =>
    void act.run(async () => {
      if (!chosen) return;
      const own = ports(custom);
      const draft: Draft = {
        scope: { name: name.trim(), interface: iface, targets: split(targets), exclusions: split(exclusions), hostnames: mappings(names), allow_routed: routed },
        profile: own.length ? { ...chosen, name: 'custom', ports: own } : chosen,
        ...(place ? { place } : {}),
      };
      onPreview(draft, await send<Plan>('POST', '/scopes/preview', draft));
    });
  return (
    <form className="space-y-4 px-4 py-4" onSubmit={(e) => { e.preventDefault(); preview(); }}>
      <Problem text={interfaces.error ?? profiles.error} />
      <div className="grid gap-4 md:grid-cols-2">
        <Select label="Interface" required value={iface} onChange={(e) => { setIface(e.target.value); }} hint="Only traffic through this interface is permitted.">
          <option value="">Choose one</option>
          {interfaces.data?.interfaces.map((i) => <option key={i.name} value={i.name} disabled={!i.scannable}>{i.name} {(i.prefixes ?? []).join(', ')}{i.scannable ? '' : ` – ${i.reason ?? 'cannot be used'}`}</option>)}
        </Select>
        {untold && (
          <div className="flex flex-wrap items-center justify-between gap-3 border border-warning bg-sunken px-4 py-3 text-sm md:col-span-2">
            <p className="min-w-0">Netra cannot tell yet which network this is, because this computer does not know its router <span className="mono">{at.identity.gateway}</span>. Open any web page, then check again.</p>
            <Button onClick={reload}>Check again</Button>
          </div>
        )}
        {asks && (
          <fieldset className="space-y-3 border border-accent bg-sunken px-4 py-3 md:col-span-2">
            <legend className="px-1 text-sm font-bold">Which place is this?</legend>
            <p className="text-sm text-soft">Netra has not scanned this network before: <span className="mono text-ink">{at.identity.prefix}{at.identity.gateway ? `, router ${at.identity.gateway}` : ''}</span></p>
            {places.length > 0 && (
              <div className="flex flex-wrap gap-x-6 gap-y-2 text-sm">
                <label className="flex items-center gap-2"><input type="radio" name="site" className="size-4 accent-accent" checked={!joins} onChange={() => { setJoins(false); }} />A new place</label>
                <label className="flex items-center gap-2"><input type="radio" name="site" className="size-4 accent-accent" checked={joins} onChange={() => { setJoins(true); }} />Another network of a place I have</label>
              </div>
            )}
            {joins ? (
              <Select label="Place" value={joined} onChange={(e) => { setJoined(e.target.value); }} hint="For example guest Wi-Fi beside staff Wi-Fi."><option value="">Choose one</option>{places.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}</Select>
            ) : <Input label="Name of the new place" value={site} maxLength={60} placeholder="Office" onChange={(e) => { setSite(e.target.value); }} hint="Its devices, services and findings are kept apart from other places." />}
          </fieldset>
        )}
        {known && <p className="text-sm md:col-span-2">This network belongs to <strong>{known.name}</strong>. What the scan finds goes there.</p>}
        <Input label="Targets" required value={targets} onChange={(e) => { setTargets(e.target.value); }} placeholder="10.0.0.0/28, 10.0.0.50" hint="Private IPv4 addresses or networks such as 10.0.0.0/28. Nothing is suggested, so that the scope is yours." />
        <Select label="Profile" value={chosen?.name ?? ''} onChange={(e) => { setProfile(e.target.value); }} hint={chosen ? `${chosen.description ?? ''}. ${count(chosen.ports.length, 'port')}.` : undefined}>
          {profiles.data?.profiles.map((p) => <option key={p.name} value={p.name}>{p.name}</option>)}
        </Select>
        <Input label="Scope name" value={name} maxLength={100} onChange={(e) => { setName(e.target.value); }} hint="Scans with the same name and profile are compared with each other." />
      </div>
      <details className=" border border-line px-3 py-2">
        <summary className="text-sm font-semibold">Ports, exclusions and host names</summary>
        <div className="mt-3 grid gap-4 md:grid-cols-2">
          <Input label="Own ports" value={custom} onChange={(e) => { setCustom(e.target.value); }} placeholder="80, 8000-8010" hint="Replaces the ports of the profile." />
          <Input label="Leave out" value={exclusions} onChange={(e) => { setExclusions(e.target.value); }} placeholder="10.0.0.1" hint="Addresses never to contact." />
          <Area label="Host names" value={names} onChange={(e) => { setNames(e.target.value); }} placeholder="wiki.example 10.0.0.5" hint="One name and address per line, for servers that answer by name. Netra asks no DNS server." />
          <Check checked={routed} onChange={(e) => { setRouted(e.target.checked); }} label="Allow addresses behind a gateway" hint="Off, only the directly connected network can be scanned." />
        </div>
      </details>
      <Problem text={act.error} />
      <div className="flex flex-wrap items-center gap-3">
        <Button type="submit" tone="main" disabled={act.busy || !iface || !targets.trim() || !chosen || homeless || untold}>Preview</Button>
        <p className="text-sm text-soft">{homeless ? 'Say which place this is first.' : 'A preview sends nothing.'}</p>
      </div>
    </form>
  );
}

function Approvals({ version }: { version: number }) {
  const list = useApi<{ approvals: Approval[] }>(`/approvals?v=${version}`);
  const act = useAction();
  const { refresh } = useContext(Live);
  const [revoking, setRevoking] = useState<Approval>();
  const now = useNow();
  if (list.error) return <div className="p-4"><Problem text={list.error} /></div>;
  if (!list.data) return <Loading />;
  if (!list.data.approvals.length) return <Empty title="No approvals yet">An approval belongs to one exact plan and one network, and it ends by itself.</Empty>;
  const valid = (a: Approval) => !a.revoked && new Date(a.expires_at).getTime() > now;
  return (
    <>
      {act.error && !revoking && <div className="p-4"><Problem text={act.error} /></div>}
      <Table name="Approvals" rows={list.data.approvals} columns={[
        { head: 'Scope', cell: (a) => <><span className="font-semibold">{a.plan.name || 'Unnamed scope'}</span><span className="block text-xs text-soft">{count(a.plan.targets.length, 'address', 'addresses')}, {count(a.plan.ports.length, 'port')}, profile {a.plan.profile || 'custom'}</span></> },
        { head: 'Network', wide: true, cell: (a) => <span className="mono">{a.plan.network.prefix} on {a.plan.network.interface}</span> },
        { head: 'Validity', cell: (a) => a.revoked ? <State look="neutral">Revoked</State> : valid(a) ? <><State look="good">Valid</State><span className="block text-xs text-soft">until {when(a.expires_at)}</span></> : <State look="neutral">Expired</State> },
        { head: 'Actions', cell: (a) => valid(a) ? (
          <span className="flex flex-wrap gap-2">
            <Button disabled={act.busy} aria-label={`Scan again: ${a.plan.name || a.id}`} onClick={() => void act.run(async () => { await send('POST', '/scans', { approval_id: a.id }); refresh(); })}>Scan again</Button>
            <Button aria-label={`Revoke: ${a.plan.name || a.id}`} onClick={() => { act.clear(); setRevoking(a); }}>Revoke</Button>
          </span>) : <span className="text-soft">Prepare a new scan</span> },
      ]} />
      {revoking && <Confirm title="Revoke this approval?" action="Revoke" busy={act.busy} error={act.error} onClose={() => { setRevoking(undefined); }}
        onConfirm={() => void act.run(async () => { await send('POST', `/approvals/${encodeURIComponent(revoking.id)}/revoke`); setRevoking(undefined); list.reload(); refresh(); })}>
        Scans that run under it stop, and its schedules are paused. A revoked approval cannot be used again.
      </Confirm>}
    </>
  );
}

export function Scans() {
  const [review, setReview] = useState<{ draft: Draft; plan: Plan }>();
  const [version, setVersion] = useState(0);
  const [problem, setProblem] = useState<string>();
  return (
    <>
      <Heading title="New scan">Choose what to look at, read exactly what would be sent, then approve it.</Heading>
      <Jobs />
      <div className="space-y-3.5">
        <Problem text={problem} />
        <div className="grid items-start gap-3.5 xl:grid-cols-[minmax(0,1fr)_19rem]">
        <Panel title="What to scan"><ScopeForm onPreview={(draft, plan) => { setProblem(undefined); setReview({ draft, plan }); }} /></Panel>
        <Panel title="How a scan works">
          <ol className="space-y-4 px-4 py-4 text-sm">
            {[['Choose', 'You name the interface and the private addresses.'], ['Preview', 'You read every address, port and limit. Nothing is sent.'], ['Approve', 'You state that you are authorised. Only then does Netra connect.'], ['Review', 'You see what answered, what changed and what to check.']].map(([t, d], i) => (
              <li key={t} className="flex gap-3"><span aria-hidden="true" className="grid size-6 shrink-0 place-items-center border border-accent text-xs font-semibold text-accent">{i + 1}</span><span><span className="block font-semibold">{t}</span><span className="block text-soft">{d}</span></span></li>
            ))}
          </ol>
        </Panel>
        </div>
        <Panel title="Approvals"><Approvals version={version} /></Panel>
      </div>
      {review && <Review {...review} onClose={() => { setReview(undefined); }} onDone={(p) => { setReview(undefined); setProblem(p); setVersion(version + 1); }} />}
    </>
  );
}
