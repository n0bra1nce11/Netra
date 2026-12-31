import { useState } from 'react';
import { query, send } from '../api/client';
import { useAction, useApi } from '../api/hooks';
import type { Annotation, Application, Endpoint, Page, Suggestion } from '../api/types';
import { count, safeUrl, when } from '../components/format';
import { DeviceLink, exactly, Narrowed, useNarrow } from '../components/links';
import { Port, State } from '../components/states';
import { Area, Button, Check, Confirm, Dialog, Empty, Facts, Heading, Input, Listing, Notice, Panel, Problem, Search, Select, Table } from '../components/ui';

type Links = Record<string, { app: Application; environment: string; stale: boolean }[]>;

function linksOf(apps: Application[]): Links {
  const out: Links = {};
  for (const a of apps) for (const l of a.links) (out[l.endpoint_id] ??= []).push({ app: a, environment: l.environment ?? '', stale: l.needs_confirmation ?? false });
  return out;
}

function Edit({ app, onClose, onSaved }: { app: Application | undefined; onClose: () => void; onSaved: () => void }) {
  const [x, setX] = useState({ name: app?.name ?? '', description: app?.description ?? '', owner: app?.owner ?? '', team: app?.team ?? '', tags: (app?.tags ?? []).join(', '), bookmarked: app?.bookmarked ?? false });
  const act = useAction();
  const history = useApi<{ entries: Annotation[] }>(query('/history', { subject: 'application:' + (app?.id ?? '') }));
  const save = () =>
    void act.run(async () => {
      const body = { ...x, tags: x.tags.split(',').map((t) => t.trim()).filter(Boolean) };
      await (app ? send('PUT', `/applications/${encodeURIComponent(app.id)}`, body) : send('POST', '/applications', body));
      onSaved();
    });
  return (
    <Dialog title={app ? `Edit ${app.name}` : 'Add an application'} onClose={onClose} footer={<><Button onClick={onClose}>Close</Button><Button tone="main" disabled={act.busy || !x.name.trim()} onClick={save}>Save</Button></>}>
      <Input label="Name" value={x.name} maxLength={100} onChange={(e) => { setX({ ...x, name: e.target.value }); }} />
      <Area label="Description" value={x.description} maxLength={1000} onChange={(e) => { setX({ ...x, description: e.target.value }); }} />
      <div className="grid gap-3 sm:grid-cols-2">
        <Input label="Owner" value={x.owner} maxLength={100} onChange={(e) => { setX({ ...x, owner: e.target.value }); }} />
        <Input label="Team" value={x.team} maxLength={100} onChange={(e) => { setX({ ...x, team: e.target.value }); }} />
      </div>
      <Input label="Tags" value={x.tags} hint="Separated by commas" onChange={(e) => { setX({ ...x, tags: e.target.value }); }} />
      <Check label="Bookmark" checked={x.bookmarked} onChange={(e) => { setX({ ...x, bookmarked: e.target.checked }); }} />
      <Problem text={act.error} />
      {app && history.data?.entries.length ? <details className="text-sm"><summary className="font-medium">History</summary><ul className="mt-1 text-soft">{history.data.entries.slice(0, 50).map((h, i) => <li key={i}>{when(h.at)}: {h.action} {h.detail}</li>)}</ul></details> : null}
    </Dialog>
  );
}

/** The user's decision that endpoints belong to an application. */
function Assign({ endpoints, apps, onClose, onSaved }: { endpoints: Endpoint[]; apps: Application[]; onClose: () => void; onSaved: () => void }) {
  const [app, setApp] = useState('');
  const [environment, setEnvironment] = useState('');
  const act = useAction();
  return (
    <Dialog title={endpoints.length > 1 ? 'Assign these endpoints' : 'Assign this endpoint'} onClose={onClose} footer={
      <><Button onClick={onClose}>Close</Button><Button tone="main" disabled={act.busy || !app} onClick={() => void act.run(async () => {
        for (const e of endpoints) await send('PUT', `/applications/${encodeURIComponent(app)}/links/${encodeURIComponent(e.id)}`, { environment });
        onSaved();
      })}>Assign</Button></>
    }>
      <ul className="mono text-sm">{endpoints.map((e) => <li key={e.id} className="break-all">{e.url}</li>)}</ul>
      {apps.length ? (
        <>
          <Select label="Application" value={app} onChange={(e) => { setApp(e.target.value); }}><option value="">Choose one</option>{apps.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}</Select>
          <Input label="Environment" value={environment} maxLength={50} placeholder="production, test" onChange={(e) => { setEnvironment(e.target.value); }} />
        </>
      ) : <Notice>There is no application yet. Close this and add one first.</Notice>}
      <Problem text={act.error} />
    </Dialog>
  );
}

function EndpointDetails({ endpoint: e, links, onClose, onChanged }: { endpoint: Endpoint; links: Links; onClose: () => void; onChanged: () => void }) {
  const url = safeUrl(e);
  const c = e.web.certificate;
  const act = useAction();
  return (
    <Dialog wide title="Web endpoint" onClose={onClose} footer={<><Button onClick={onClose}>Close</Button>{url && <a href={url} target="_blank" rel="noopener noreferrer" onClick={onClose} className="inline-flex min-h-9 items-center rounded-md bg-accent px-3 text-sm font-medium text-accent-ink">Open in a new tab</a>}</>}>
      <p className="mono text-lg break-all">{e.url}</p>
      {url && <Notice>This opens a page of your network in your browser. Netra saw it at {when(e.last_seen)}; what is there now can be different.</Notice>}
      {!url && <Notice>This address does not match what was observed, so it cannot be opened from here.</Notice>}
      <Facts rows={[
        ['Title', e.web.title], ['Status', String(e.web.status)], ['State', <Port state={e.state} />], ['Server', e.web.headers?.['server']], ['Technologies', e.web.technologies?.join(', ')], ['Redirects to', e.web.redirect_to],
        ['Certificate', c && `${c.subject || 'no name'}, valid ${when(c.not_before)} to ${when(c.not_after)}`], ['Validation', c && (c.validation_detail || 'trusted by this computer')], ['SHA-256', c && <span className="mono break-all">{c.fingerprint_sha256}</span>],
        ['Device', <DeviceLink address={e.address} network={e.network_id}>{e.address}</DeviceLink>], ['First seen', when(e.first_seen)], ['Last seen', when(e.last_seen)],
      ]} />
      {links[e.id]?.map((l) => (
        <div key={l.app.id} className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-line px-3 py-2 text-sm">
          <span>Part of <strong>{l.app.name}</strong>{l.environment && `, ${l.environment}`}</span>
          <span className="flex gap-2">
            {l.stale && <Button disabled={act.busy} onClick={() => void act.run(async () => { await send('PUT', `/applications/${encodeURIComponent(l.app.id)}/links/${encodeURIComponent(e.id)}`, { environment: l.environment }); onChanged(); })}>Still belongs there</Button>}
            <Button disabled={act.busy} onClick={() => void act.run(async () => { await send('DELETE', `/applications/${encodeURIComponent(l.app.id)}/links/${encodeURIComponent(e.id)}`); onChanged(); })}>Take out</Button>
          </span>
        </div>
      ))}
      <Problem text={act.error} />
    </Dialog>
  );
}

export function Applications() {
  const narrow = useNarrow();
  const [search, setSearch] = useState('');
  const [offset, setOffset] = useState(0);
  const [appOffset, setAppOffset] = useState(0);
  const apps = useApi<Page<Application>>(query('/applications', { search, offset: appOffset, limit: 100 }));
  const everyApp = useApi<Page<Application>>('/applications?limit=500');
  const ends = useApi<Page<Endpoint>>(query('/endpoints', { search: exactly(narrow.at, ':') ?? search, network: narrow.network, offset, limit: 50 }));
  const hints = useApi<{ suggestions: Suggestion[] }>('/suggestions');
  const [editing, setEditing] = useState<{ app?: Application }>();
  const [removing, setRemoving] = useState<Application>();
  const [assigning, setAssigning] = useState<Endpoint[]>();
  const [opening, setOpening] = useState<Endpoint>();
  const act = useAction();
  // Without every application at hand, a missing link proves nothing.
  const complete = everyApp.data !== undefined && everyApp.data.total <= everyApp.data.items.length;
  const links = linksOf(everyApp.data?.items ?? []);
  const everyEnd = useApi<Page<Endpoint>>(query('/endpoints', { limit: 500 }));
  const known = new Map(everyEnd.data?.items.map((e) => [e.id, e]));
  const reload = () => { apps.reload(); everyApp.reload(); ends.reload(); everyEnd.reload(); hints.reload(); };
  const sorted = [...(apps.data?.items ?? [])].sort((a, b) => Number(b.bookmarked) - Number(a.bookmarked));
  return (
    <>
      <Heading title="Applications" actions={<>{!narrow.at && <Search label="Search applications and endpoints" value={search} onChange={(v) => { setSearch(v); setOffset(0); setAppOffset(0); }} />}<Button tone="main" onClick={() => { setEditing({}); }}>Add an application</Button></>}>
        Your own directory: which web endpoints belong to which application, who owns it and where it runs.
      </Heading>
      <Narrowed page="applications" by={narrow} />
      <div className="space-y-5">
        {!narrow.at && <Panel title="Directory">
          <Listing list={apps} onMove={setAppOffset} empty={<Empty title={search ? 'No application matches' : 'No applications yet'}>{search ? undefined : 'Add one, then assign the web endpoints that belong to it. Netra never groups them by itself.'}</Empty>}>
            {() => (
              <Table name="Directory" rows={sorted} columns={[
                { head: 'Name', cell: (a) => <><span className="font-medium">{a.name}</span>{a.bookmarked && <span className="text-xs text-soft"> (bookmarked)</span>}{a.description && <span className="block text-xs text-soft">{a.description}</span>}</> },
                { head: 'Owner', cell: (a) => [a.owner, a.team].filter(Boolean).join(', ') || <span className="text-soft">Not recorded</span> },
                { head: 'Tags', wide: true, cell: (a) => a.tags?.join(', ') || '–' },
                { head: 'Endpoints', cell: (a) => <>{count(a.links.length, 'endpoint')}{a.links.some((l) => l.needs_confirmation) && <span className="block"><State look="warning">Confirm again</State></span>}</> },
                { head: 'Actions', cell: (a) => <span className="flex flex-wrap gap-2"><Button aria-label={`Edit ${a.name}`} onClick={() => { setEditing({ app: a }); }}>Edit</Button><Button aria-label={`Delete ${a.name}`} onClick={() => { act.clear(); setRemoving(a); }}>Delete</Button></span> },
              ]} />
            )}
          </Listing>
        </Panel>}
        <Panel title="Web endpoints" note="Root pages that answered a scan. Titles are what the pages say about themselves.">
          <Listing list={ends} onMove={setOffset} empty={<Empty title={search ? 'No endpoint matches' : 'No web endpoints yet'}>{search ? undefined : <>They appear here after a scan finds web servers. <a className="text-accent underline" href="#/scans">Prepare a scan</a></>}</Empty>}>
            {(items) => (
              <Table name="Web endpoints" rows={items} columns={[
                { head: 'Endpoint', cell: (e) => <><span className="font-medium">{e.web.title || 'No title'}</span><span className="mono block text-xs break-all text-soft">{e.url}</span></> },
                { head: 'State', cell: (e) => <Port state={e.state} /> },
                { head: 'Application', cell: (e) => links[e.id]?.map((l) => <span key={l.app.id} className="block">{l.app.name}{l.environment && <span className="text-soft">, {l.environment}</span>}{l.stale && <State look="warning" title="Another device answers at this address since you assigned it.">Confirm again</State>}</span>) ?? <span className="text-soft">{complete ? 'Not assigned' : 'Not known here'}</span> },
                { head: 'Last seen', wide: true, cell: (e) => when(e.last_seen) },
                { head: 'Actions', cell: (e) => <span className="flex flex-wrap gap-2"><Button aria-label={safeUrl(e) ? `Open ${e.url}` : `Details of ${e.url}`} onClick={() => { setOpening(e); }}>{safeUrl(e) ? 'Open' : 'Details'}</Button><Button aria-label={`Assign ${e.url}`} onClick={() => { setAssigning([e]); }}>Assign</Button></span> },
              ]} />
            )}
          </Listing>
        </Panel>
        {hints.data?.suggestions.length ? (
          <Panel title="Endpoints that may belong together" note="Guesses from equal names, titles and certificates. Nothing is assigned until you do it.">
            <ul className="divide-y divide-line">
              {hints.data.suggestions.slice(0, 50).map((s) => {
                const group = s.endpoint_ids.map((id) => known.get(id));
                const complete = group.every((e): e is Endpoint => e !== undefined);
                return (
                  <li key={s.endpoint_ids.join()} className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-sm">
                    <span className="min-w-0"><span className="block">{s.reason}</span><span className="mono block text-xs break-all text-soft">{group.map((e, i) => e?.url ?? s.endpoint_ids[i]).join(', ')}</span></span>
                    {complete && <Button onClick={() => { setAssigning(group); }}>Put in one application</Button>}
                  </li>
                );
              })}
            </ul>
          </Panel>
        ) : null}
      </div>
      {editing && <Edit app={editing.app} onClose={() => { setEditing(undefined); }} onSaved={() => { setEditing(undefined); reload(); }} />}
      {assigning && <Assign endpoints={assigning} apps={everyApp.data?.items ?? []} onClose={() => { setAssigning(undefined); }} onSaved={() => { setAssigning(undefined); reload(); }} />}
      {opening && <EndpointDetails endpoint={opening} links={links} onClose={() => { setOpening(undefined); }} onChanged={reload} />}
      {removing && <Confirm title={`Delete ${removing.name}?`} action="Delete" busy={act.busy} error={act.error} onClose={() => { setRemoving(undefined); }}
        onConfirm={() => void act.run(async () => { await send('DELETE', `/applications/${encodeURIComponent(removing.id)}`); setRemoving(undefined); reload(); })}>
        Your record of the application goes away. Its endpoints and all scan results stay.
      </Confirm>}
    </>
  );
}
