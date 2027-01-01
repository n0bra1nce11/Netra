import { useState } from 'react';
import { send } from '../api/client';
import { useAction } from '../api/hooks';
import type { Place, PlaceNetwork } from '../api/types';
import { colourOf, usePlaces } from '../app/placeContext';
import { count } from './format';
import { Button, Dialog, Input, Problem, Select } from './ui';

export function PlaceMark({ place }: { place: Place | undefined }) {
  const { places } = usePlaces();
  return <span aria-hidden="true" className="size-3 shrink-0" style={{ background: colourOf(places, place) }} />;
}

const unseen = (p: Place) => p.open_findings + p.open_changes;
export const called = (n: PlaceNetwork) => [n.name, n.identity.prefix || n.id.slice(0, 8)].filter(Boolean).join(', ');

/** Says which place is shown, and lets one choose another. */
export function PlaceMenu({ onChosen }: { onChosen: () => void }) {
  const { places, place, choose } = usePlaces();
  const [open, setOpen] = useState(false);
  const [editing, setEditing] = useState(false);
  if (!places.length) return null;
  const pick = (id: string | undefined) => { choose(id); setOpen(false); onChosen(); };
  const item = 'flex min-h-9 w-full items-center gap-2.5 px-2.5 py-1.5 text-left text-sm hover:bg-rail-on focus-visible:-outline-offset-2 aria-pressed:font-bold aria-pressed:text-bright';
  return (
    <div className="mb-3 px-2">
      <button type="button" aria-expanded={open} aria-controls="places" onClick={() => { setOpen(!open); }}
        onKeyDown={(e) => { if (e.key === 'Escape') setOpen(false); }}
        className="flex w-full items-center gap-2.5 border bg-rail-on px-2.5 py-2 text-left hover:brightness-125" style={{ borderColor: colourOf(places, place) }}>
        <PlaceMark place={place} />
        <span className="min-w-0 flex-1">
          <span className="block font-bold break-words text-bright"><span className="sr-only">Place:</span>{' '}{place?.name ?? 'All places'}</span>
          <span className="block text-xs">{place ? count(place.networks.length, 'network') : count(places.length, 'place')}{place?.connected && ', connected'}</span>
        </span>
        <span aria-hidden="true">{open ? '▴' : '▾'}</span>
      </button>
      <div id="places" hidden={!open} className="border border-t-0 border-rail-line">
        <ul>
          {places.map((p) => (
            <li key={p.id}><button type="button" aria-pressed={p === place} className={item} onClick={() => { pick(p.id); }}>
              <PlaceMark place={p} /><span className="min-w-0 break-words">{p.name}</span>{unseen(p) > 0 && <span className="ml-auto font-bold text-badge" title="Not seen yet"><span aria-hidden="true">[</span>{unseen(p)}<span aria-hidden="true">]</span></span>}
            </button></li>
          ))}
          <li><button type="button" aria-pressed={!place} className={item} onClick={() => { pick(undefined); }}><PlaceMark place={undefined} />All places</button></li>
        </ul>
        <button type="button" className={`${item} border-t border-rail-line text-signal`} onClick={() => { setEditing(true); }}>Edit places</button>
      </div>
      {editing && <PlacesDialog onClose={() => { setEditing(false); }} />}
    </div>
  );
}

/** Names a place, and moves its networks to another. */
function Edit({ place: p }: { place: Place }) {
  const { places, reload } = usePlaces();
  const [name, setName] = useState(p.name);
  const [moving, setMoving] = useState<{ id: string; name: string }>();
  const act = useAction();
  const move = (network: string, to: { id: string } | { name: string }) => void act.run(async () => {
    await send('PUT', `/networks/${encodeURIComponent(network)}/place`, to);
    setMoving(undefined);
    reload();
  });
  const empty = !p.last_run_at && !p.devices && !p.imports?.length;
  return (
    <li className="space-y-3 border border-line px-4 py-3">
      <form className="flex flex-wrap items-end gap-2" onSubmit={(e) => { e.preventDefault(); void act.run(async () => { await send('PUT', `/places/${encodeURIComponent(p.id)}`, { name }); reload(); }); }}>
        <div className="min-w-48 flex-1"><Input label={`Name of ${p.name}`} value={name} maxLength={60} onChange={(e) => { setName(e.target.value); }} /></div>
        <Button type="submit" className="min-h-9" aria-label={`Save the name ${name}`} disabled={act.busy || !name.trim() || name === p.name}>Save</Button>
        {empty && <Button className="min-h-9" aria-label={`Remove ${p.name}`} disabled={act.busy} onClick={() => void act.run(async () => { await send('DELETE', `/places/${encodeURIComponent(p.id)}`); reload(); })}>Remove</Button>}
      </form>
      {p.networks.map((n) => (
        <div key={n.id}>
          <Select label={`Place of ${called(n)}`} hint={n.identity.gateway ? `Router ${n.identity.gateway}, through ${n.identity.interface}` : undefined} value={moving?.id === n.id ? 'new' : p.id} disabled={act.busy}
            onChange={(e) => { if (e.target.value === 'new') setMoving({ id: n.id, name: '' }); else move(n.id, { id: e.target.value }); }}>
            {places.map((x) => <option key={x.id} value={x.id}>{x.name}</option>)}
            <option value="new">A new place</option>
          </Select>
          {moving?.id === n.id && (
            <div className="mt-2 flex flex-wrap items-end gap-2">
              <div className="min-w-48 flex-1"><Input label="Name of the new place" value={moving.name} maxLength={60} onChange={(e) => { setMoving({ id: n.id, name: e.target.value }); }} /></div>
              <Button className="min-h-9" disabled={act.busy || !moving.name.trim()} onClick={() => { move(n.id, { name: moving.name }); }}>Move</Button>
            </div>
          )}
        </div>
      ))}
      <Problem text={act.error} />
    </li>
  );
}

export function PlacesDialog({ onClose }: { onClose: () => void }) {
  const { places } = usePlaces();
  return (
    <Dialog wide title="Places" onClose={onClose}>
      <p className="text-sm text-soft">A place holds the networks of one site, such as staff Wi-Fi and cable. Moving a network takes all its records along. A place left without networks goes away.</p>
      <ul className="space-y-3">{places.map((p) => <Edit key={p.id} place={p} />)}</ul>
    </Dialog>
  );
}
