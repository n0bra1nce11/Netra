import { useCallback, useContext, useEffect, useState, useSyncExternalStore, type ReactNode } from 'react';
import { useApi } from '../api/hooks';
import type { Here, Place } from '../api/types';
import { parse } from '../components/links';
import { Live } from './live';
import { PlaceContext, placeOf } from './placeContext';

const name = 'netra-place';
const every = 'all';

const watchHash = (f: () => void) => {
  addEventListener('hashchange', f);
  return () => { removeEventListener('hashchange', f); };
};

/** Keeps which place is shown: what this tab chose, else the place this
 * computer is connected to, else the last one used. */
export function PlaceProvider({ children }: { children: ReactNode }) {
  const { status } = useContext(Live);
  const list = useApi<{ places: Place[]; here: Here[] }>(`/places?v=${status?.open_changes ?? 0}-${status?.open_findings ?? 0}`);
  const hash = useSyncExternalStore(watchHash, () => location.hash);
  const [chosen, setChosen] = useState(() => sessionStorage.getItem(name) ?? undefined);
  const [followed, setFollowed] = useState<string>();
  const [seen, setSeen] = useState<string>();
  const { reload } = list;
  useEffect(() => { // another network may be connected by now
    addEventListener('focus', reload);
    return () => { removeEventListener('focus', reload); };
  }, [reload]);

  const places = list.data?.places ?? [];
  let id = chosen;
  if (places.length) {
    const has = (x: string | undefined) => x === every || places.some((p) => p.id === x);
    const target = placeOf(places, followed)?.id;
    if (target) {
      id = target;
      setFollowed(undefined);
    } else if (!has(id)) {
      const last = localStorage.getItem(name) ?? undefined;
      id = places.find((p) => p.connected)?.id ?? (has(last) ? last : places.length === 1 ? places[0]?.id : every);
    }
    if (hash !== seen) { // a link to a network of another place goes there
      setSeen(hash);
      const there = placeOf(places, parse(hash).network)?.id;
      if (there && id !== every) id = there;
    }
    if (id !== chosen) setChosen(id);
  }
  useEffect(() => {
    if (!chosen) return;
    sessionStorage.setItem(name, chosen);
    localStorage.setItem(name, chosen);
  }, [chosen]);

  const choose = useCallback((to: string | undefined) => {
    if (location.hash.includes('?')) location.hash = location.hash.split('?')[0] ?? ''; // it narrows to something of the former place
    setChosen(to ?? every);
  }, []);
  const follow = useCallback((network: string) => {
    setFollowed(network);
    reload();
  }, [reload]);
  return (
    <PlaceContext value={{ places, here: list.data?.here ?? [], place: places.find((p) => p.id === id), ready: list.data !== undefined || list.error !== undefined, choose, follow, reload }}>
      {children}
    </PlaceContext>
  );
}
