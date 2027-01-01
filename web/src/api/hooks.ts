import type { Network } from './types';
import { useCallback, useContext, useEffect, useState } from 'react';
import { ApiError, get } from './client';
import { Live } from '../app/live';
import { placeOf, usePlaces } from '../app/placeContext';

export const messageOf = (e: unknown) => (e instanceof Error ? e.message : 'Something went wrong.');

/** The time, kept current enough to see an approval end. */
export function useNow() {
  const [now, setNow] = useState(Date.now);
  useEffect(() => {
    const t = setInterval(() => { setNow(Date.now()); }, 15000);
    return () => { clearInterval(t); };
  }, []);
  return now;
}

/** What to call a network: the user's name for it, else its addresses. Among
 * all places it is the name of the place. The list says whether there is more
 * than one to tell apart, and what the column is called. */
export function useNetworks() {
  const { data } = useApi<{ networks: Network[] }>('/networks');
  const { places, place } = usePlaces();
  const all = new Map(data?.networks.map((n) => [n.id, n]));
  return {
    several: all.size > 1 || (!place && places.length > 1),
    head: place ? 'Network' : 'Place',
    nameOf: (id: string) => {
      const n = all.get(id);
      const p = place ? undefined : placeOf(places, id);
      if (p) return p.networks.length > 1 && n ? `${p.name}, ${n.name || n.identity.prefix}` : p.name;
      return n ? n.name || `${n.identity.prefix} on ${n.identity.interface}` : id.slice(0, 8);
    },
  };
}

interface Got<T> {
  path: string;
  data?: T;
  error?: string;
}

export interface Loaded<T> {
  data: T | undefined;
  error: string | undefined;
  loading: boolean;
  reload: () => void;
}

/** Loads a document, again whenever a job ends or reload is called. While a
 * new page or search of the same list loads, the old one stays. The place that
 * is shown is part of every request, so that no page can forget it. */
export function useApi<T>(asked: string): Loaded<T> {
  const { place } = usePlaces();
  const path = place ? `${asked}${asked.includes('?') ? '&' : '?'}place=${encodeURIComponent(place.id)}` : asked;
  const { epoch } = useContext(Live);
  const [nonce, setNonce] = useState(0);
  const [got, setGot] = useState<Got<T>>();
  useEffect(() => {
    const c = new AbortController();
    get<T>(path, c.signal).then(
      (data) => {
        if (!c.signal.aborted) setGot({ path, data });
      },
      (e: unknown) => {
        if (!c.signal.aborted) setGot({ path, error: messageOf(e) });
      },
    );
    return () => {
      c.abort();
    };
  }, [path, nonce, epoch]);
  const same = got !== undefined && got.path.split('?')[0] === path.split('?')[0];
  return {
    data: same ? got.data : undefined,
    error: got?.path === path ? got.error : undefined,
    loading: got?.path !== path,
    reload: useCallback(() => {
      setNonce((n) => n + 1);
    }, []),
  };
}

/** Runs one action at a time and keeps its error for display. */
export function useAction() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();
  const run = useCallback(async (f: () => Promise<unknown>): Promise<boolean> => {
    setBusy(true);
    setError(undefined);
    try {
      await f();
      return true;
    } catch (e) {
      if (!(e instanceof ApiError && e.code === 'session')) setError(messageOf(e));
      return false;
    } finally {
      setBusy(false);
    }
  }, []);
  return { busy, error, run, clear: useCallback(() => { setError(undefined); }, []) };
}
