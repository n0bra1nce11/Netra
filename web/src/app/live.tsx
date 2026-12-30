import { createContext, useEffect, useState, type ReactNode } from 'react';
import { ApiError, get, stream } from '../api/client';
import type { Status } from '../api/types';

export interface LiveState {
  status: Status | undefined;
  /** Changes when a job has ended, so that lists load again. */
  epoch: string;
  offline: boolean;
  refresh: () => void;
}

export const Live = createContext<LiveState>({ status: undefined, epoch: '', offline: false, refresh: () => undefined });

const wait = (ms: number, signal: AbortSignal) =>
  new Promise<void>((done) => {
    const t = setTimeout(done, ms);
    signal.addEventListener('abort', () => {
      clearTimeout(t);
      done();
    });
  });

/** Keeps the state of the process current: a stream while it lasts, and a new
 * attempt with growing pauses when it breaks. */
export function LiveProvider({ children }: { children: ReactNode }) {
  const [status, setStatus] = useState<Status>();
  const [offline, setOffline] = useState(false);
  const [nonce, setNonce] = useState(0);

  useEffect(() => {
    const c = new AbortController();
    const show = (s: Status) => {
      if (c.signal.aborted) return;
      setStatus(s);
      setOffline(false);
    };
    void (async () => {
      let pause = 2000;
      while (!c.signal.aborted) {
        try {
          show(await get<Status>('/status', c.signal));
          await stream((s) => {
            pause = 2000;
            show(s);
          }, c.signal);
        } catch (e) {
          if (c.signal.aborted) return;
          if (e instanceof ApiError && e.code === 'session') return;
          if (e instanceof ApiError && e.code === 'offline') setOffline(true);
        }
        await wait(pause, c.signal);
        pause = Math.min(pause * 2, 30000);
      }
    })();
    return () => {
      c.abort();
    };
  }, [nonce]);

  const epoch = (status?.jobs ?? []).filter((j) => j.finished_at).map((j) => j.id).join(' ');
  return (
    <Live value={{ status, epoch, offline, refresh: () => { setNonce((n) => n + 1); } }}>{children}</Live>
  );
}
