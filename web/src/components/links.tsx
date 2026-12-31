import { useState, type ReactNode } from 'react';
import { query } from '../api/client';
import { useNetworks } from '../api/hooks';
import { Notice } from './ui';

/** What a link to a list narrows it to: one address, one network or one scan. */
export interface Narrow {
  at?: string;
  network?: string;
  run?: string;
}

/** The address of a page inside the dashboard. */
export const to = (page: string, narrow: Narrow = {}) => query('#/' + page, { ...narrow });

export function parse(hash: string): Narrow {
  const p = new URLSearchParams(hash.split('?')[1] ?? '');
  const at = p.get('at') ?? '';
  const id = (k: string) => (/^[\w-]{1,100}$/.test(p.get(k) ?? '') ? { [k]: p.get(k) ?? '' } : {});
  return { ...(/^\d{1,3}(\.\d{1,3}){3}$/.test(at) ? { at } : {}), ...id('network'), ...id('run') };
}

/** The narrowing in the page's address. Another one shows the page anew. */
export const useNarrow = () => useState(() => parse(location.hash))[0];

/** The text a search has to have to find one address and not 10.0.0.50 for
 * 10.0.0.5. Records of ports go on with a colon, all others with a new line. */
export const exactly = (at: string | undefined, then: ':' | '\n') => (at ? at + then : undefined);

const linked = 'text-accent underline';

/** Leads to the device at an address, if there is one to lead to. */
export function DeviceLink({ address, network, children }: { address: string; network: string | undefined; children: ReactNode }) {
  if (!address || !network) return <span className="mono">{children}</span>;
  return <a href={to('devices', { at: address, network })} title="Show this device" className={`mono ${linked}`}>{children}</a>;
}

export function PageLink({ page, narrow, children }: { page: string; narrow?: Narrow; children: ReactNode }) {
  return <a href={to(page, narrow)} className={linked}>{children}</a>;
}

/** Says that a list is narrowed, and leads back to the whole list. */
export function Narrowed({ page, by }: { page: string; by: Narrow }) {
  const networks = useNetworks();
  const what = [by.at, by.run && 'one scan', by.network && (!by.at || networks.several) && networks.nameOf(by.network)].filter(Boolean).join(', ');
  if (!what) return null;
  return (
    <div className="mb-4">
      <Notice><span className="flex flex-wrap items-center justify-between gap-2"><span>Only {what}</span><PageLink page={page}>Show all</PageLink></span></Notice>
    </div>
  );
}
