import { useSyncExternalStore } from 'react';

export type Theme = 'system' | 'light' | 'dark';
const name = 'netra-theme';
const listeners = new Set<() => void>();
const dark = () => typeof matchMedia === 'function' && matchMedia('(prefers-color-scheme: dark)').matches;

function read(): Theme {
  const t = localStorage.getItem(name);
  return t === 'light' || t === 'system' ? t : 'dark'; // a console is dark until told otherwise
}

export function applyTheme() {
  const t = read();
  document.documentElement.dataset['theme'] = t === 'system' ? (dark() ? 'dark' : 'light') : t;
}

export function setTheme(t: Theme) {
  localStorage.setItem(name, t);
  applyTheme();
  listeners.forEach((f) => { f(); });
}

export function useTheme() {
  return useSyncExternalStore((f) => {
    listeners.add(f);
    return () => listeners.delete(f);
  }, read);
}

/** What is on the screen now, whatever chose it. */
export const useDark = () => {
  useTheme();
  return document.documentElement.dataset['theme'] !== 'light';
};
