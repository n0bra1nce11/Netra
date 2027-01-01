import { useSyncExternalStore } from 'react';

// "dark" is the terminal, "night" the same in the colours of the night watch.
export type Theme = 'system' | 'light' | 'dark' | 'night';
const name = 'netra-theme';
const last = 'netra-theme-dark';
const listeners = new Set<() => void>();
const dark = () => typeof matchMedia === 'function' && matchMedia('(prefers-color-scheme: dark)').matches;

function read(): Theme {
  const t = localStorage.getItem(name);
  return t === 'light' || t === 'system' || t === 'night' ? t : 'dark'; // a console is dark until told otherwise
}

export function applyTheme() {
  const t = read();
  document.documentElement.dataset['theme'] = t === 'system' ? (dark() ? 'dark' : 'light') : t;
}

export function setTheme(t: Theme) {
  localStorage.setItem(name, t);
  if (t === 'dark' || t === 'night') localStorage.setItem(last, t);
  applyTheme();
  listeners.forEach((f) => { f(); });
}

/** Between light and the dark theme that was chosen last. */
export const switchTheme = (toDark: boolean) => { setTheme(!toDark ? 'light' : localStorage.getItem(last) === 'night' ? 'night' : 'dark'); };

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
