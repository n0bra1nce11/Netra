import type { ReactNode } from 'react';

// One set, drawn on 24 units with the same line. They stand beside words and
// say nothing of their own.
const shapes = {
  overview: <><rect x="3.5" y="3.5" width="7" height="9" rx="1.5" /><rect x="13.5" y="3.5" width="7" height="5" rx="1.5" /><rect x="13.5" y="11.5" width="7" height="9" rx="1.5" /><rect x="3.5" y="15.5" width="7" height="5" rx="1.5" /></>,
  scans: <><circle cx="12" cy="12" r="8.5" /><circle cx="12" cy="12" r="4" /><path d="M12 12 18 6" /></>,
  runs: <><path d="M4 12a8 8 0 1 0 2.5-5.8" /><path d="M4 4v4h4M12 8v4.5l3 1.8" /></>,
  schedules: <><rect x="4" y="5.5" width="16" height="14.5" rx="2" /><path d="M4 10h16M8.5 3.5v4M15.5 3.5v4M9 15l2 2 4-4" /></>,
  devices: <><rect x="3" y="5" width="13" height="10" rx="1.5" /><path d="M6.5 19h6M9.5 15v4" /><rect x="17.5" y="9.5" width="4" height="9.5" rx="1" /></>,
  services: <><rect x="4" y="4" width="16" height="6.5" rx="1.5" /><rect x="4" y="13.5" width="16" height="6.5" rx="1.5" /><path d="M7.5 7.25h.01M7.5 16.75h.01M11 7.25h5.5M11 16.75h5.5" /></>,
  applications: <><rect x="3.5" y="4.5" width="17" height="15" rx="2" /><path d="M3.5 9h17M6.5 6.75h.01M9 6.75h.01" /></>,
  map: <><circle cx="12" cy="5" r="2.2" /><circle cx="5" cy="18.5" r="2.2" /><circle cx="19" cy="18.5" r="2.2" /><circle cx="12" cy="13" r="1.5" /><path d="M12 7.2v4.3M10.8 14 6.8 17.2M13.2 14l4 3.2" /></>,
  findings: <><path d="M5.5 21V4.5M5.5 5c4-2.5 8 2 13 0v9c-5 2-9-2.5-13 0" /></>,
  changes: <><path d="M4 8h13M13.5 4.5 17 8l-3.5 3.5M20 16H7M10.5 12.5 7 16l3.5 3.5" /></>,
  reports: <><path d="M6.5 3.5h7.5l4 4v13h-11.5zM14 3.5v4h4M9 12h6M9 15.5h6" /></>,
  settings: <><path d="M4 7.5h9M17 7.5h3M4 16.5h3M11 16.5h9" /><circle cx="15" cy="7.5" r="2" /><circle cx="9" cy="16.5" r="2" /></>,
  light: <><circle cx="12" cy="12" r="4" /><path d="M12 3v2M12 19v2M3 12h2M19 12h2M5.6 5.6 7 7M17 17l1.4 1.4M18.4 5.6 17 7M7 17l-1.4 1.4" /></>,
  dark: <path d="M20 14.2A8.5 8.5 0 1 1 9.8 4a6.8 6.8 0 0 0 10.2 10.2Z" />,
  add: <path d="M12 5v14M5 12h14" />,
} satisfies Record<string, ReactNode>;

export type IconName = keyof typeof shapes;

export function Icon({ name, className = 'size-4.5' }: { name: IconName; className?: string }) {
  return <svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" className={`shrink-0 ${className}`}>{shapes[name]}</svg>;
}
