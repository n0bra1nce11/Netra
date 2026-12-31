import type { ChangeKind, Confidence, HostState, JobState, Level, PortState, Service } from '../api/types';

type Look = 'good' | 'warning' | 'serious' | 'critical' | 'neutral' | 'open';

/** Every state has a shape and a word; the colour only repeats them. */
export function State({ look, children, title }: { look: Look; children: string; title?: string | undefined }) {
  const shape = {
    good: <circle cx="6" cy="6" r="4.5" className="fill-good" />,
    warning: <path d="M6 1 11.5 10.8H.5Z" className="fill-warning" />,
    serious: <rect x="1.5" y="1.5" width="9" height="9" rx="1.5" className="fill-serious" />,
    critical: <path d="M6 .5 11.5 6 6 11.5.5 6Z" className="fill-critical" />,
    neutral: <circle cx="6" cy="6" r="4" className="fill-transparent stroke-neutral" strokeWidth="1.8" strokeDasharray="2.5 1.7" />,
    open: <circle cx="6" cy="6" r="4" className="fill-transparent stroke-neutral" strokeWidth="1.8" />,
  }[look];
  const tint = { good: 'bg-good/14', warning: 'bg-warning/16', serious: 'bg-serious/18', critical: 'bg-critical/18', neutral: 'bg-neutral/14', open: 'bg-neutral/14' }[look];
  return (
    <span className={`inline-flex items-center gap-1.5 rounded-sm px-1.5 py-0.5 text-[13px] leading-5 whitespace-nowrap ${tint}`} title={title}>
      <svg aria-hidden="true" viewBox="0 0 12 12" className="size-3 shrink-0">{shape}</svg>
      <span>{children}</span>
    </span>
  );
}

const hosts: Record<HostState, [Look, string, string]> = {
  reachable: ['good', 'Answered', 'It answered the latest scan that looked.'],
  'previously-observed': ['open', 'Seen earlier', 'Only the operating system’s neighbour table knows the address.'],
  unresponsive: ['neutral', 'No answer', 'It did not answer the latest scan. It may still be there.'],
  untested: ['neutral', 'Not tested', 'No scan tried it.'],
  unknown: ['neutral', 'Unknown', 'The attempts failed on this computer.'],
};
export function Host({ state }: { state: HostState }) {
  const [look, text, title] = hosts[state];
  return <State look={look} title={title}>{text}</State>;
}

const ports: Record<PortState, [Look, string, string]> = {
  open: ['good', 'Open', 'It accepted a connection from this computer.'],
  closed: ['open', 'Refused', 'The connection was refused, by the device or by a firewall.'],
  'no-response': ['neutral', 'No answer', 'It did not answer. It may be filtered.'],
  error: ['neutral', 'Unknown', 'The attempt failed on this computer.'],
  untested: ['neutral', 'Not tested', 'The latest scans did not look, or another device holds the address now.'],
};
export function Port({ state }: { state: PortState }) {
  const [look, text, title] = ports[state];
  return <State look={look} title={title}>{text}</State>;
}

const jobs: Record<JobState, [Look, string]> = {
  queued: ['open', 'Waiting'], running: ['open', 'Running'], completed: ['good', 'Complete'], partial: ['warning', 'Partial'], cancelled: ['neutral', 'Cancelled'], failed: ['critical', 'Failed'],
};
export function RunState({ state }: { state: JobState }) {
  const [look, text] = jobs[state];
  return <State look={look}>{text}</State>;
}

const changes: Record<ChangeKind, [Look, string]> = {
  new: ['warning', 'New'], 'first-tested': ['open', 'First tested'], changed: ['warning', 'Changed'], refused: ['open', 'Refused'], 'no-response': ['neutral', 'No answer'], unknown: ['neutral', 'Unknown'],
  'identity-uncertain': ['serious', 'Another device?'],
};
export function Kind({ kind }: { kind: ChangeKind }) {
  const [look, text] = changes[kind];
  return <State look={look}>{text}</State>;
}

const levels: Record<Level, [Look, string]> = { info: ['open', 'For information'], review: ['warning', 'Worth a look'], attention: ['serious', 'Needs attention'] };
export function LevelMark({ level }: { level: Level }) {
  const [look, text] = levels[level];
  return <State look={look}>{text}</State>;
}

const words: Record<Confidence, string> = { observed: 'Observed', inferred: 'Inferred', unknown: 'Not known', 'user-confirmed': 'Confirmed by you' };
export const confidence = (c: Confidence) => words[c];

export function ServiceName({ hint }: { hint: Service['hint'] }) {
  const name = [hint.name, hint.product, hint.version].filter(Boolean).join(' ') || 'Not identified';
  return (
    <span>
      <span className="font-medium">{name}</span>
      <span className="block text-xs text-soft">{hint.confidence === 'inferred' ? 'Inferred from the port number' : confidence(hint.confidence)}</span>
    </span>
  );
}
