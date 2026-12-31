import { useEffect, useId, useRef, type ComponentProps, type ReactNode } from 'react';
import type { Loaded } from '../api/hooks';
import type { Page } from '../api/types';

type Tone = 'main' | 'plain' | 'danger';
const tones: Record<Tone, string> = {
  main: 'bg-accent text-accent-ink border-transparent hover:brightness-110 active:brightness-95',
  plain: 'bg-panel text-ink border-control hover:bg-accent-wash',
  danger: 'bg-panel text-ink border-critical hover:bg-sunken',
};

export function Button({ tone = 'plain', className = '', ...p }: ComponentProps<'button'> & { tone?: Tone }) {
  return (
    <button
      type="button"
      className={`inline-flex min-h-8 items-center justify-center gap-2 border px-3 py-1 text-sm font-semibold transition-colors disabled:cursor-not-allowed disabled:opacity-50 ${tones[tone]} ${className}`}
      {...p}
    />
  );
}

export function Panel({ title, actions, note, children }: { title?: string; actions?: ReactNode; note?: ReactNode; children: ReactNode }) {
  const id = useId();
  return (
    <section aria-labelledby={title ? id : undefined} className="min-w-0 overflow-hidden border border-line bg-panel">
      {(title ?? actions) && (
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line bg-raise px-4 py-2.5">
          <div className="min-w-0">
            {title && <h2 id={id} className="break-words"><span aria-hidden="true" className="text-accent">$ </span>{title}</h2>}
            {note && <p className="text-sm text-soft">{note}</p>}
          </div>
          {actions && <div className="flex flex-wrap gap-2">{actions}</div>}
        </div>
      )}
      {children}
    </section>
  );
}

export function Heading({ title, children, actions }: { title: string; children?: ReactNode; actions?: ReactNode }) {
  return (
    <header className="mb-5 flex flex-wrap items-end justify-between gap-3">
      <div className="max-w-2xl">
        <h1 tabIndex={-1} className="outline-none"><span aria-hidden="true" className="font-normal text-soft">netra:~/</span>{title}</h1>
        {children && <p className="mt-1 text-soft">{children}</p>}
      </div>
      {actions && <div className="flex flex-wrap gap-2">{actions}</div>}
    </header>
  );
}

export function Problem({ text }: { text: string | undefined }) {
  if (!text) return null;
  return (
    <div role="alert" className="flex gap-3 border border-critical bg-panel px-3 py-2 text-sm">
      <span aria-hidden="true" className="mt-1 size-2.5 shrink-0 rotate-45 bg-critical" />
      <span className="min-w-0 break-words">{text}</span>
    </div>
  );
}

export function Notice({ children }: { children: ReactNode }) {
  return <div className=" border border-line border-l-4 border-l-accent bg-sunken px-3 py-2 text-sm">{children}</div>;
}

export function Loading() {
  return (
    <p role="status" className="working px-4 py-10 text-center text-sm text-soft">
      Loading
    </p>
  );
}

export function Empty({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="px-4 py-7 text-center text-sm">
      <p className="font-semibold">{title}</p>
      {children && <p className="mx-auto mt-1 max-w-md text-sm text-soft">{children}</p>}
    </div>
  );
}

const control = 'w-full min-h-9  border border-control bg-panel px-2.5 py-1.5 text-sm text-ink placeholder:text-soft disabled:opacity-60';

function Field({ label, hint, children }: { label: string; hint?: string | undefined; children: (id: string, hintId: string | undefined) => ReactNode }) {
  const id = useId();
  const hintId = hint ? id + 'h' : undefined;
  return (
    <div className="min-w-0">
      <label htmlFor={id} className="mb-1 block text-sm font-semibold">{label}</label>
      {children(id, hintId)}
      {hint && <p id={hintId} className="mt-1 text-xs text-soft">{hint}</p>}
    </div>
  );
}

type Labelled = { label: string; hint?: string | undefined };

export function Input({ label, hint, className = '', ...p }: ComponentProps<'input'> & Labelled) {
  return <Field label={label} hint={hint}>{(id, h) => <input id={id} aria-describedby={h} autoComplete="off" spellCheck={false} className={`${control} ${className}`} {...p} />}</Field>;
}

export function Area({ label, hint, ...p }: ComponentProps<'textarea'> & Labelled) {
  return <Field label={label} hint={hint}>{(id, h) => <textarea id={id} aria-describedby={h} rows={2} spellCheck={false} className={control} {...p} />}</Field>;
}

export function Select({ label, hint, ...p }: ComponentProps<'select'> & Labelled) {
  return <Field label={label} hint={hint}>{(id, h) => <select id={id} aria-describedby={h} className={control} {...p} />}</Field>;
}

export function Check({ label, hint, ...p }: Omit<ComponentProps<'input'>, 'type'> & { label: ReactNode; hint?: string }) {
  const id = useId();
  return (
    <div className="flex items-start gap-2.5">
      <input id={id} type="checkbox" aria-describedby={hint ? id + 'h' : undefined} className="mt-1 size-4 shrink-0 accent-accent" {...p} />
      <div className="min-w-0">
        <label htmlFor={id} className="text-sm">{label}</label>
        {hint && <p id={id + 'h'} className="text-xs text-soft">{hint}</p>}
      </div>
    </div>
  );
}

/** A modal dialog of the browser: it keeps the focus inside, closes with Escape
 * and gives the focus back. */
export function Dialog({ title, onClose, children, footer, wide = false }: { title: string; onClose: () => void; children: ReactNode; footer?: ReactNode; wide?: boolean }) {
  const ref = useRef<HTMLDialogElement>(null);
  const id = useId();
  useEffect(() => {
    const d = ref.current;
    const from = document.activeElement;
    d?.showModal();
    return () => {
      d?.close();
      if (from instanceof HTMLElement && from.isConnected) from.focus();
    };
  }, []);
  return (
    <dialog
      ref={ref}
      aria-labelledby={id}
      onCancel={(e) => {
        e.preventDefault();
        onClose();
      }}
      className={`m-auto max-h-[calc(100dvh-2rem)] w-[calc(100vw-2rem)] flex-col overflow-hidden border border-line bg-panel p-0 text-ink open:flex ${wide ? 'max-w-3xl' : 'max-w-xl'}`}
    >
      <div className="border-b border-line bg-raise px-5 py-3.5">
        <h2 id={id} className="text-lg break-words"><span aria-hidden="true" className="text-accent">$ </span>{title}</h2>
      </div>
      <div className="min-h-0 space-y-4 overflow-y-auto px-5 py-4">{children}</div>
      <div className="flex flex-wrap justify-end gap-2 border-t border-line bg-sunken px-5 py-3">{footer ?? <Button onClick={onClose}>Close</Button>}</div>
    </dialog>
  );
}

export function Confirm({ title, action, busy, error, onConfirm, onClose, children }: { title: string; action: string; busy: boolean; error: string | undefined; onConfirm: () => void; onClose: () => void; children: ReactNode }) {
  return (
    <Dialog title={title} onClose={onClose} footer={<><Button onClick={onClose}>Keep it</Button><Button tone="danger" disabled={busy} onClick={onConfirm}>{action}</Button></>}>
      <div className="text-sm">{children}</div>
      <Problem text={error} />
    </Dialog>
  );
}

export interface Column<T> {
  head: string;
  cell: (x: T) => ReactNode;
  /** Shown only where there is room; the details show it always. */
  wide?: boolean;
}

export function Table<T extends { id: string }>({ name, columns, rows }: { name: string; columns: Column<T>[]; rows: T[] }) {
  return (
    <div className="overflow-x-auto" tabIndex={0} role="region" aria-label={`${name}, table`}>
      <table className="w-full text-left text-sm">
        <thead className="border-b border-line text-xs text-soft">
          <tr>
            {columns.map((c) => <th key={c.head} scope="col" className={`px-4 py-2 font-semibold whitespace-nowrap ${c.wide ? 'hidden lg:table-cell' : ''}`}>{c.head}</th>)}
          </tr>
        </thead>
        <tbody className="divide-y divide-line">
          {rows.map((r) => (
            <tr key={r.id} className="align-top transition-colors hover:bg-sunken">
              {columns.map((c) => <td key={c.head} className={`max-w-xs px-4 py-2.5 break-words ${c.wide ? 'hidden lg:table-cell' : ''}`}>{c.cell(r)}</td>)}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function Pager({ page, onMove }: { page: Page<unknown>; onMove: (offset: number) => void }) {
  if (page.total <= page.limit && page.offset === 0) return null;
  return (
    <div className="flex items-center justify-between gap-2 border-t border-line px-4 py-2 text-sm text-soft">
      <span>{page.items.length ? page.offset + 1 : 0} to {page.offset + page.items.length} of {page.total}</span>
      <span className="flex gap-2">
        <Button disabled={page.offset === 0} onClick={() => { onMove(Math.max(0, page.offset - page.limit)); }}>Previous</Button>
        <Button disabled={page.offset + page.items.length >= page.total} onClick={() => { onMove(page.offset + page.limit); }}>Next</Button>
      </span>
    </div>
  );
}

/** One page of a list, or why there is none. When deletions empty the last
 * page, it moves to the one that is the last now. */
export function Listing<T>({ list, empty, onMove, children }: { list: Loaded<Page<T>>; empty: ReactNode; onMove: (offset: number) => void; children: (items: T[]) => ReactNode }) {
  const p = list.data;
  const last = p && p.items.length === 0 && p.offset > 0 ? Math.max(0, Math.floor((p.total - 1) / p.limit) * p.limit) : undefined;
  useEffect(() => {
    if (last !== undefined) onMove(last);
    // eslint-disable-next-line react-hooks/exhaustive-deps -- only a new page can call for a move
  }, [last]);
  if (list.error) return <div className="p-4"><Problem text={list.error} /></div>;
  if (!p || last !== undefined) return <Loading />;
  if (!p.items.length) return empty;
  return <>{children(p.items)}<Pager page={p} onMove={onMove} /></>;
}

export function Facts({ rows }: { rows: [string, ReactNode][] }) {
  return (
    <dl className="grid grid-cols-[minmax(7rem,auto)_1fr] gap-x-4 gap-y-1.5 text-sm">
      {rows.filter(([, v]) => v !== undefined && v !== '' && v !== null).map(([k, v]) => (
        <div key={k} className="contents">
          <dt className="text-soft">{k}</dt>
          <dd className="min-w-0 break-words">{v}</dd>
        </div>
      ))}
    </dl>
  );
}

export function Search({ value, onChange, label }: { value: string; onChange: (v: string) => void; label: string }) {
  return (
    <input type="search" aria-label={label} placeholder={label} value={value} maxLength={200} onChange={(e) => { onChange(e.target.value); }}
      className="min-h-9 w-full border border-control bg-panel px-3 py-1.5 text-sm placeholder:text-soft sm:w-[21rem]" />
  );
}
