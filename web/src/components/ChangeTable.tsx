import type { Change } from '../api/types';
import { when, where } from './format';
import { DeviceLink } from './links';
import { Kind } from './states';
import { Button, Table } from './ui';

export function ChangeTable({ changes, onSeen }: { changes: Change[]; onSeen?: (c: Change) => void }) {
  return (
    <Table name="Changes" rows={changes} columns={[
      { head: 'What', cell: (c) => <Kind kind={c.kind} /> },
      { head: 'Where', cell: (c) => <DeviceLink address={c.address} network={c.network_id}>{where(c)}</DeviceLink> },
      { head: 'Evidence', cell: (c) => <><span>{c.detail}</span>{(c.before || c.after) && <span className="block text-xs text-soft">before: {c.before || 'nothing'}; after: {c.after || 'nothing'}</span>}</> },
      { head: 'When', wide: true, cell: (c) => when(c.detected_at) },
      ...(onSeen ? [{ head: 'Seen', cell: (c: Change) => c.acknowledged ? <span className="text-soft">Seen</span> : <Button aria-label={`Mark as seen: ${where(c)}`} onClick={() => { onSeen(c); }}>Mark as seen</Button> }] : []),
    ]} />
  );
}
