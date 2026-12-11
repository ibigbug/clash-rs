import { useEffect, useRef, useState } from 'react';
import { useMutation } from '@tanstack/react-query';
import { closeAllConnections, closeConnection, getWsUrl } from '../lib/api';
import { useWebSocket } from '../hooks/useWebSocket';
import { X, Trash2, Search, ArrowUp, ArrowDown, ArrowUpDown, Activity } from 'lucide-react';
import type { ConnectionsData, Connection } from '../lib/api';
import { useI18n, type TranslateFn } from '../i18n';

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes}B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)}K`;
  return `${(bytes / 1024 / 1024).toFixed(2)}M`;
}

function formatDuration(start: string, t: TranslateFn): string {
  const diff = Math.floor((Date.now() - new Date(start).getTime()) / 1000);
  if (diff < 60) return t('connections.durationSeconds', { s: diff });
  if (diff < 3600) return t('connections.durationMinutes', { m: Math.floor(diff / 60), s: diff % 60 });
  return t('connections.durationHours', { h: Math.floor(diff / 3600), m: Math.floor((diff % 3600) / 60) });
}

type SortKey = 'host' | 'asn' | 'network' | 'rule' | 'chain' | 'upload' | 'download' | 'duration';
type SortDir = 'asc' | 'desc';

// Numeric columns sort biggest-first on the first click; text columns A→Z.
const NUMERIC_SORT_KEYS: SortKey[] = ['upload', 'download', 'duration'];

function sortValue(conn: Connection, key: SortKey): string | number {
  switch (key) {
    case 'host': return (conn.metadata.host || conn.metadata.destinationIP || '').toLowerCase();
    case 'asn': return (conn.metadata.asn || '').toLowerCase();
    case 'network': return `${conn.metadata.network}/${conn.metadata.type}`.toLowerCase();
    case 'rule': return `${conn.rule}${conn.rulePayload ? ` (${conn.rulePayload})` : ''}`.toLowerCase();
    case 'chain': return (conn.chains?.join(' → ') || '').toLowerCase();
    case 'upload': return conn.upload;
    case 'download': return conn.download;
    case 'duration': return -new Date(conn.start).getTime();
  }
}

function IconBadge({ bg, children }: { bg: string; children: React.ReactNode }) {
  return (
    <div
      className="w-7 h-7 rounded-lg flex items-center justify-center flex-shrink-0"
      style={{ background: bg }}
    >
      {children}
    </div>
  );
}

export function Connections() {
  const { t } = useI18n();
  const [search, setSearch] = useState('');
  const [sort, setSort] = useState<{ key: SortKey; dir: SortDir } | null>(null);
  // Row order captured while the pointer is over the table, so live updates
  // don't move rows (and their close buttons) under the cursor.
  const [frozenOrder, setFrozenOrder] = useState<string[] | null>(null);
  const tbodyRef = useRef<HTMLTableSectionElement>(null);

  // pointerleave can be skipped when the row under the pointer is removed.
  useEffect(() => {
    const onOver = (e: PointerEvent) => {
      if (!tbodyRef.current?.contains(e.target as Node)) setFrozenOrder(null);
    };
    document.addEventListener('pointerover', onOver);
    return () => document.removeEventListener('pointerover', onOver);
  }, []);
  const wsUrl = getWsUrl('/ws/connections');
  const { lastMessage } = useWebSocket<ConnectionsData>(wsUrl);

  const connections = lastMessage?.connections ?? [];
  const downloadTotal = lastMessage?.downloadTotal ?? 0;
  const uploadTotal = lastMessage?.uploadTotal ?? 0;

  const filtered = connections.filter((conn: Connection) => {
    const q = search.toLowerCase();
    return (
      !q ||
      (conn.metadata.host || '').toLowerCase().includes(q) ||
      conn.rule.toLowerCase().includes(q) ||
      conn.chains?.join(' ').toLowerCase().includes(q) ||
      (conn.metadata.asn || '').toLowerCase().includes(q)
    );
  });

  const sorted = sort
    ? [...filtered].sort((a, b) => {
        const av = sortValue(a, sort.key);
        const bv = sortValue(b, sort.key);
        const cmp = typeof av === 'number' && typeof bv === 'number'
          ? av - bv
          : String(av).localeCompare(String(bv));
        return sort.dir === 'asc' ? cmp : -cmp;
      })
    : filtered;

  let rows = sorted;
  if (frozenOrder) {
    const pos = new Map(frozenOrder.map((id, i) => [id, i]));
    // New connections go after the frozen ones, in their sorted order.
    rows = [...sorted].sort((a, b) => (pos.get(a.id) ?? pos.size) - (pos.get(b.id) ?? pos.size));
  }

  function toggleSort(key: SortKey) {
    setFrozenOrder(null);
    setSort((prev) => {
      const firstDir: SortDir = NUMERIC_SORT_KEYS.includes(key) ? 'desc' : 'asc';
      if (prev?.key !== key) return { key, dir: firstDir };
      if (prev.dir === firstDir) return { key, dir: firstDir === 'asc' ? 'desc' : 'asc' };
      return null; // third click restores the original order
    });
  }

  const columns: { key: SortKey; label: string; width: string; align: 'left' | 'right' }[] = [
    { key: 'host', label: t('connections.colHost'), width: 'w-52', align: 'left' },
    { key: 'asn', label: 'ASN', width: 'w-32', align: 'left' },
    { key: 'network', label: t('connections.colNetwork'), width: 'w-24', align: 'left' },
    { key: 'rule', label: t('connections.colRule'), width: 'w-32', align: 'left' },
    { key: 'chain', label: t('connections.colChain'), width: 'w-36', align: 'left' },
    { key: 'upload', label: t('common.upload'), width: 'w-20', align: 'right' },
    { key: 'download', label: t('common.download'), width: 'w-20', align: 'right' },
    { key: 'duration', label: t('connections.colDuration'), width: 'w-24', align: 'right' },
  ];

  const closeAllMutation = useMutation({ mutationFn: closeAllConnections });
  const closeOneMutation = useMutation({ mutationFn: closeConnection });

  return (
    <div className="p-6 space-y-4">
      {/* Header */}
      <div className="flex items-center justify-between">
        <h1 className="text-2xl font-bold tracking-tight" style={{ color: 'var(--color-text-primary)' }}>{t('connections.title')}</h1>
        <button
          onClick={() => closeAllMutation.mutate()}
          className="flex items-center gap-1.5 px-3 py-1.5 rounded-full text-[12px] font-medium transition-colors"
          style={{ background: 'rgba(255,59,48,0.1)', color: '#ff3b30' }}
        >
          <Trash2 size={13} />
          {t('connections.closeAll')}
        </button>
      </div>

      {/* Summary InsetGroup card */}
      <div
        className="text-[11px] font-semibold uppercase tracking-[0.06em] px-1"
        style={{ color: 'var(--color-text-secondary)' }}
      >
        {t('connections.summary')}
      </div>
      <div className="liquid-glass-card rounded-xl overflow-hidden" style={{ boxShadow: '0 1px 3px rgba(0,0,0,0.08)' }}>
        {[
          {
            icon: <Activity size={14} className="text-white" />,
            bg: '#0071e3',
            id: 'activeConnections',
            label: t('connections.activeConnections'),
            value: String(connections.length),
          },
          {
            icon: <ArrowUp size={14} className="text-white" />,
            bg: '#34c759',
            id: 'totalUpload',
            label: t('connections.totalUpload'),
            value: formatBytes(uploadTotal),
          },
          {
            icon: <ArrowDown size={14} className="text-white" />,
            bg: '#ff9500',
            id: 'totalDownload',
            label: t('connections.totalDownload'),
            value: formatBytes(downloadTotal),
          },
        ].map((row, idx, arr) => (
          <div
            key={row.id}
            className="flex items-center gap-3 px-4"
            style={{
              minHeight: 52,
              borderBottom: idx < arr.length - 1 ? '1px solid var(--color-separator)' : 'none',
            }}
          >
            <IconBadge bg={row.bg}>{row.icon}</IconBadge>
            <span className="text-[15px] flex-1" style={{ color: 'var(--color-text-primary)' }}>{row.label}</span>
            <span className="text-[15px] font-mono" style={{ color: 'var(--color-text-secondary)' }}>{row.value}</span>
          </div>
        ))}
      </div>

      {/* Search */}
      <div className="relative">
        <Search size={15} className="absolute left-3.5 top-1/2 -translate-y-1/2" style={{ color: 'var(--color-text-tertiary)' }} />
        <input
          type="text"
          aria-label={t('connections.filterAriaLabel')}
          placeholder={t('connections.filterPlaceholder')}
          value={search}
          onChange={(e) => { setSearch(e.target.value); setFrozenOrder(null); }}
          className="w-full pl-10 pr-4 py-2.5 rounded-xl text-[15px] focus:outline-none transition-shadow"
          style={{
            background: 'var(--color-input-bg)',
            backdropFilter: 'blur(8px)',
            border: '1px solid var(--color-border)',
            color: 'var(--color-text-primary)',
          }}
        />
      </div>

      {/* Connections list */}
      <div className="liquid-glass-card rounded-xl overflow-hidden overflow-x-auto" style={{ boxShadow: '0 1px 3px rgba(0,0,0,0.08)' }}>
        <table className="table-fixed w-full text-sm">
          <thead>
            <tr style={{ borderBottom: '1px solid var(--color-separator)' }}>
              {columns.map((c) => {
                const active = sort?.key === c.key ? sort : null;
                return (
                  <th
                    key={c.key}
                    aria-sort={active ? (active.dir === 'asc' ? 'ascending' : 'descending') : 'none'}
                    className={`${c.align === 'right' ? 'text-right' : 'text-left'} px-4 py-3 text-[11px] font-semibold uppercase tracking-[0.06em] ${c.width}`}
                    style={{ color: 'var(--color-text-secondary)' }}
                  >
                    <button
                      type="button"
                      onClick={() => toggleSort(c.key)}
                      className="inline-flex items-center gap-1 rounded transition-colors"
                      style={{ color: active ? 'var(--color-text-primary)' : 'var(--color-text-secondary)', cursor: 'pointer' }}
                    >
                      {c.label}
                      {active
                        ? (active.dir === 'asc' ? <ArrowUp size={11} /> : <ArrowDown size={11} />)
                        : <ArrowUpDown size={11} style={{ opacity: 0.35 }} />}
                    </button>
                  </th>
                );
              })}
              <th className="px-4 py-3 w-10"></th>
            </tr>
          </thead>
          <tbody
            ref={tbodyRef}
            onPointerEnter={() => setFrozenOrder(rows.map((c) => c.id))}
            onPointerLeave={() => setFrozenOrder(null)}
          >
            {rows.length === 0 ? (
              <tr>
                <td colSpan={9} className="text-center py-10 text-[15px]" style={{ color: 'var(--color-text-tertiary)' }}>
                  {t('connections.noActive')}
                </td>
              </tr>
            ) : (
              rows.map((conn: Connection) => (
                <tr
                  key={conn.id}
                  className="group transition-colors"
                  style={{ borderBottom: '1px solid var(--color-separator-subtle)' }}
                >
                  <td className="px-4 py-3">
                    <div className="text-[15px] font-medium truncate" style={{ color: 'var(--color-text-primary)' }}>
                      {conn.metadata.host || conn.metadata.destinationIP}
                      {conn.metadata.destinationPort && `:${conn.metadata.destinationPort}`}
                    </div>
                    {conn.metadata.process && (
                      <div className="text-[11px] truncate" style={{ color: 'var(--color-text-tertiary)' }}>{conn.metadata.process}</div>
                    )}
                  </td>
                  <td className="px-4 py-3 text-[12px] truncate" style={{ color: '#0071e3' }}>
                    {conn.metadata.asn || '—'}
                  </td>
                  <td className="px-4 py-3 font-mono whitespace-nowrap text-[13px]" style={{ color: 'var(--color-text-tertiary)' }}>
                    {conn.metadata.network}/{conn.metadata.type}
                  </td>
                  <td className="px-4 py-3 text-[13px] truncate" style={{ color: 'var(--color-text-secondary)' }}>
                    {conn.rule}{conn.rulePayload && ` (${conn.rulePayload})`}
                  </td>
                  <td className="px-4 py-3 text-[13px] truncate" style={{ color: 'var(--color-text-tertiary)' }}>
                    {conn.chains?.join(' → ')}
                  </td>
                  <td className="px-4 py-3 text-right text-[13px] font-mono" style={{ color: '#0071e3' }}>{formatBytes(conn.upload)}</td>
                  <td className="px-4 py-3 text-right text-[13px] font-mono" style={{ color: '#34c759' }}>{formatBytes(conn.download)}</td>
                  <td className="px-4 py-3 text-right text-[13px] font-mono" style={{ color: 'var(--color-text-tertiary)' }}>{formatDuration(conn.start, t)}</td>
                  <td className="px-4 py-3">
                    <button
                      onClick={() => closeOneMutation.mutate(conn.id)}
                      aria-label={t('connections.closeConnectionTo', { target: conn.metadata.host || conn.id })}
                      className="p-1 rounded-lg opacity-0 group-hover:opacity-100 transition-opacity"
                      style={{ color: '#ff3b30' }}
                    >
                      <X size={13} />
                    </button>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
