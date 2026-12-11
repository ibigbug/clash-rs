import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Bot, Check, Copy, Trash2 } from 'lucide-react';
import { agentEndpoint, listClients, revokeClient } from '../lib/mcp';
import { getApiUrl, getSecret } from '../lib/settings';
import { intlLocale, useI18n } from '../i18n';

function CopyRow({ label, value }: { label: string; value: string }) {
  const { t } = useI18n();
  const [copied, setCopied] = useState(false);
  return (
    <div className="flex items-center gap-3 px-4 py-2.5" style={{ borderBottom: '1px solid var(--color-separator)' }}>
      <div className="min-w-0 flex-1">
        <div className="text-[12px]" style={{ color: 'var(--color-text-secondary)' }}>{label}</div>
        <div className="text-[13px] font-mono break-all" style={{ color: 'var(--color-text-primary)' }}>{value}</div>
      </div>
      <button
        onClick={() => void navigator.clipboard.writeText(value).then(() => {
          setCopied(true);
          window.setTimeout(() => setCopied(false), 1500);
        })}
        aria-label={t('mcp.copy')}
        title={t('mcp.copy')}
        className="flex-shrink-0 p-1.5 rounded-lg"
        style={{ color: copied ? '#34c759' : '#0071e3' }}
      >
        {copied ? <Check size={15} /> : <Copy size={15} />}
      </button>
    </div>
  );
}

export function McpSettings() {
  const { t, locale } = useI18n();
  const queryClient = useQueryClient();
  const key = ['mcp-clients', getApiUrl(), getSecret()];
  const clients = useQuery({ queryKey: key, queryFn: listClients, retry: 0, refetchInterval: 15000 });
  const revoke = useMutation({
    mutationFn: revokeClient,
    onSuccess: () => queryClient.invalidateQueries({ queryKey: key }),
  });
  const fmt = (secs: number) => new Date(secs * 1000).toLocaleString(intlLocale(locale));
  const endpoint = agentEndpoint();

  return (
    <div>
      <div className="text-[11px] font-semibold uppercase tracking-[0.06em] mb-2 px-1" style={{ color: 'var(--color-text-secondary)' }}>
        MCP
      </div>
      <div className="liquid-glass-card rounded-xl overflow-hidden" style={{ boxShadow: '0 1px 3px rgba(0,0,0,0.08)' }}>
        {clients.data === null ? (
          <div className="px-4 py-3 text-[13px]" style={{ color: 'var(--color-text-secondary)' }}>{t('mcp.disabled')}</div>
        ) : clients.error ? (
          <div className="px-4 py-3 text-[13px]" style={{ color: '#ff3b30' }}>{clients.error.message}</div>
        ) : (
          <>
            <CopyRow label={t('mcp.endpoint')} value={endpoint} />
            <CopyRow label={t('mcp.claudeCode')} value={`claude mcp add --transport http clash-rs ${endpoint}`} />
            <div className="px-4 py-2.5 text-[12px]" style={{ color: 'var(--color-text-secondary)', borderBottom: '1px solid var(--color-separator)' }}>
              {t('mcp.hint')}
            </div>
            <div className="px-4 pt-2.5 pb-1 text-[12px] font-semibold" style={{ color: 'var(--color-text-secondary)' }}>
              {t('mcp.clients')}
            </div>
            {clients.data?.length === 0 && (
              <div className="px-4 pb-3 text-[13px]" style={{ color: 'var(--color-text-secondary)' }}>{t('mcp.noClients')}</div>
            )}
            {clients.data?.map((c) => (
              <div key={c.id} className="flex items-center gap-3 px-4 py-2.5" style={{ borderTop: '1px solid var(--color-separator)' }}>
                <Bot size={16} style={{ color: 'var(--color-text-secondary)', flexShrink: 0 }} />
                <div className="min-w-0 flex-1">
                  <div className="text-[15px] truncate" style={{ color: 'var(--color-text-primary)' }} title={c.clientId}>{c.clientName}</div>
                  <div className="text-[12px]" style={{ color: 'var(--color-text-secondary)' }}>
                    {c.scope} · {t('mcp.authorized', { time: fmt(c.createdAt) })}
                    {c.lastUsed ? ` · ${t('mcp.lastUsed', { time: fmt(c.lastUsed) })}` : ''}
                  </div>
                </div>
                <button
                  onClick={() => window.confirm(t('mcp.revokeConfirm', { name: c.clientName })) && revoke.mutate(c.id)}
                  disabled={revoke.isPending}
                  className="flex-shrink-0 flex items-center gap-1 px-3 py-1.5 rounded-lg text-[13px] font-semibold disabled:opacity-60"
                  style={{ background: 'rgba(255,59,48,0.1)', color: '#ff3b30' }}
                >
                  <Trash2 size={13} /> {t('mcp.revoke')}
                </button>
              </div>
            ))}
            {revoke.error && (
              <div className="px-4 pb-3 text-[12px]" style={{ color: '#ff3b30' }}>{revoke.error.message}</div>
            )}
          </>
        )}
      </div>
    </div>
  );
}
