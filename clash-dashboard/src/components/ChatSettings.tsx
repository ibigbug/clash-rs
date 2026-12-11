import { useState } from 'react';
import {
  ANTHROPIC_MODELS, type ChatConfig, type Provider, type ProviderConfig,
} from '../lib/chat/common';
import { useI18n } from '../i18n';

const rowStyle: React.CSSProperties = { minHeight: 46, borderBottom: '1px solid var(--color-separator)' };
const inputClass = 'flex-1 min-w-0 bg-transparent outline-none text-[14px] text-right';
const inputStyle: React.CSSProperties = { color: 'var(--color-text-primary)', border: 'none' };

/** Provider, endpoint, key and model for the assistant. */
export function ChatSettings({ config, onSave }: {
  config: ChatConfig;
  onSave: (config: ChatConfig) => void;
}) {
  const { t } = useI18n();
  const [provider, setProvider] = useState<Provider>(config.provider);
  const [drafts, setDrafts] = useState<Record<Provider, ProviderConfig>>({
    anthropic: { ...config.anthropic, apiKey: '' },
    openai: { ...config.openai, apiKey: '' },
  });
  const [error, setError] = useState<string | null>(null);
  const draft = drafts[provider];
  const saved = config[provider];
  const patch = (p: Partial<ProviderConfig>) => {
    setDrafts((d) => ({ ...d, [provider]: { ...d[provider], ...p } }));
    setError(null);
  };

  function save() {
    const baseUrl = draft.baseUrl.trim();
    // An empty key field keeps the saved key, but only for the same endpoint.
    const next: ProviderConfig = {
      baseUrl,
      model: draft.model.trim(),
      apiKey: draft.apiKey.trim() || (baseUrl === saved.baseUrl ? saved.apiKey : ''),
    };
    if (provider === 'anthropic' && !next.baseUrl && next.apiKey && !next.apiKey.startsWith('sk-ant-')) {
      return setError(t('chat.apiKeyInvalid'));
    }
    const needsUrl = provider === 'openai' || next.baseUrl !== '';
    if (needsUrl && !/^https?:\/\/[^/]/.test(next.baseUrl)) return setError(t('chat.baseUrlInvalid'));
    if (!next.model) return setError(t('chat.modelMissing'));
    if (provider === 'anthropic' && !next.apiKey) return setError(t('chat.needKey'));
    setDrafts((d) => ({ ...d, [provider]: { ...next, apiKey: '' } }));
    onSave({ ...config, provider, [provider]: next });
  }

  return (
    <div className="liquid-glass-card rounded-xl overflow-hidden">
      <div className="flex items-center gap-3 px-4" style={rowStyle}>
        <span className="text-[14px] flex-shrink-0" style={{ color: 'var(--color-text-primary)' }}>{t('chat.provider')}</span>
        <div className="ml-auto flex rounded-lg p-0.5" style={{ background: 'var(--color-fill-medium)' }}>
          {(['anthropic', 'openai'] as const).map((p) => (
            <button
              key={p}
              onClick={() => { setProvider(p); setError(null); }}
              className="px-3 py-1 rounded-md text-[13px] font-medium"
              style={provider === p
                ? { background: 'var(--color-bg-elevated, white)', color: 'var(--color-text-primary)', boxShadow: '0 1px 2px rgba(0,0,0,0.12)' }
                : { color: 'var(--color-text-secondary)' }}
            >
              {p === 'anthropic' ? 'Anthropic' : t('chat.openaiCompatible')}
            </button>
          ))}
        </div>
      </div>
      <label className="flex items-center gap-3 px-4" style={rowStyle}>
        <span className="text-[14px] flex-shrink-0" style={{ color: 'var(--color-text-primary)' }}>{t('chat.baseUrl')}</span>
        <input
          value={draft.baseUrl}
          onChange={(e) => patch({ baseUrl: e.target.value })}
          placeholder={provider === 'anthropic' ? t('chat.baseUrlDefault') : 'https://api.openai.com/v1'}
          className={inputClass}
          style={inputStyle}
        />
      </label>
      <label className="flex items-center gap-3 px-4" style={rowStyle}>
        <span className="text-[14px] flex-shrink-0" style={{ color: 'var(--color-text-primary)' }}>{t('chat.apiKey')}</span>
        <input
          type="password"
          value={draft.apiKey}
          onChange={(e) => patch({ apiKey: e.target.value })}
          onKeyDown={(e) => e.key === 'Enter' && save()}
          placeholder={saved.apiKey && draft.baseUrl.trim() === saved.baseUrl
            ? '••••••••'
            : provider === 'anthropic' ? 'sk-ant-…' : t('chat.keyOptional')}
          autoComplete="off"
          className={inputClass}
          style={inputStyle}
        />
      </label>
      <label className="flex items-center gap-3 px-4" style={rowStyle}>
        <span className="text-[14px] flex-shrink-0" style={{ color: 'var(--color-text-primary)' }}>{t('chat.model')}</span>
        <input
          value={draft.model}
          onChange={(e) => patch({ model: e.target.value })}
          onKeyDown={(e) => e.key === 'Enter' && save()}
          list={provider === 'anthropic' ? 'anthropic-models' : undefined}
          placeholder={provider === 'anthropic' ? 'claude-opus-5-5' : t('chat.modelPlaceholder')}
          className={inputClass}
          style={inputStyle}
        />
        <datalist id="anthropic-models">
          {ANTHROPIC_MODELS.map((m) => <option key={m.id} value={m.id}>{m.label}</option>)}
        </datalist>
      </label>
      <div className="flex items-center gap-3 px-4 py-2.5">
        <div className="text-[12px] flex-1" style={{ color: error ? '#ff3b30' : 'var(--color-text-secondary)' }}>
          {error ?? (provider === 'anthropic' ? t('chat.apiKeyHint') : t('chat.openaiHint'))}
        </div>
        <button onClick={save} className="flex-shrink-0 px-3 py-1.5 rounded-lg text-[13px] font-semibold text-white" style={{ background: '#0071e3' }}>
          {t('chat.save')}
        </button>
      </div>
    </div>
  );
}
