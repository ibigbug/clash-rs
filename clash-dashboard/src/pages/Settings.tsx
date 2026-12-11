import { useState, useEffect, useRef } from 'react';
import { useMutation, useQuery } from '@tanstack/react-query';
import { getVersion, upgrade, updateGeoData } from '../lib/api';
import { getApiUrl, getSecret, setApiUrl, setSecret } from '../lib/settings';
import { Save, AlertTriangle, CheckCircle, XCircle, Globe } from 'lucide-react';
import { LOCALES, LOCALE_LABELS, useI18n } from '../i18n';
import { McpSettings } from '../components/McpSettings';

function isDevMode(): boolean {
  const port = window.location.port;
  return port === '5173' || port === '5174' || port === '3000';
}

export function Settings() {
  const { t, locale, setLocale } = useI18n();
  const [apiUrl, setApiUrlState] = useState(getApiUrl);
  const [secret, setSecretState] = useState(getSecret);
  const [saved, setSaved] = useState(false);
  const saveTimersRef = useRef<number[]>([]);

  useEffect(() => {
    return () => {
      saveTimersRef.current.forEach((id) => clearTimeout(id));
      saveTimersRef.current = [];
    };
  }, []);

  const { data, error, refetch } = useQuery({
    queryKey: ['version'],
    queryFn: getVersion,
    retry: 0,
    refetchInterval: 5000,
  });

  const upgradeMutation = useMutation({ mutationFn: upgrade });
  const geoMutation = useMutation({ mutationFn: updateGeoData });

  const isConnected = !!data && !error;
  const showDevPrompt = isDevMode() && !isConnected && !localStorage.getItem('clash-api-url');

  useEffect(() => {
    if (isDevMode() && !localStorage.getItem('clash-api-url')) {
      setApiUrlState('http://127.0.0.1:9090');
    }
  }, []);

  function handleSave() {
    const previousUrl = getApiUrl();
    setApiUrl(apiUrl);
    // A result from another core must not show up for this one.
    if (getApiUrl() !== previousUrl) {
      upgradeMutation.reset();
      geoMutation.reset();
    }
    setSecret(secret);
    setSaved(true);
    saveTimersRef.current.push(window.setTimeout(() => setSaved(false), 2000));
    saveTimersRef.current.push(window.setTimeout(() => void refetch(), 100));
  }

  const inputStyle: React.CSSProperties = {
    width: '100%',
    background: 'transparent',
    border: 'none',
    outline: 'none',
    textAlign: 'right',
    fontSize: 15,
    color: 'var(--color-text-primary)',
  };

  return (
    <div className="p-6 space-y-6">
      <h1 className="text-2xl font-bold tracking-tight" style={{ color: 'var(--color-text-primary)' }}>{t('settings.title')}</h1>

      {/* Dev mode banner */}
      {showDevPrompt && (
        <div
          className="rounded-xl p-4 flex gap-3"
          style={{
            background: 'rgba(255,149,0,0.08)',
            border: '1px solid rgba(255,149,0,0.2)',
          }}
        >
          <AlertTriangle size={16} style={{ color: '#ff9500', flexShrink: 0, marginTop: 2 }} />
          <div className="space-y-1">
            <div className="text-[13px] font-semibold" style={{ color: 'var(--color-text-primary)' }}>{t('settings.devModeTitle')}</div>
            <div className="text-[12px]" style={{ color: 'var(--color-text-secondary)' }}>
              {t('settings.devModeBody')}
            </div>
          </div>
        </div>
      )}

      {/* Connection status — vivid gradient card */}
      <div
        className="rounded-2xl p-5 flex items-center gap-4"
        style={{
          background: isConnected
            ? 'linear-gradient(135deg, #34c759 0%, #00a550 100%)'
            : 'linear-gradient(135deg, #ff3b30 0%, #cc2f28 100%)',
          boxShadow: isConnected
            ? '0 8px 24px rgba(52,199,89,0.35), inset 0 1px 0 rgba(255,255,255,0.2)'
            : '0 8px 24px rgba(255,59,48,0.25), inset 0 1px 0 rgba(255,255,255,0.2)',
        }}
      >
        <div className="w-10 h-10 rounded-full flex items-center justify-center flex-shrink-0"
          style={{ background: 'rgba(255,255,255,0.2)' }}>
          {isConnected
            ? <CheckCircle size={20} className="text-white" />
            : <XCircle size={20} className="text-white" />
          }
        </div>
        <div>
          {isConnected ? (
            <>
              <div className="text-[15px] font-semibold text-white">{t('settings.connected')}</div>
              <div className="text-[13px] font-mono text-white/80">
                v{data.version}
                {data.commit && (
                  <span title={t('settings.commit')}> · {data.commit}</span>
                )}
              </div>
              {upgradeMutation.data && (
                <div className="text-[12px] text-white/80">
                  {t('settings.updateDone', { version: upgradeMutation.data.version })}
                </div>
              )}
              {upgradeMutation.error && (
                <div className="text-[12px] text-white/80 break-words">
                  {upgradeMutation.error.message.includes('already using latest version')
                    ? t('settings.updateCurrent')
                    : upgradeMutation.error.message}
                </div>
              )}
            </>
          ) : (
            <>
              <div className="text-[15px] font-semibold text-white">{t('settings.unreachable')}</div>
              <div className="text-[12px] font-mono text-white/70">{getApiUrl()}</div>
            </>
          )}
        </div>
        {isConnected && (
          <button
            onClick={() => window.confirm(t('settings.updateConfirm')) && upgradeMutation.mutate()}
            disabled={upgradeMutation.isPending}
            className="ml-auto flex-shrink-0 px-4 py-2 rounded-lg text-[13px] font-semibold text-white disabled:opacity-60"
            style={{ background: 'rgba(255,255,255,0.2)' }}
          >
            {upgradeMutation.isPending ? t('settings.updating') : t('settings.update')}
          </button>
        )}
      </div>

      {/* Core data */}
      {isConnected && (
        <div>
          <div
            className="text-[11px] font-semibold uppercase tracking-[0.06em] mb-2 px-1"
            style={{ color: 'var(--color-text-secondary)' }}
          >
            {t('settings.coreData')}
          </div>
          <div className="liquid-glass-card rounded-xl overflow-hidden" style={{ boxShadow: '0 1px 3px rgba(0,0,0,0.08)' }}>
            <div className="flex items-center gap-3 px-4 py-3" style={{ minHeight: 52 }}>
              <Globe size={16} style={{ color: 'var(--color-text-secondary)', flexShrink: 0 }} />
              <div className="min-w-0">
                <div className="text-[15px]" style={{ color: 'var(--color-text-primary)' }}>{t('settings.geoData')}</div>
                <div className="text-[12px] break-words" style={{ color: geoMutation.error ? '#ff3b30' : 'var(--color-text-secondary)' }}>
                  {geoMutation.error
                    ? geoMutation.error.message
                    : geoMutation.isSuccess
                      ? geoMutation.data?.updated === false
                        ? t('settings.geoDataNotConfigured')
                        : t('settings.geoDataDone')
                      : t('settings.geoDataHint')}
                </div>
              </div>
              <button
                onClick={() => geoMutation.mutate()}
                disabled={geoMutation.isPending}
                className="ml-auto flex-shrink-0 px-3 py-1.5 rounded-lg text-[13px] font-semibold disabled:opacity-60"
                style={{ background: 'rgba(0,113,227,0.1)', color: '#0071e3' }}
              >
                {geoMutation.isPending ? t('settings.updating') : t('settings.update')}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* API URL InsetGroup */}
      <div>
        <div
          className="text-[11px] font-semibold uppercase tracking-[0.06em] mb-2 px-1"
          style={{ color: 'var(--color-text-secondary)' }}
        >
          {t('settings.apiConnection')}
        </div>
        <div className="liquid-glass-card rounded-xl overflow-hidden" style={{ boxShadow: '0 1px 3px rgba(0,0,0,0.08)' }}>
          <div
            className="flex items-center gap-3 px-4"
            style={{ minHeight: 52, borderBottom: '1px solid var(--color-separator)' }}
          >
            <span className="text-[15px] flex-shrink-0" style={{ color: 'var(--color-text-primary)' }}>{t('settings.apiUrl')}</span>
            <input
              type="text"
              value={apiUrl}
              onChange={(e) => setApiUrlState(e.target.value)}
              onKeyDown={(e) => e.key === 'Enter' && handleSave()}
              placeholder="http://127.0.0.1:9090"
              style={{ ...inputStyle, color: 'var(--color-text-secondary)' }}
            />
          </div>
          <div
            className="flex items-center gap-3 px-4"
            style={{ minHeight: 52 }}
          >
            <span className="text-[15px] flex-shrink-0" style={{ color: 'var(--color-text-primary)' }}>{t('settings.secret')}</span>
            <input
              type="password"
              value={secret}
              onChange={(e) => setSecretState(e.target.value)}
              onKeyDown={(e) => e.key === 'Enter' && handleSave()}
              placeholder={t('settings.secretPlaceholder')}
              style={{ ...inputStyle, color: 'var(--color-text-secondary)' }}
            />
          </div>
        </div>
        <div className="text-[12px] mt-2 px-1" style={{ color: 'var(--color-text-secondary)' }}>
          {t('settings.apiHint')}
        </div>
      </div>

      {/* Save button */}
      <button
        onClick={handleSave}
        className="w-full flex items-center justify-center gap-2 py-3 rounded-xl text-[15px] font-semibold transition-colors"
        style={{ background: '#0071e3', color: 'white' }}
      >
        <Save size={16} />
        {saved ? t('settings.saved') : t('settings.saveAndConnect')}
      </button>

      {isConnected && <McpSettings />}

      {/* Language */}
      <div>
        <div
          className="text-[11px] font-semibold uppercase tracking-[0.06em] mb-2 px-1"
          style={{ color: 'var(--color-text-secondary)' }}
        >
          {t('settings.appearance')}
        </div>
        <div className="liquid-glass-card rounded-xl overflow-hidden" style={{ boxShadow: '0 1px 3px rgba(0,0,0,0.08)' }}>
          <div className="flex items-center gap-3 px-4" style={{ minHeight: 52 }}>
            <label htmlFor="settings-language" className="text-[15px] flex-shrink-0" style={{ color: 'var(--color-text-primary)' }}>
              {t('settings.language')}
            </label>
            <select
              id="settings-language"
              value={locale}
              onChange={(e) => setLocale(e.target.value as typeof locale)}
              className="ml-auto bg-transparent border-none outline-none text-right text-[15px] cursor-pointer"
              style={{ color: 'var(--color-text-secondary)' }}
            >
              {LOCALES.map((l) => (
                <option key={l} value={l}>{LOCALE_LABELS[l]}</option>
              ))}
            </select>
          </div>
        </div>
      </div>
    </div>
  );
}
