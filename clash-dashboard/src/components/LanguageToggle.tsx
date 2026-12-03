import { Languages } from 'lucide-react';
import { LOCALE_LABELS, useI18n } from '../i18n';

export function LanguageToggle() {
  const { locale, setLocale, t } = useI18n();
  const next = locale === 'en' ? 'zh-CN' : 'en';

  return (
    <button
      type="button"
      onClick={() => setLocale(next)}
      title={`${t('layout.switchLanguage')}: ${LOCALE_LABELS[next]}`}
      aria-label={`${t('layout.switchLanguage')}: ${LOCALE_LABELS[next]}`}
      className="flex items-center gap-1 h-7 px-2.5 rounded-full text-[12px] font-medium flex-shrink-0 transition-colors"
      style={{ background: 'var(--color-fill-medium)', color: 'var(--color-text-secondary)' }}
    >
      <Languages size={13} />
      <span>{locale === 'en' ? 'EN' : '中'}</span>
    </button>
  );
}
