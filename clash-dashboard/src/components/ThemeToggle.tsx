import { Monitor, Sun, Moon } from 'lucide-react';
import { useTheme, type Theme } from '../hooks/useTheme';
import { useI18n, type MessageKey } from '../i18n';

const OPTIONS: { value: Theme; icon: React.ReactNode; label: MessageKey }[] = [
  { value: 'system', icon: <Monitor size={13} />, label: 'layout.themeSystem' },
  { value: 'light',  icon: <Sun size={13} />,     label: 'layout.themeLight' },
  { value: 'dark',   icon: <Moon size={13} />,    label: 'layout.themeDark' },
];

export function ThemeToggle() {
  const { theme, setTheme } = useTheme();
  const { t } = useI18n();

  return (
    <div
      role="group"
      aria-label={t('layout.theme')}
      className="flex items-center rounded-full p-0.5 flex-shrink-0"
      style={{ background: 'var(--color-fill-medium)' }}
      title={t('layout.toggleTheme')}
    >
      {OPTIONS.map(({ value, icon, label }) => {
        const active = theme === value;
        return (
          <button
            key={value}
            onClick={() => setTheme(value)}
            title={t(label)}
            aria-label={t(label)}
            aria-pressed={active}
            className="w-7 h-6 rounded-full flex items-center justify-center transition-all"
            style={{
              background: active ? 'var(--color-input-focus-bg)' : 'transparent',
              color: active ? 'var(--color-text-primary)' : 'var(--color-text-secondary)',
              boxShadow: active ? '0 1px 3px rgba(0,0,0,0.12)' : 'none',
            }}
          >
            {icon}
          </button>
        );
      })}
    </div>
  );
}
