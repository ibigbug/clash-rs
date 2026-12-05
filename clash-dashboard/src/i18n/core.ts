export const LOCALES = ['en', 'zh-CN'] as const;
export type Locale = (typeof LOCALES)[number];

export const LOCALE_LABELS: Record<Locale, string> = {
  en: 'English',
  'zh-CN': '简体中文',
};

export const LOCALE_SHORT_LABELS: Record<Locale, string> = {
  en: 'EN',
  'zh-CN': '中',
};

/**
 * Locale to hand to Intl / toLocale*String. English UI keeps the browser's own
 * locale so e.g. en-GB or de-DE users keep their usual 24-hour clock.
 */
export function intlLocale(locale: Locale): string | undefined {
  return locale === 'en' ? undefined : locale;
}

export type MessageParams = Record<string, string | number>;

/**
 * Declare one namespace of UI strings. English is the source of truth: every
 * other locale must provide exactly the same keys, which the type checker
 * enforces (a missing or extra key is a compile error).
 *
 * Placeholders are written as `{name}` and filled from `t(key, { name })`.
 */
export function defineMessages<T extends Record<string, string>>(messages: {
  en: T;
  'zh-CN': { [K in keyof T]: string };
}) {
  return messages;
}

export function interpolate(template: string, params?: MessageParams): string {
  if (!params) return template;
  return template.replace(/\{(\w+)\}/g, (match, name: string) =>
    Object.hasOwn(params, name) ? String(params[name]) : match,
  );
}

export const LOCALE_STORAGE_KEY = 'clash-rs-locale';

export function isLocale(value: unknown): value is Locale {
  return typeof value === 'string' && (LOCALES as readonly string[]).includes(value);
}

export function detectLocale(): Locale {
  try {
    const stored = localStorage.getItem(LOCALE_STORAGE_KEY);
    if (isLocale(stored)) return stored;
  } catch {
    // Storage can be blocked (sandboxed iframe, site data disabled); fall back to the browser language.
  }
  const preferred = navigator.languages?.length ? navigator.languages : [navigator.language];
  for (const lang of preferred) {
    const lower = lang?.toLowerCase() ?? '';
    if (lower.startsWith('zh')) return 'zh-CN';
    if (lower.startsWith('en')) return 'en';
  }
  return 'en';
}
