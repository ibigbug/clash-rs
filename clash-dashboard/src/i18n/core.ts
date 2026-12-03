export const LOCALES = ['en', 'zh-CN'] as const;
export type Locale = (typeof LOCALES)[number];

export const LOCALE_LABELS: Record<Locale, string> = {
  en: 'English',
  'zh-CN': '简体中文',
};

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
    name in params ? String(params[name]) : match,
  );
}

export const LOCALE_STORAGE_KEY = 'clash-rs-locale';

export function isLocale(value: unknown): value is Locale {
  return typeof value === 'string' && (LOCALES as readonly string[]).includes(value);
}

export function detectLocale(): Locale {
  const stored = localStorage.getItem(LOCALE_STORAGE_KEY);
  if (isLocale(stored)) return stored;
  const preferred = navigator.languages?.length ? navigator.languages : [navigator.language];
  for (const lang of preferred) {
    const lower = lang?.toLowerCase() ?? '';
    if (lower.startsWith('zh')) return 'zh-CN';
    if (lower.startsWith('en')) return 'en';
  }
  return 'en';
}
