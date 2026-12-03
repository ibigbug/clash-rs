import { interpolate, type Locale, type MessageParams } from '../core';
import { common } from './common';
import { layout } from './layout';
import { settings } from './settings';
import { overview } from './overview';
import { proxyGroups } from './proxyGroups';
import { proxyList } from './proxyList';
import { connections } from './connections';
import { flows } from './flows';
import { rules } from './rules';
import { logs } from './logs';
import { dns } from './dns';

const catalog = {
  common,
  layout,
  settings,
  overview,
  proxyGroups,
  proxyList,
  connections,
  flows,
  rules,
  logs,
  dns,
};

type Catalog = typeof catalog;

/** Every translatable key, as `namespace.key`. */
export type MessageKey = {
  [N in keyof Catalog]: `${N & string}.${keyof Catalog[N]['en'] & string}`;
}[keyof Catalog];

export function translate(locale: Locale, key: MessageKey, params?: MessageParams): string {
  const dot = key.indexOf('.');
  const ns = catalog[key.slice(0, dot) as keyof Catalog] as {
    en: Record<string, string>;
    'zh-CN': Record<string, string>;
  };
  const name = key.slice(dot + 1);
  const template = ns[locale][name] ?? ns.en[name] ?? key;
  return interpolate(template, params);
}
