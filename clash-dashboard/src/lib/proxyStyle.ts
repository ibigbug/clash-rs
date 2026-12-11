import type { Proxy } from './api';

// Meets 4.5:1 on proxy cards in both themes, unlike the latency red.
export const DOWN_COLOR = 'var(--color-text-danger)';

export function getLastDelay(history: Proxy['history']): number | undefined {
  if (!history || history.length === 0) return undefined;
  return history[history.length - 1]?.delay;
}

export function getLatencyColor(delay: number | undefined): string {
  if (!delay || delay === 0) return '#8e8e93';
  if (delay < 200) return '#34c759';
  if (delay < 500) return '#ff9500';
  return '#ff3b30';
}

// Text is the hue mixed halfway toward the text color, which keeps 10px badge
// text at 4.5:1 or better on cards in both themes.
function badge(hue: string, tint = 10): { background: string; color: string } {
  return {
    background: `color-mix(in srgb, ${hue} ${tint}%, transparent)`,
    color: `color-mix(in srgb, ${hue} 50%, var(--color-text-primary))`,
  };
}

const NEUTRAL_BADGE = { background: 'var(--color-fill-medium)', color: 'var(--color-text-secondary)' };

/**
 * Colored pill for a proxy's protocol type (vless, hysteria2, …). Shared by
 * the proxies page and the overview group chips so both render it identically.
 */
export function getProxyTypeBadgeStyle(type: string): { background: string; color: string } {
  const t = type.toLowerCase();
  if (t === 'ss' || t === 'shadowsocks') return badge('#af52de');
  if (t === 'vmess') return badge('#0071e3');
  if (t === 'vless') return badge('#32ade6');
  if (t === 'trojan') return badge('#ff9500');
  if (t === 'socks5') return badge('#34c759');
  if (t === 'http') return badge('#ff453a');
  if (t === 'direct') return badge('#34c759');
  if (t === 'reject') return badge('#ff3b30');
  if (t === 'dns') return badge('#636366');
  if (t === 'wireguard') return badge('#5856d6');
  if (t === 'hysteria' || t === 'hysteria2') return badge('#ff9500', 12);
  if (t === 'tuic') return badge('#0095ff');
  return NEUTRAL_BADGE;
}

/** Colored pill for a proxy group's type (Selector, URLTest, …). */
export function getGroupTypeBadgeStyle(type: string): { background: string; color: string } {
  if (type === 'Selector') return badge('#0071e3');
  if (type === 'URLTest') return badge('#34c759');
  if (type === 'Fallback') return badge('#ff9500');
  if (type === 'LoadBalance') return badge('#af52de');
  return NEUTRAL_BADGE;
}
