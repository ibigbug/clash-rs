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

/**
 * Colored pill for a proxy's protocol type (vless, hysteria2, …). Shared by
 * the proxies page and the overview group chips so both render it identically.
 */
export function getProxyTypeBadgeStyle(type: string): { background: string; color: string } {
  const t = type.toLowerCase();
  if (t === 'ss' || t === 'shadowsocks') return { background: 'rgba(175,82,222,0.1)', color: '#af52de' };
  if (t === 'vmess') return { background: 'rgba(0,113,227,0.1)', color: '#0071e3' };
  if (t === 'vless') return { background: 'rgba(50,173,230,0.1)', color: '#32ade6' };
  if (t === 'trojan') return { background: 'rgba(255,149,0,0.1)', color: '#ff9500' };
  if (t === 'socks5') return { background: 'rgba(52,199,89,0.1)', color: '#34c759' };
  if (t === 'http') return { background: 'rgba(255,69,58,0.1)', color: '#ff453a' };
  if (t === 'direct') return { background: 'rgba(52,199,89,0.1)', color: '#34c759' };
  if (t === 'reject') return { background: 'rgba(255,59,48,0.1)', color: '#ff3b30' };
  if (t === 'dns') return { background: 'rgba(100,100,100,0.1)', color: '#636366' };
  if (t === 'wireguard') return { background: 'rgba(88,86,214,0.1)', color: '#5856d6' };
  if (t === 'hysteria' || t === 'hysteria2') return { background: 'rgba(255,149,0,0.12)', color: '#ff9500' };
  if (t === 'tuic') return { background: 'rgba(0,149,255,0.1)', color: '#0095ff' };
  return { background: 'var(--color-fill-medium)', color: 'var(--color-text-secondary)' };
}
