import type { Proxy } from '../lib/api';
import { getLatencyColor } from '../lib/proxyStyle';

interface LatencyBarsProps {
  history: Proxy['history'];
  /** How many recent probes to show (right-aligned). */
  rounds?: number;
  /** Fade the bars when the proxy is currently down, so old green probes don't contradict it. */
  dimmed?: boolean;
  className?: string;
}

/**
 * Pure display of the last few recorded delay probes (`history[]` from
 * `/proxies`). It issues no requests and runs no timers: bar height is
 * relative to the window max and color follows the dashboard thresholds.
 * Empty slots are faint; a failed probe (delay 0) is a full-height dim red.
 */
export function LatencyBars({ history, rounds = 5, dimmed = false, className }: LatencyBarsProps) {
  const values = (history ?? []).slice(-rounds).map((h) => h.delay);
  const ceil = Math.max(...values.filter((v) => v > 0), 1);
  const slots: (number | undefined)[] = Array.from(
    { length: rounds },
    (_, i) => values[i - (rounds - values.length)],
  );

  return (
    <div className={`flex items-end gap-0.5 ${className ?? ''}`} style={dimmed ? { opacity: 0.35 } : undefined} aria-hidden="true">
      {slots.map((value, i) => {
        if (value === undefined) {
          return (
            <div
              key={i}
              className="flex-1 rounded-[1px]"
              style={{ height: '18%', background: 'var(--color-fill-medium)' }}
            />
          );
        }
        if (!value) {
          return (
            <div
              key={i}
              className="flex-1 rounded-[1px]"
              style={{ height: '100%', background: 'var(--color-text-danger)', opacity: 0.4 }}
            />
          );
        }
        const pct = Math.max(18, Math.round((value / ceil) * 100));
        return (
          <div
            key={i}
            className="flex-1 rounded-[1px]"
            style={{ height: `${pct}%`, background: getLatencyColor(value) }}
            title={`${value}ms`}
          />
        );
      })}
    </div>
  );
}
