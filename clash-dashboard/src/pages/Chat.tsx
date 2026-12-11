import { useEffect, useRef, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import Anthropic from '@anthropic-ai/sdk';
import Markdown from 'react-markdown';
import remarkGfm from 'remark-gfm';
import { ArrowUp, Check, ChevronRight, Plus, Settings2, Sparkles, Square, Wrench, X } from 'lucide-react';
import { listTools, McpError } from '../lib/mcp';
import {
  ANTHROPIC_MODELS, ProviderError, getChatConfig, isReady, setChatConfig,
  type ChatConfig, type ChatHooks, type Provider, type TurnEnd,
} from '../lib/chat/common';
import { runAnthropicTurn, withUserText, type AnthropicMessage } from '../lib/chat/anthropic';
import { runOpenAITurn, withOpenAIUserText, type OpenAIMessage } from '../lib/chat/openai';
import { ChatSettings } from '../components/ChatSettings';
import { getApiUrl, getSecret } from '../lib/settings';
import { useI18n, type MessageKey } from '../i18n';

type ToolState = 'pending' | 'running' | 'done' | 'error' | 'denied';
type Item =
  | { kind: 'user'; text: string }
  | { kind: 'assistant'; text: string }
  | { kind: 'tool'; id: string; name: string; input: unknown; state: ToolState; output?: string }
  | { kind: 'notice'; text: string; error?: boolean };

// Survives navigating to other pages, but belongs to one controller.
const session: {
  controller: string;
  provider: Provider;
  anthropic: AnthropicMessage[];
  openai: OpenAIMessage[];
  items: Item[];
} = {
  controller: getApiUrl(),
  provider: getChatConfig().provider,
  anthropic: [],
  openai: [],
  items: [],
};

function sessionFor(controller: string) {
  if (session.controller !== controller) {
    Object.assign(session, { controller, anthropic: [], openai: [], items: [] });
  }
  return session;
}

function modelLabel(config: ChatConfig): string {
  const model = config[config.provider].model;
  return ANTHROPIC_MODELS.find((m) => m.id === model)?.label ?? model;
}

const TOOL_STATE: Record<ToolState, { label: MessageKey; color: string }> = {
  pending: { label: 'chat.needsApproval', color: '#ff9500' },
  running: { label: 'chat.running', color: '#0071e3' },
  done: { label: 'chat.done', color: '#34c759' },
  error: { label: 'chat.failed', color: '#ff3b30' },
  denied: { label: 'chat.declined', color: '#8e8e93' },
};

function pretty(value: unknown): string {
  if (typeof value === 'string') {
    try {
      return JSON.stringify(JSON.parse(value), null, 2);
    } catch {
      return value;
    }
  }
  return JSON.stringify(value, null, 2);
}

function ToolCard({ item, onDecide }: {
  item: Extract<Item, { kind: 'tool' }>;
  onDecide: (id: string, ok: boolean) => void;
}) {
  const { t } = useI18n();
  const [open, setOpen] = useState(false);
  const st = TOOL_STATE[item.state];
  return (
    <div className="liquid-glass-card rounded-xl text-[13px]" style={{ border: item.state === 'pending' ? `1px solid ${st.color}` : undefined }}>
      <button className="w-full flex items-center gap-2 px-3 py-2 text-left" onClick={() => setOpen(!open)}>
        <ChevronRight size={14} className={`transition-transform ${open ? 'rotate-90' : ''}`} style={{ color: 'var(--color-text-secondary)' }} />
        <Wrench size={13} style={{ color: 'var(--color-text-secondary)' }} />
        <span className="font-mono font-medium" style={{ color: 'var(--color-text-primary)' }}>{item.name}</span>
        <span className="ml-auto flex items-center gap-1.5 text-[12px]" style={{ color: st.color }}>
          <span className={`w-1.5 h-1.5 rounded-full ${item.state === 'running' ? 'animate-pulse' : ''}`} style={{ background: st.color }} />
          {t(st.label)}
        </span>
      </button>
      {(open || item.state === 'pending') && (
        <div className="px-3 pb-3 space-y-2">
          <div>
            <div className="text-[11px] uppercase tracking-wide mb-1" style={{ color: 'var(--color-text-secondary)' }}>{t('chat.input')}</div>
            <pre className="text-[12px] font-mono whitespace-pre-wrap break-all rounded-lg p-2 max-h-60 overflow-auto" style={{ background: 'var(--color-fill, rgba(120,120,128,0.08))', color: 'var(--color-text-primary)' }}>{pretty(item.input)}</pre>
          </div>
          {item.output !== undefined && (
            <div>
              <div className="text-[11px] uppercase tracking-wide mb-1" style={{ color: 'var(--color-text-secondary)' }}>{t('chat.output')}</div>
              <pre className="text-[12px] font-mono whitespace-pre-wrap break-all rounded-lg p-2 max-h-80 overflow-auto" style={{ background: 'var(--color-fill, rgba(120,120,128,0.08))', color: 'var(--color-text-primary)' }}>{pretty(item.output)}</pre>
            </div>
          )}
          {item.state === 'pending' && (
            <div className="flex gap-2 justify-end">
              <button onClick={() => onDecide(item.id, false)} className="flex items-center gap-1 px-3 py-1.5 rounded-lg text-[13px] font-semibold" style={{ background: 'rgba(142,142,147,0.15)', color: 'var(--color-text-primary)' }}>
                <X size={13} /> {t('chat.deny')}
              </button>
              <button onClick={() => onDecide(item.id, true)} className="flex items-center gap-1 px-3 py-1.5 rounded-lg text-[13px] font-semibold text-white" style={{ background: '#0071e3' }}>
                <Check size={13} /> {t('chat.approve')}
              </button>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

export function Chat() {
  const { t } = useI18n();
  const [items, setItemsState] = useState<Item[]>(() => sessionFor(getApiUrl()).items);
  const [input, setInput] = useState('');
  const [busy, setBusy] = useState(false);
  const [config, setConfig] = useState(getChatConfig);
  const [editing, setEditing] = useState(() => !isReady(getChatConfig()));
  const configured = isReady(config);
  const abortRef = useRef<AbortController | null>(null);
  const approvals = useRef(new Map<string, (ok: boolean) => void>());
  const bottomRef = useRef<HTMLDivElement>(null);

  const tools = useQuery({
    queryKey: ['mcp-tools', getApiUrl(), getSecret()],
    queryFn: listTools,
    retry: 0,
    staleTime: 60_000,
  });

  // Through the session, so updates still land after the page unmounts.
  const setItems = (update: (prev: Item[]) => Item[]) => {
    session.items = update(session.items);
    setItemsState(session.items);
  };
  const generation = useRef(0);
  const patchTool = (id: string, patch: Partial<Extract<Item, { kind: 'tool' }>>) =>
    setItems((prev) => prev.map((it) => (it.kind === 'tool' && it.id === id ? { ...it, ...patch } : it)));

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ block: 'end' });
  }, [items]);
  // Leaving the page stops the turn and declines pending approvals.
  useEffect(() => () => stopRef.current(), []);

  const decide = (id: string, ok: boolean) => {
    approvals.current.get(id)?.(ok);
    approvals.current.delete(id);
  };

  function stop() {
    abortRef.current?.abort();
    approvals.current.forEach((resolve) => resolve(false));
    approvals.current.clear();
  }
  const stopRef = useRef(stop);
  stopRef.current = stop;

  async function send(text: string) {
    text = text.trim();
    if (!text || busy || !configured || !tools.data) return;
    setInput('');
    setBusy(true);
    const abort = new AbortController();
    abortRef.current = abort;
    setItems((prev) => [...prev, { kind: 'user', text }]);
    // A newer chat (New chat, provider switch) must not receive this turn's output.
    const gen = generation.current;
    const current = () => generation.current === gen;
    const put = (update: (prev: Item[]) => Item[]) => { if (current()) setItems(update); };
    const patchToolIf = (id: string, patch: Partial<Extract<Item, { kind: 'tool' }>>) => { if (current()) patchTool(id, patch); };
    const hooks: ChatHooks = {
          onText: (delta) => {
            put((prev) => {
              const last = prev[prev.length - 1];
              if (last?.kind === 'assistant') {
                return [...prev.slice(0, -1), { ...last, text: last.text + delta }];
              }
              return [...prev, { kind: 'assistant', text: delta }];
            });
          },
          onToolStart: (id, name, toolInput, needsApproval) => {
            put((prev) => [...prev, { kind: 'tool', id, name, input: toolInput, state: needsApproval ? 'pending' : 'running' }]);
          },
          approve: (id) =>
            new Promise<boolean>((resolve) => {
              approvals.current.set(id, (ok) => {
                if (ok) patchToolIf(id, { state: 'running' });
                resolve(ok);
              });
            }),
          onToolDone: (id, output, state) => patchToolIf(id, { output, state }),
    };
    const common = { tools: tools.data, signal: abort.signal, hooks };
    // A turn that ends before any model step leaves the history as it was,
    // so a failed or refused message is not resent with the next one.
    const provider = config.provider;
    const before = [...session[provider]];
    const history = provider === 'anthropic'
      ? (session.anthropic = withUserText(session.anthropic, text))
      : (session.openai = withOpenAIUserText(session.openai, text));
    const started = history.length;
    const rollback = () => {
      if (current() && history.length === started) {
        if (provider === 'anthropic') session.anthropic = before as AnthropicMessage[];
        else session.openai = before as OpenAIMessage[];
      }
    };
    try {
      const end: TurnEnd = provider === 'anthropic'
        ? await runAnthropicTurn({ ...common, config: config.anthropic, history: session.anthropic })
        : await runOpenAITurn({ ...common, config: config.openai, history: session.openai });
      if (end !== 'done') rollback();
      if (end === 'limit') put((prev) => [...prev, { kind: 'notice', text: t('chat.stepLimit') }]);
      if (end === 'refusal') put((prev) => [...prev, { kind: 'notice', text: t('chat.refusal') }]);
      if (end === 'aborted') put((prev) => [...prev, { kind: 'notice', text: t('chat.stopped') }]);
    } catch (err) {
      rollback();
      const status = err instanceof Anthropic.APIError || err instanceof ProviderError ? err.status : undefined;
      const authFailed = status === 401 || status === 403;
      const text = authFailed
        ? t('chat.errorAuth')
        : status === 429
          ? t('chat.errorRate')
          : err instanceof TypeError && config.provider === 'openai'
            ? t('chat.errorNetwork', { error: err.message })
            : t('chat.errorOther', { error: err instanceof Error ? err.message : String(err) });
      put((prev) => [...prev, { kind: 'notice', text, error: true }]);
      if (authFailed && current()) setEditing(true);
    } finally {
      if (abortRef.current === abort) abortRef.current = null;
      setBusy(false);
    }
  }

  function newChat() {
    stop();
    generation.current += 1;
    session.anthropic = [];
    session.openai = [];
    setItems(() => []);
  }

  function saveConfig(next: ChatConfig) {
    setChatConfig(next);
    setConfig(next);
    setEditing(false);
    // Each provider keeps its own message format; start over when it changes.
    if (next.provider !== session.provider) {
      session.provider = next.provider;
      newChat();
    }
  }

  const toolError = tools.error instanceof McpError
    ? tools.error.status === 404
      ? t('chat.mcpDisabled')
      : tools.error.status === 401
        ? t('chat.mcpUnauthorized')
        : t('chat.mcpUnreachable', { error: tools.error.message })
    : tools.error
      ? t('chat.mcpUnreachable', { error: tools.error.message })
      : null;
  const ready = configured && !!tools.data && !busy;
  const examples: MessageKey[] = ['chat.example1', 'chat.example2', 'chat.example3'];

  return (
    <div className="flex flex-col p-6 gap-4" style={{ height: 'calc(100dvh - 52px)' }}>
      {/* Header */}
      <div className="flex items-center gap-3 flex-wrap">
        <div className="min-w-0">
          <h1 className="text-2xl font-bold tracking-tight" style={{ color: 'var(--color-text-primary)' }}>{t('chat.title')}</h1>
          <div className="text-[13px]" style={{ color: 'var(--color-text-secondary)' }}>
            {t('chat.subtitle')}
            {tools.data && <span> · {t('chat.toolCount', { count: tools.data.length })}</span>}
          </div>
        </div>
        <div className="ml-auto flex items-center gap-2">
          <button
            onClick={() => setEditing(!editing)}
            title={t('chat.settings')}
            className="liquid-glass-card rounded-lg px-3 py-1.5 flex items-center gap-1.5 text-[13px] font-medium max-w-[260px]"
            style={{ color: 'var(--color-text-primary)' }}
          >
            <Settings2 size={14} style={{ flexShrink: 0 }} />
            <span className="truncate">
              {configured
                ? `${config.provider === 'anthropic' ? 'Anthropic' : t('chat.openaiCompatible')} · ${modelLabel(config)}`
                : t('chat.settings')}
            </span>
          </button>
          <button onClick={newChat} className="liquid-glass-card rounded-lg px-3 py-1.5 flex items-center gap-1 text-[13px] font-medium" style={{ color: 'var(--color-text-primary)' }}>
            <Plus size={14} /> {t('chat.clear')}
          </button>
        </div>
      </div>

      {editing && <ChatSettings config={config} onSave={saveConfig} />}

      {toolError && (
        <div className="rounded-xl px-4 py-3 text-[13px]" style={{ background: 'rgba(255,59,48,0.08)', color: '#ff3b30' }}>{toolError}</div>
      )}

      {/* Messages */}
      <div className="flex-1 overflow-auto space-y-3 pr-1">
        {items.length === 0 && (
          <div className="h-full flex flex-col items-center justify-center gap-4">
            <Sparkles size={28} style={{ color: '#0071e3' }} />
            <div className="text-[13px]" style={{ color: 'var(--color-text-secondary)' }}>
              {configured ? '' : t('chat.needKey')}
            </div>
            <div className="flex flex-wrap gap-2 justify-center max-w-2xl">
              {examples.map((key) => (
                <button key={key} disabled={!ready} onClick={() => void send(t(key))}
                  className="liquid-glass-card rounded-full px-4 py-2 text-[13px] disabled:opacity-50"
                  style={{ color: 'var(--color-text-primary)' }}>
                  {t(key)}
                </button>
              ))}
            </div>
          </div>
        )}
        {items.map((item, i) => {
          if (item.kind === 'user') {
            return (
              <div key={i} className="flex justify-end">
                <div className="max-w-[80%] rounded-2xl px-4 py-2 text-[14px] whitespace-pre-wrap text-white" style={{ background: '#0071e3' }}>{item.text}</div>
              </div>
            );
          }
          if (item.kind === 'assistant') {
            return (
              <div key={i} className="chat-md max-w-[90%] text-[14px]" style={{ color: 'var(--color-text-primary)' }}>
                <Markdown remarkPlugins={[remarkGfm]} components={{
                  a: (props) => <a {...props} target="_blank" rel="noreferrer" />,
                  // Images would load on their own, so tool output could leak through a URL.
                  img: ({ alt }) => (alt ? <span>[{alt}]</span> : null),
                }}>
                  {item.text}
                </Markdown>
              </div>
            );
          }
          if (item.kind === 'tool') {
            return <div key={item.id} className="max-w-[90%]"><ToolCard item={item} onDecide={decide} /></div>;
          }
          return (
            <div key={i} className="text-[13px]" style={{ color: item.error ? '#ff3b30' : 'var(--color-text-secondary)' }}>{item.text}</div>
          );
        })}
        {busy && items[items.length - 1]?.kind === 'user' && (
          <div className="flex gap-1 py-2">
            {[0, 1, 2].map((d) => (
              <span key={d} className="w-1.5 h-1.5 rounded-full animate-pulse" style={{ background: 'var(--color-text-secondary)', animationDelay: `${d * 150}ms` }} />
            ))}
          </div>
        )}
        <div ref={bottomRef} />
      </div>

      {/* Composer */}
      <div className="liquid-glass-card rounded-2xl flex items-end gap-2 px-3 py-2">
        <textarea
          value={input}
          onChange={(e) => setInput(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter' && !e.shiftKey && !e.nativeEvent.isComposing) {
              e.preventDefault();
              void send(input);
            }
          }}
          rows={1}
          placeholder={configured ? t('chat.placeholder') : t('chat.needKey')}
          className="flex-1 resize-none bg-transparent outline-none text-[14px] py-1.5 max-h-40"
          style={{ color: 'var(--color-text-primary)', border: 'none' }}
        />
        {busy ? (
          <button onClick={stop} aria-label={t('chat.stop')} title={t('chat.stop')} className="w-8 h-8 rounded-full flex items-center justify-center text-white" style={{ background: '#1c1c1e' }}>
            <Square size={12} fill="white" />
          </button>
        ) : (
          <button onClick={() => void send(input)} disabled={!ready || !input.trim()} aria-label={t('chat.send')} title={t('chat.send')}
            className="w-8 h-8 rounded-full flex items-center justify-center text-white disabled:opacity-40" style={{ background: '#0071e3' }}>
            <ArrowUp size={16} />
          </button>
        )}
      </div>
    </div>
  );
}
