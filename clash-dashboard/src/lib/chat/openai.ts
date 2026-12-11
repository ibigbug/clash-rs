import type { McpTool } from '../mcp';
import {
  ProviderError, SYSTEM, executeCall, toolParameters,
  type ChatHooks, type ProviderConfig, type TurnEnd, MAX_STEPS,
} from './common';

/** Chat Completions message, as OpenAI-compatible servers accept it. */
export type OpenAIMessage =
  | { role: 'user'; content: string }
  | { role: 'assistant'; content: string | null; tool_calls?: ToolCall[] }
  | { role: 'tool'; tool_call_id: string; content: string };

interface ToolCall {
  id: string;
  type: 'function';
  function: { name: string; arguments: string };
}

interface StreamChunk {
  choices?: Array<{
    delta?: {
      content?: string | null;
      tool_calls?: Array<{ index?: number; id?: string; function?: { name?: string; arguments?: string } }>;
    };
    finish_reason?: string | null;
  }>;
  error?: { message?: string };
}


function endpoint(baseUrl: string): string {
  const base = baseUrl.trim().replace(/\/+$/, '');
  return base.endsWith('/chat/completions') ? base : `${base}/chat/completions`;
}

async function errorMessage(res: Response): Promise<string> {
  const text = await res.text().catch(() => '');
  try {
    const body = JSON.parse(text) as { error?: { message?: string } | string; message?: string };
    const msg = typeof body.error === 'string' ? body.error : body.error?.message ?? body.message;
    if (msg) return msg;
  } catch { /* not JSON */ }
  return text.trim().slice(0, 300) || `HTTP ${res.status}`;
}

/** Reads a server-sent event stream and yields each `data:` payload. */
async function* sseData(body: ReadableStream<Uint8Array>): AsyncGenerator<string> {
  const reader = body.getReader();
  const decoder = new TextDecoder();
  let buf = '';
  try {
    for (;;) {
      const { value, done } = await reader.read();
      buf += done ? decoder.decode() + '\n' : decoder.decode(value, { stream: true });
      let nl: number;
      while ((nl = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, nl).replace(/\r$/, '');
        buf = buf.slice(nl + 1);
        if (line.startsWith('data:')) yield line.slice(5).trim();
      }
      if (done) return;
    }
  } finally {
    // Also runs when the caller stops early, e.g. on [DONE] or an error.
    reader.cancel().catch(() => {});
  }
}

/** One streamed completion: text goes to `onText`, tool calls are collected. */
async function complete(
  config: ProviderConfig,
  messages: OpenAIMessage[],
  tools: unknown[],
  hooks: ChatHooks,
  signal: AbortSignal,
): Promise<{ text: string; calls: ToolCall[]; finish: string | null }> {
  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  if (config.apiKey) headers.Authorization = `Bearer ${config.apiKey}`;
  const res = await fetch(endpoint(config.baseUrl), {
    method: 'POST',
    headers,
    signal,
    body: JSON.stringify({
      model: config.model,
      stream: true,
      messages: [{ role: 'system', content: SYSTEM }, ...messages],
      tools,
    }),
  });
  if (!res.ok || !res.body) throw new ProviderError(res.status, await errorMessage(res));

  let text = '';
  let finish: string | null = null;
  const calls: ToolCall[] = [];
  for await (const data of sseData(res.body)) {
    if (data === '[DONE]') break;
    let chunk: StreamChunk;
    try {
      chunk = JSON.parse(data) as StreamChunk;
    } catch {
      continue;
    }
    if (chunk.error) throw new ProviderError(500, chunk.error.message ?? 'stream error');
    const choice = chunk.choices?.[0];
    if (!choice) continue;
    if (choice.delta?.content) {
      text += choice.delta.content;
      hooks.onText(choice.delta.content);
    }
    for (const tc of choice.delta?.tool_calls ?? []) {
      // Without an index, a new id starts a new call.
      const index = tc.index ?? (tc.id && !calls.some((c) => c?.id === tc.id) ? calls.length : Math.max(calls.length - 1, 0));
      const call = (calls[index] ??= { id: '', type: 'function', function: { name: '', arguments: '' } });
      if (tc.id) call.id = tc.id;
      // Some servers repeat the full name in every chunk.
      if (tc.function?.name && call.function.name !== tc.function.name) call.function.name += tc.function.name;
      if (tc.function?.arguments) call.function.arguments += tc.function.arguments;
    }
    if (choice.finish_reason) finish = choice.finish_reason;
  }
  return { text, calls: calls.filter(Boolean), finish };
}

/** Appends a user message, closing a turn that stopped after tool results. */
export function withOpenAIUserText(history: OpenAIMessage[], text: string): OpenAIMessage[] {
  const close: OpenAIMessage[] = history.at(-1)?.role === 'tool' ? [{ role: 'assistant', content: '(stopped)' }] : [];
  return [...history, ...close, { role: 'user', content: text }];
}

/**
 * Runs one user turn against an OpenAI-compatible Chat Completions endpoint,
 * executing MCP tool calls until the model stops. `history` is updated in
 * place after each complete step.
 */
export async function runOpenAITurn(opts: {
  config: ProviderConfig;
  history: OpenAIMessage[];
  tools: McpTool[];
  hooks: ChatHooks;
  signal: AbortSignal;
}): Promise<TurnEnd> {
  const { config, history, hooks, signal } = opts;
  const tools = opts.tools.map((t) => ({
    type: 'function',
    function: { name: t.name, description: t.description ?? '', parameters: toolParameters(t) },
  }));
  const byName = new Map(opts.tools.map((t) => [t.name, t]));

  for (let step = 0; step < MAX_STEPS; step++) {
    if (signal.aborted) return 'aborted';
    let reply: Awaited<ReturnType<typeof complete>>;
    try {
      reply = await complete(config, history, tools, hooks, signal);
    } catch (err) {
      if (signal.aborted) return 'aborted';
      throw err;
    }
    // Ids must pair results with calls; some servers omit or reuse them.
    const used = new Set(history.flatMap((m) => (m.role === 'assistant' && m.tool_calls ? m.tool_calls.map((c) => c.id) : [])));
    // randomUUID needs a secure context, which a LAN-hosted dashboard lacks.
    let seq = 0;
    for (const c of reply.calls) {
      while (!c.id || used.has(c.id)) c.id = `call_local_${Date.now().toString(36)}_${seq++}`;
      used.add(c.id);
    }
    // A filtered reply is never acted on; any partial tool calls are dropped.
    if (reply.finish === 'content_filter') return 'refusal';
    if (reply.calls.length === 0) {
      history.push({ role: 'assistant', content: reply.text });
      return 'done';
    }
    if (reply.finish === 'length') throw new Error('tool arguments were cut off at the length limit');

    const results: OpenAIMessage[] = [];
    for (const call of reply.calls) {
      let input: unknown;
      try {
        input = call.function.arguments.trim() ? JSON.parse(call.function.arguments) : {};
      } catch {
        hooks.onToolStart(call.id, call.function.name, call.function.arguments, false);
        hooks.onToolDone(call.id, 'invalid JSON arguments', 'error');
        results.push({ role: 'tool', tool_call_id: call.id, content: 'Error: the arguments were not valid JSON.' });
        continue;
      }
      const r = await executeCall(byName.get(call.function.name), call.id, call.function.name, input, hooks, signal);
      results.push({ role: 'tool', tool_call_id: call.id, content: r.isError ? `Error: ${r.content}` : r.content });
    }
    history.push({ role: 'assistant', content: reply.text || null, tool_calls: reply.calls }, ...results);
  }
  return signal.aborted ? 'aborted' : 'limit';
}
