import Anthropic from '@anthropic-ai/sdk';
import type { McpTool } from '../mcp';
import {
  ANTHROPIC_MODELS, SYSTEM, executeCall, toolParameters,
  MAX_STEPS, type ChatHooks, type ProviderConfig, type TurnEnd,
} from './common';

export type AnthropicMessage = Anthropic.Beta.Messages.BetaMessageParam;
type ToolResult = Anthropic.Beta.Messages.BetaToolResultBlockParam;

/** Appends user text, merging into a trailing user message left by a failed turn. */
export function withUserText(history: AnthropicMessage[], text: string): AnthropicMessage[] {
  const last = history[history.length - 1];
  if (last?.role === 'user') {
    const content = typeof last.content === 'string'
      ? [{ type: 'text' as const, text: last.content }]
      : last.content;
    return [...history.slice(0, -1), { role: 'user', content: [...content, { type: 'text', text }] }];
  }
  return [...history, { role: 'user', content: text }];
}

/**
 * Runs one user turn: streams Claude's reply and executes MCP tool calls until
 * Claude stops. `history` is updated in place after each complete step, so it
 * stays valid for the API even when the turn fails or is stopped.
 */
export async function runAnthropicTurn(opts: {
  config: ProviderConfig;
  history: AnthropicMessage[];
  tools: McpTool[];
  hooks: ChatHooks;
  signal: AbortSignal;
}): Promise<TurnEnd> {
  const { config, history, hooks, signal } = opts;
  const client = new Anthropic({
    apiKey: config.apiKey,
    baseURL: config.baseUrl || undefined,
    dangerouslyAllowBrowser: true,
  });
  const tools = opts.tools.map((t): Anthropic.Beta.Messages.BetaTool => ({
    name: t.name,
    description: t.description ?? '',
    input_schema: toolParameters(t) as Anthropic.Beta.Messages.BetaTool.InputSchema,
  }));
  const byName = new Map(opts.tools.map((t) => [t.name, t]));
  // Relays and other models may not know these parameters.
  const known = !config.baseUrl && ANTHROPIC_MODELS.some((m) => m.id === config.model);
  const fallback = known && config.model !== 'claude-haiku-5-5';

  for (let step = 0; step < MAX_STEPS; step++) {
    if (signal.aborted) return 'aborted';
    const stream = client.beta.messages.stream(
      {
        model: config.model,
        max_tokens: known ? 64000 : 16000,
        system: SYSTEM,
        tools,
        messages: history,
        ...(known ? { output_config: { effort: 'medium' as const }, cache_control: { type: 'ephemeral' as const } } : {}),
        ...(fallback ? { betas: ['server-side-fallback-2026-07-01'], fallbacks: 'default' as const } : {}),
      },
      { signal },
    );
    stream.on('text', (delta) => hooks.onText(delta));

    let message: Anthropic.Beta.Messages.BetaMessage;
    try {
      message = await stream.finalMessage();
    } catch (err) {
      if (signal.aborted) return 'aborted';
      throw err;
    }

    if (message.stop_reason === 'refusal') return 'refusal';
    const calls = message.content.filter(
      (b): b is Anthropic.Beta.Messages.BetaToolUseBlock => b.type === 'tool_use',
    );
    if (calls.length === 0) {
      history.push({ role: 'assistant', content: message.content });
      return 'done';
    }
    if (message.stop_reason === 'max_tokens') {
      throw new Error('tool input was cut off at max_tokens');
    }

    const results: ToolResult[] = [];
    for (const call of calls) {
      const r = await executeCall(byName.get(call.name), call.id, call.name, call.input, hooks, signal);
      results.push({ type: 'tool_result', tool_use_id: call.id, content: r.content, is_error: r.isError });
    }
    history.push({ role: 'assistant', content: message.content }, { role: 'user', content: results });
  }
  return signal.aborted ? 'aborted' : 'limit';
}
