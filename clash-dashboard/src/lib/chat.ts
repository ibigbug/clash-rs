import Anthropic from '@anthropic-ai/sdk';
import { callTool, resultText, type McpTool } from './mcp';

export type ChatMessage = Anthropic.Beta.Messages.BetaMessageParam;
type ContentBlock = Anthropic.Beta.Messages.BetaContentBlock;
type ToolResult = Anthropic.Beta.Messages.BetaToolResultBlockParam;

export const MODELS = [
  { id: 'claude-opus-5-5', label: 'Claude Opus 5.5' },
  { id: 'claude-sonnet-5-5', label: 'Claude Sonnet 5.5' },
  { id: 'claude-haiku-5-5', label: 'Claude Haiku 5.5' },
] as const;
export type ModelId = (typeof MODELS)[number]['id'];

const KEY_STORAGE = 'clash-anthropic-api-key';
const MODEL_STORAGE = 'clash-chat-model';

export const getAnthropicKey = () => localStorage.getItem(KEY_STORAGE) ?? '';
// lgtm[js/clear-text-storage-of-sensitive-data]
// Intentional: the key stays in this browser, like the controller secret.
export const setAnthropicKey = (key: string) => localStorage.setItem(KEY_STORAGE, key);
export const getChatModel = (): ModelId => {
  const saved = localStorage.getItem(MODEL_STORAGE);
  return MODELS.find((m) => m.id === saved)?.id ?? 'claude-opus-5-5';
};
export const setChatModel = (model: ModelId) => localStorage.setItem(MODEL_STORAGE, model);

const SYSTEM = `You are the assistant built into the ClashRS dashboard. ClashRS is a rule-based \
network proxy running on the user's machine, and your tools act on it directly.

Look things up with tools instead of guessing: routing, proxies, connections, logs, failures. \
When something can't be reached, check explain_route, list_connection_failures and recent \
logs before suggesting a fix, and use suggest_rules for rule changes. Tools that change state \
ask the user for approval first; if the user declines, accept it and offer alternatives.

Answer in the user's language, briefly, with the evidence that supports your answer.`;

export interface ChatHooks {
  onText(delta: string): void;
  onToolStart(id: string, name: string, input: unknown, needsApproval: boolean): void;
  approve(id: string): Promise<boolean>;
  onToolDone(id: string, output: string, state: 'done' | 'error' | 'denied'): void;
}

export type TurnEnd = 'done' | 'refusal' | 'aborted';

/** Appends user text, merging into a trailing user message left by a failed turn. */
export function withUserText(history: ChatMessage[], text: string): ChatMessage[] {
  const last = history[history.length - 1];
  if (last?.role === 'user') {
    const content = typeof last.content === 'string'
      ? [{ type: 'text' as const, text: last.content }]
      : last.content;
    return [...history.slice(0, -1), { role: 'user', content: [...content, { type: 'text', text }] }];
  }
  return [...history, { role: 'user', content: text }];
}

function toolSchema(tool: McpTool): Anthropic.Beta.Messages.BetaTool {
  const schema = { ...tool.inputSchema };
  delete schema.$schema;
  return {
    name: tool.name,
    description: tool.description ?? '',
    input_schema: { type: 'object', ...schema } as Anthropic.Beta.Messages.BetaTool.InputSchema,
  };
}

/**
 * Runs one user turn: streams Claude's reply and executes MCP tool calls until
 * Claude stops. `history` is updated in place after each complete step, so it
 * stays valid for the API even when the turn fails or is stopped.
 */
export async function runTurn(opts: {
  apiKey: string;
  model: ModelId;
  history: ChatMessage[];
  tools: McpTool[];
  hooks: ChatHooks;
  signal: AbortSignal;
}): Promise<TurnEnd> {
  const { history, hooks, signal } = opts;
  const client = new Anthropic({ apiKey: opts.apiKey, dangerouslyAllowBrowser: true });
  const tools = opts.tools.map(toolSchema);
  const byName = new Map(opts.tools.map((t) => [t.name, t]));

  while (!signal.aborted) {
    const stream = client.beta.messages.stream(
      {
        model: opts.model,
        max_tokens: 64000,
        system: SYSTEM,
        tools,
        messages: history,
        output_config: { effort: 'medium' },
        cache_control: { type: 'ephemeral' },
        // Haiku has no server-side fallback.
        ...(opts.model === 'claude-haiku-5-5'
          ? {}
          : { betas: ['server-side-fallback-2026-07-01'], fallbacks: 'default' as const }),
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
      (b: ContentBlock): b is Anthropic.Beta.Messages.BetaToolUseBlock => b.type === 'tool_use',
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
      const tool = byName.get(call.name);
      const needsApproval = tool?.annotations?.readOnlyHint !== true;
      hooks.onToolStart(call.id, call.name, call.input, needsApproval);
      const result = (content: string, is_error = false): ToolResult => ({
        type: 'tool_result',
        tool_use_id: call.id,
        content,
        is_error,
      });
      if (signal.aborted) {
        hooks.onToolDone(call.id, 'stopped', 'denied');
        results.push(result('Not executed: the user stopped this turn.', true));
        continue;
      }
      if (needsApproval && !(await hooks.approve(call.id))) {
        hooks.onToolDone(call.id, 'declined', 'denied');
        results.push(result('The user declined this action.', true));
        continue;
      }
      try {
        const out = await callTool(call.name, call.input);
        const text = resultText(out);
        hooks.onToolDone(call.id, text, out.isError ? 'error' : 'done');
        results.push(result(text, !!out.isError));
      } catch (err) {
        const text = err instanceof Error ? err.message : String(err);
        hooks.onToolDone(call.id, text, 'error');
        results.push(result(text, true));
      }
    }
    history.push({ role: 'assistant', content: message.content }, { role: 'user', content: results });
  }
  return 'aborted';
}
