import { callTool, resultText, type McpTool } from '../mcp';

export type Provider = 'anthropic' | 'openai';

export interface ProviderConfig {
  apiKey: string;
  model: string;
  /** Empty means the provider's official endpoint. */
  baseUrl: string;
}

export interface ChatConfig {
  provider: Provider;
  anthropic: ProviderConfig;
  openai: ProviderConfig;
}

export const ANTHROPIC_MODELS = [
  { id: 'claude-opus-5-5', label: 'Claude Opus 5.5' },
  { id: 'claude-sonnet-5-5', label: 'Claude Sonnet 5.5' },
  { id: 'claude-haiku-5-5', label: 'Claude Haiku 5.5' },
] as const;

const STORAGE = 'clash-chat-config';

const DEFAULTS: ChatConfig = {
  provider: 'anthropic',
  anthropic: { apiKey: '', model: 'claude-opus-5-5', baseUrl: '' },
  openai: { apiKey: '', model: '', baseUrl: 'https://api.openai.com/v1' },
};

function legacy(): Partial<ChatConfig> {
  const apiKey = localStorage.getItem('clash-anthropic-api-key');
  if (!apiKey) return {};
  const model = localStorage.getItem('clash-chat-model') ?? DEFAULTS.anthropic.model;
  return { anthropic: { apiKey, model, baseUrl: '' } };
}

export function getChatConfig(): ChatConfig {
  try {
    const raw = localStorage.getItem(STORAGE);
    const saved = raw ? (JSON.parse(raw) as Partial<ChatConfig>) : legacy();
    return {
      provider: saved.provider === 'openai' ? 'openai' : 'anthropic',
      anthropic: { ...DEFAULTS.anthropic, ...saved.anthropic },
      openai: { ...DEFAULTS.openai, ...saved.openai },
    };
  } catch {
    return DEFAULTS;
  }
}

// lgtm[js/clear-text-storage-of-sensitive-data]
// Intentional: API keys stay in this browser, like the controller secret.
export const setChatConfig = (config: ChatConfig) => localStorage.setItem(STORAGE, JSON.stringify(config));

/** Whether the active provider has what it needs to send a request. */
export function isReady(config: ChatConfig): boolean {
  const p = config[config.provider];
  // Local OpenAI-compatible servers often need no key.
  return config.provider === 'anthropic' ? !!p.apiKey && !!p.model : !!p.baseUrl && !!p.model;
}

export const SYSTEM = `You are the assistant built into the ClashRS dashboard. ClashRS is a rule-based \
network proxy running on the user's machine, and your tools act on it directly.

Look things up with tools instead of guessing: routing, proxies, connections, logs, failures. \
When something can't be reached, check explain_route, list_connection_failures and recent \
logs before suggesting a fix, and use suggest_rules for rule changes. For a config review use \
audit_config; for privacy or leak questions use check_leaks (probe: true runs live checks). \
Tools that change state \
ask the user for approval first; if the user declines, accept it and offer alternatives.

Answer in the user's language, briefly, with the evidence that supports your answer.`;

export interface ChatHooks {
  onText(delta: string): void;
  onToolStart(id: string, name: string, input: unknown, needsApproval: boolean): void;
  approve(id: string): Promise<boolean>;
  onToolDone(id: string, output: string, state: 'done' | 'error' | 'denied'): void;
}

export type TurnEnd = 'done' | 'refusal' | 'aborted' | 'limit';

/** Model calls per user turn, so a tool loop cannot run forever. */
export const MAX_STEPS = 30;

/** An HTTP error from a model provider, for providers without a typed SDK. */
export class ProviderError extends Error {
  readonly status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

/** Input schema as model APIs accept it. */
export function toolParameters(tool: McpTool): Record<string, unknown> {
  const schema: Record<string, unknown> = { type: 'object', ...tool.inputSchema };
  delete schema.$schema;
  return schema;
}

/** Runs one tool call through approval and MCP; returns what the model sees. */
export async function executeCall(
  tool: McpTool | undefined,
  id: string,
  name: string,
  input: unknown,
  hooks: ChatHooks,
  signal: AbortSignal,
): Promise<{ content: string; isError: boolean }> {
  // A read-only probe with a caller-chosen URL still reaches out, so ask first.
  const customUrl = typeof input === 'object' && input !== null && 'url' in input;
  const needsApproval = tool?.annotations?.readOnlyHint !== true || customUrl;
  hooks.onToolStart(id, name, input, needsApproval);
  if (signal.aborted) {
    hooks.onToolDone(id, 'stopped', 'denied');
    return { content: 'Not executed: the user stopped this turn.', isError: true };
  }
  if (needsApproval && !(await hooks.approve(id))) {
    hooks.onToolDone(id, 'declined', 'denied');
    return { content: 'The user declined this action.', isError: true };
  }
  if (signal.aborted) {
    hooks.onToolDone(id, 'stopped', 'denied');
    return { content: 'Not executed: the user stopped this turn.', isError: true };
  }
  try {
    const out = await callTool(name, input, signal);
    const text = resultText(out);
    hooks.onToolDone(id, text, out.isError ? 'error' : 'done');
    return { content: text, isError: !!out.isError };
  } catch (err) {
    // A stopped call may still have been applied by the core.
    const text = signal.aborted
      ? 'Stopped by the user before the result arrived.'
      : err instanceof Error ? err.message : String(err);
    hooks.onToolDone(id, text, 'error');
    return { content: text, isError: true };
  }
}
