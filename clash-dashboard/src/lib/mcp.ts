import { getApiUrl, getSecret } from './settings';

const PROTOCOL_VERSION = '2026-07-28';

export interface McpTool {
  name: string;
  description?: string;
  inputSchema: Record<string, unknown>;
  annotations?: { readOnlyHint?: boolean; destructiveHint?: boolean };
}

export interface McpCallResult {
  content?: Array<{ type: string; text?: string }>;
  structuredContent?: unknown;
  isError?: boolean;
}

export class McpError extends Error {
  readonly status?: number;
  constructor(message: string, status?: number) {
    super(message);
    this.status = status;
  }
}

let nextId = 1;

async function rpc<T>(method: string, params: Record<string, unknown>, name?: string): Promise<T> {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    Accept: 'application/json, text/event-stream',
    'MCP-Protocol-Version': PROTOCOL_VERSION,
    'Mcp-Method': method,
  };
  if (name) headers['Mcp-Name'] = name;
  const secret = getSecret();
  if (secret) headers.Authorization = `Bearer ${secret}`;

  const res = await fetch(`${getApiUrl()}/mcp`, {
    method: 'POST',
    headers,
    body: JSON.stringify({
      jsonrpc: '2.0',
      id: nextId++,
      method,
      params: {
        ...params,
        _meta: {
          'io.modelcontextprotocol/protocolVersion': PROTOCOL_VERSION,
          'io.modelcontextprotocol/clientInfo': { name: 'clash-dashboard', version: '1' },
          'io.modelcontextprotocol/clientCapabilities': {},
        },
      },
    }),
  });
  if (!res.ok) throw new McpError(`HTTP ${res.status}`, res.status);
  const body = await res.json();
  if (body.error) throw new McpError(body.error.message ?? 'MCP error');
  return body.result as T;
}

export const listTools = async () => (await rpc<{ tools: McpTool[] }>('tools/list', {})).tools;

export const callTool = (name: string, args: unknown) =>
  rpc<McpCallResult>('tools/call', { name, arguments: args ?? {} }, name);

/** Text of a tool result as the model should see it. */
export function resultText(result: McpCallResult): string {
  if (result.structuredContent !== undefined) return JSON.stringify(result.structuredContent);
  return (result.content ?? [])
    .map((c) => c.text ?? '')
    .filter(Boolean)
    .join('\n');
}
