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

async function rpc<T>(
  method: string,
  params: Record<string, unknown>,
  name?: string,
  signal?: AbortSignal,
): Promise<T> {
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
    signal,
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

export const callTool = (name: string, args: unknown, signal?: AbortSignal) =>
  rpc<McpCallResult>('tools/call', { name, arguments: args ?? {} }, name, signal);

/** Text of a tool result as the model should see it. */
export function resultText(result: McpCallResult): string {
  if (result.structuredContent !== undefined) return JSON.stringify(result.structuredContent);
  return (result.content ?? [])
    .map((c) => c.text ?? '')
    .filter(Boolean)
    .join('\n');
}

export interface McpClient {
  id: string;
  clientId: string;
  clientName: string;
  scope: string;
  /** Unix seconds. */
  createdAt: number;
  lastUsed?: number | null;
}

async function controller(path: string, method = 'GET'): Promise<Response> {
  const secret = getSecret();
  const res = await fetch(`${getApiUrl()}${path}`, {
    method,
    headers: secret ? { Authorization: `Bearer ${secret}` } : {},
  });
  if (!res.ok && res.status !== 404) throw new McpError(`HTTP ${res.status}`, res.status);
  return res;
}

/** Authorized agents, or `null` when MCP is off on this core. */
export async function listClients(): Promise<McpClient[] | null> {
  const res = await controller('/mcp/clients');
  if (res.status === 404) return null;
  return ((await res.json()) as { clients: McpClient[] }).clients;
}

export async function revokeClient(id: string): Promise<void> {
  await controller(`/mcp/clients/${encodeURIComponent(id)}`, 'DELETE');
}

/** URL for agents on the core's machine; OAuth only answers loopback hosts. */
export function agentEndpoint(): string {
  let url: URL;
  try {
    url = new URL(getApiUrl());
  } catch {
    return 'http://127.0.0.1:9090/mcp';
  }
  // Agents run on the core's machine and reach the plain-HTTP controller.
  if (!['localhost', '127.0.0.1', '[::1]'].includes(url.hostname)) {
    url.hostname = '127.0.0.1';
    url.protocol = 'http:';
  }
  return `${url.origin}/mcp`;
}
