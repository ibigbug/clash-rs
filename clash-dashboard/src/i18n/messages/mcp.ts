import { defineMessages } from '../core';

export const mcp = defineMessages({
  en: {
    disabled: 'MCP is not enabled on this core. It is on by default; remove `mcp: {enable: false}` from the config to let AI agents control it.',
    endpoint: 'Endpoint for AI agents on this machine',
    claudeCode: 'Add to Claude Code',
    hint: 'The agent opens a sign-in page in your browser. Approve it with the controller secret; write and admin access are opt-in there.',
    clients: 'Authorized agents',
    noClients: 'No agent has been authorized yet.',
    authorized: 'authorized {time}',
    lastUsed: 'last used {time}',
    revoke: 'Revoke',
    revokeConfirm: 'Revoke access for {name}? It will have to sign in again.',
    copy: 'Copy',
  },
  'zh-CN': {
    disabled: '当前内核未启用 MCP。MCP 默认开启，去掉配置中的 `mcp: {enable: false}` 即可让 AI 智能体控制它。',
    endpoint: '本机 AI 智能体的接入地址',
    claudeCode: '添加到 Claude Code',
    hint: '智能体会在浏览器里打开授权页，用控制器密钥批准；写入和管理权限需要在那里单独勾选。',
    clients: '已授权的智能体',
    noClients: '还没有授权任何智能体。',
    authorized: '授权于 {time}',
    lastUsed: '最近使用 {time}',
    revoke: '撤销',
    revokeConfirm: '撤销 {name} 的访问权限？它需要重新登录授权。',
    copy: '复制',
  },
});
