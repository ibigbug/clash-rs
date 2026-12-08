import { defineMessages } from '../core';

export const dns = defineMessages({
  en: {
    title: 'DNS Lookup',
    hostnamePlaceholder: 'Hostname (e.g. example.com)',
    query: 'Query',
    querying: 'Querying…',
    queryFailed: 'Query failed',
    answer: 'Answer',
    noAnswer: 'No answer records returned.',
    status: 'Status',
    flushDns: 'Flush DNS cache',
    flushFakeIp: 'Flush fake-IP pool',
    flushed: '✓ Flushed',
    fakeIpDisabled: 'Fake-IP mode is not enabled.',
  },
  'zh-CN': {
    title: 'DNS 查询',
    hostnamePlaceholder: '域名（如 example.com）',
    query: '查询',
    querying: '查询中…',
    queryFailed: '查询失败',
    answer: '应答记录',
    noAnswer: '未返回任何应答记录。',
    status: '状态',
    flushDns: '清空 DNS 缓存',
    flushFakeIp: '清空 Fake-IP 池',
    flushed: '✓ 已清空',
    fakeIpDisabled: '未启用 Fake-IP 模式。',
  },
});
