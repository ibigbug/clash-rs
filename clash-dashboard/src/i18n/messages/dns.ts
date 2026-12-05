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
  },
});
