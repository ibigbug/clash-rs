import { defineMessages } from '../core';

export const proxyGroups = defineMessages({
  en: {
    loadingProxies: 'Loading proxies…',
    directModeEmpty: 'Direct mode — no proxy groups',
    noGroupsForMode: 'No groups for this mode',
    test: 'Test',
    testing: 'Testing…',
    autoSelectedHint: 'Auto-selected — click to force override',
    testLatencyFor: 'Test latency for {name} — click to retest',
  },
  'zh-CN': {
    loadingProxies: '正在加载代理…',
    directModeEmpty: '直连模式下无代理组',
    noGroupsForMode: '当前模式下无代理组',
    test: '测速',
    testing: '测速中…',
    autoSelectedHint: '自动选择，点击节点可强制指定',
    testLatencyFor: '测试 {name} 的延迟，点击可重新测速',
  },
});
