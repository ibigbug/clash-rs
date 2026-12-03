import { defineMessages } from '../core';

export const logs = defineMessages({
  en: {
    title: 'Logs',
    connected: 'Connected',
    connecting: 'Connecting…',
    disconnected: 'Disconnected',
    levelDebug: 'debug',
    levelInfo: 'info',
    levelWarning: 'warning',
    levelError: 'error',
    waiting: 'Waiting for logs…',
    disconnectedHint: 'Disconnected — check API settings',
  },
  'zh-CN': {
    title: '日志',
    connected: '已连接',
    connecting: '连接中…',
    disconnected: '已断开',
    levelDebug: '调试',
    levelInfo: '信息',
    levelWarning: '警告',
    levelError: '错误',
    waiting: '等待日志…',
    disconnectedHint: '已断开，请检查 API 设置',
  },
});
