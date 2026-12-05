import { defineMessages } from '../core';

// Strings shared by several pages. Page-specific text belongs in that page's
// own namespace file.
export const common = defineMessages({
  en: {
    clear: 'Clear',
    update: 'Update',
    updating: 'Updating…',
    timeout: 'Timeout',
    total: 'Total',
    upload: 'Upload',
    download: 'Download',
    pause: 'Pause',
    resume: 'Resume',
    all: 'All',
  },
  'zh-CN': {
    clear: '清空',
    update: '更新',
    updating: '更新中…',
    timeout: '超时',
    total: '总计',
    upload: '上传',
    download: '下载',
    pause: '暂停',
    resume: '继续',
    all: '全部',
  },
});
