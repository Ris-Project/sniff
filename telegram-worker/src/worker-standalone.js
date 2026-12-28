// Entry standalone untuk deploy TANPA API token (tempel manual di dashboard
// Cloudflare). Membungkus worker.js dengan nilai default ADMIN_ID & WORKER_URL
// sehingga jalur tempel-manual hanya butuh secret BOT_TOKEN.
// Kalau var WORKER_URL/ADMIN_ID ditambahkan di dashboard, nilainya menang.
import worker from './worker.js';

const DEFAULTS = {
  ADMIN_ID: '7545471466',
  WORKER_URL: 'https://sniff.jsiwjsushehsuwhabwhsus.workers.dev',
};

export default {
  async fetch(request, env, ctx) {
    return worker.fetch(request, { ...DEFAULTS, ...env }, ctx);
  },
  async scheduled(event, env, ctx) {
    return worker.scheduled(event, { ...DEFAULTS, ...env }, ctx);
  },
};
