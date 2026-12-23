// Server Node biasa (hosting non-Cloudflare): pembungkus HTTP untuk logika bot.
// Endpoint:
//   POST /webhook (atau POST /) -> update Telegram (validasi secret opsional)
//   GET  / atau /status         -> halaman status + auto setWebhook (claim-if-empty)
//   GET  /healthz               -> health check
// Self-heal webhook tiap 10 menit (interval, menggantikan cron Cloudflare).

import http from 'node:http';
import { handleUpdate, ensureWebhook, tgToken } from './bot.js';

function env() {
  return {
    BOT_TOKEN: process.env.BOT_TOKEN,
    ADMIN_ID: process.env.ADMIN_ID,
    WORKER_URL: process.env.PUB_URL || process.env.WORKER_URL || '',
    WEBHOOK_SECRET: process.env.WEBHOOK_SECRET,
  };
}

// Host publik terakhir yang terlihat (untuk self-heal interval tanpa konteks request).
let lastKnownHost = '';

function tokenSet() {
  try { tgToken(env()); return true; } catch { return false; }
}

function json(res, body, status = 200) {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(body));
}

async function statusPage(req, res) {
  const e = env();
  const configured = {
    botToken: tokenSet(),
    adminId: Boolean(e.ADMIN_ID),
    pubUrl: Boolean(e.WORKER_URL) || Boolean(lastKnownHost),
  };
  let hook = null;
  if (configured.botToken && configured.pubUrl) {
    try { hook = await ensureWebhook(e, { claimIfEmpty: true }); } catch (err) { hook = { error: err.message }; }
  }
  const pub = e.WORKER_URL || (lastKnownHost ? `https://${lastKnownHost}` : '(belum diketahui)');
  const html = `<!doctype html><html><head><meta charset="utf-8"><title>SNIFF CONFIG Bot</title>
<style>body{background:#050d13;color:#7fdcff;font-family:monospace;max-width:640px;margin:40px auto;padding:0 16px}
b{color:#fff}pre{background:#0a1620;border:1px solid #12414f;padding:12px;border-radius:8px;white-space:pre-wrap}</style></head><body>
<h1>&#128274; SNIFF CONFIG &mdash; Bot Server</h1>
<p>Webhook Telegram aktif. Kirim file config (.hc .ehi .dark .ziv .nm .hat .tls .v2box .slip .bpf atau JSON/link) ke bot &mdash; hasil sniff otomatis dibalas.</p>
<pre>token: ${configured.botToken ? 'SET' : 'BELUM DISET (env BOT_TOKEN)'}
admin: ${configured.adminId ? e.ADMIN_ID : 'BELUM DISET (env ADMIN_ID)'}
pubUrl: ${pub}

webhook: ${hook ? JSON.stringify(hook, null, 1) : '(belum dicek)'}</pre>
<p>&#10024; Ris-Project &bull; Sniff Config Premium</p></body></html>`;
  res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
  res.end(html);
}

const server = http.createServer(async (req, res) => {
  const fwdHost = req.headers['x-forwarded-host'] || req.headers.host || '';
  if (fwdHost && !/^(localhost|127\.|0\.0\.0\.0)/.test(String(fwdHost))) lastKnownHost = String(fwdHost);
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const path = url.pathname;
  try {
    if (req.method === 'POST' && (path === '/webhook' || path === '/')) {
      const e = env();
      if (e.WEBHOOK_SECRET) {
        const got = req.headers['x-telegram-bot-api-secret-token'];
        if (got !== e.WEBHOOK_SECRET) return json(res, { ok: false, error: 'bad secret' }, 401);
      }
      let body = '';
      for await (const chunk of req) body += chunk;
      let update;
      try { update = JSON.parse(body); } catch (_e) { return json(res, { ok: false, error: 'bad json' }, 400); }
      // Anti diam: error fatal tidak boleh ditelan senyap — catat + lapor admin.
      handleUpdate(e, update).catch((err) => {
        console.error('handleUpdate fatal:', err && (err.stack || err.message || err));
        import('./bot.js').then((m) => m.notifyAdmin(e, `⚠️ Update gagal diproses: ${err && err.message}`).catch(() => {}));
      });
      return json(res, { ok: true });
    }
    if (req.method === 'GET' && (path === '/' || path === '/status')) return await statusPage(req, res);
    if (req.method === 'GET' && path === '/healthz') return json(res, { ok: true });
    return json(res, { ok: false, error: 'not found' }, 404);
  } catch (err) {
    console.error('server error:', err && (err.stack || err.message || err));
    try { json(res, { ok: false, error: 'internal' }, 500); } catch (_e) { /* sudah terkirim */ }
  }
});

server.listen(Number(process.env.PORT || 3000), '0.0.0.0', () => {
  console.log(`SNIFF CONFIG bot listening on 0.0.0.0:${process.env.PORT || 3000}`);
});

// Self-heal webhook tiap 10 menit: claim webhook kosong + pasang ulang saat bermasalah.
setInterval(() => {
  const e = env();
  if (!e.WORKER_URL && lastKnownHost) e.WORKER_URL = `https://${lastKnownHost}`;
  ensureWebhook(e, { claimIfEmpty: true, selfHeal: true }).catch(() => {});
}, 10 * 60 * 1000).unref();
