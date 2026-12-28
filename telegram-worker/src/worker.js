// Cloudflare Worker: SNIFF CONFIG Telegram Bot
// URL produksi: https://sniff.jsiwjsushehsuwhabwhsus.workers.dev
//
// Endpoint:
//   POST /webhook  -> update Telegram (divalidasi X-Telegram-Bot-Api-Secret-Token)
//   GET  /         -> halaman status + auto setWebhook (claim-if-empty)
//   GET  /healthz  -> health check
// Scheduled (cron): self-heal webhook claim-if-empty.

import { handleUpdate, ensureWebhook, tgToken, notifyAdmin } from './bot.js';

function json(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8' },
  });
}

async function statusPage(env) {
  const configured = { botToken: false, adminId: false, workerUrl: false };
  try { tgToken(env); configured.botToken = true; } catch (_e) { /* belum diset */ }
  configured.adminId = Boolean(env.ADMIN_ID);
  configured.workerUrl = Boolean(env.WORKER_URL);

  let hook = null;
  if (configured.botToken && configured.workerUrl) {
    try { hook = await ensureWebhook(env, { claimIfEmpty: true }); } catch (e) { hook = { error: e.message }; }
  }

  const html = `<!doctype html><html><head><meta charset="utf-8"><title>SNIFF CONFIG Bot</title>
<style>body{background:#050d13;color:#7fdcff;font-family:monospace;max-width:640px;margin:40px auto;padding:0 16px}
b{color:#fff}pre{background:#0a1620;border:1px solid #12414f;padding:12px;border-radius:8px;white-space:pre-wrap}</style></head><body>
<h1>\ud83d\udd13 SNIFF CONFIG \u2014 Bot Worker</h1>
<p>Webhook Telegram: aktif &amp; siap. Kirim file config ke bot, hasil sniff otomatis dibalas.</p>
<pre>token: ${configured.botToken ? 'SET' : 'BELUM DISET (secret BOT_TOKEN)'}
admin: ${configured.adminId ? configured.adminId : 'BELUM DISET (var ADMIN_ID)'}
url:   ${configured.workerUrl ? configured.workerUrl : 'BELUM DISET (var WORKER_URL)'}

webhook: ${hook ? JSON.stringify(hook, null, 1) : '(belum dicek)'}</pre>
<p>\u2728 Ris-Project \u2022 Sniff Config Premium</p></body></html>`;
  return new Response(html, { headers: { 'Content-Type': 'text/html; charset=utf-8' } });
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname;

    if (request.method === 'POST' && (path === '/webhook' || path === '/')) {
      if (env.WEBHOOK_SECRET) {
        const got = request.headers.get('X-Telegram-Bot-Api-Secret-Token');
        if (got !== env.WEBHOOK_SECRET) return json({ ok: false, error: 'bad secret' }, 401);
      }
      let update;
      try { update = await request.json(); } catch (_e) { return json({ ok: false, error: 'bad json' }, 400); }
      // Anti diam: error fatal tidak boleh ditelan senyap — catat + lapor admin.
      ctx.waitUntil(
        handleUpdate(env, update).catch((e) => {
          console.error('handleUpdate fatal:', e && (e.stack || e.message || e));
          return notifyAdmin(env, `⚠️ Update gagal diproses: ${e && e.message}`).catch(() => {});
        }),
      );
      return json({ ok: true });
    }

    if (request.method === 'GET' && (path === '/' || path === '/status')) return statusPage(env);
    if (request.method === 'GET' && path === '/healthz') return json({ ok: true });

    return json({ ok: false, error: 'not found' }, 404);
  },

  async scheduled(_event, env, ctx) {
    // Self-heal tiap 10 menit: claim webhook kosong + pasang ulang saat
    // webhook bermasalah (error terbaru dengan update menumpuk).
    ctx.waitUntil(
      ensureWebhook(env, { claimIfEmpty: true, selfHeal: true })
        .catch(() => {})
    );
  },
};
