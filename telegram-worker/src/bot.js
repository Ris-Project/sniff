// Logika bot Telegram — framework agnostic: dipakai oleh Cloudflare Worker
// (src/worker.js) maupun server Node biasa (hosting live).
// Perilaku: SEMUA file/link config di chat/grup otomatis di-sniff tanpa command.

import { sniff, sniffText } from './engine/index.js';
import { sanitizeText } from './engine/bytes.js';
import { buildResultMessages, buildErrorMessages, helpText, escapeHtml } from './format.js';

const KB = 1024;
const MAX_FILE = 19 * 1024 * KB; // Bot API file download limit 20 MB, sisakan margin
const MAX_MSG = 4000;

const KNOWN_EXT = new Set([
  '.hc', '.ehi', '.dark', '.ziv', '.nm', '.hat', '.tls',
  '.v2box', '.slip', '.bpf', '.txt', '.json', '.conf', '.ini', '.yaml', '.yml',
]);

const LINK_RE = /\b(vmess|vless|trojan|ssr|ss|hysteria2|hysteria|tuic|ssh):\/\//i;

// Rate limit sederhana per chat (per-isolate; cukup untuk anti banjir).
const floodMap = new Map();
function flooded(chatId) {
  const now = Date.now();
  const w = floodMap.get(chatId) || { n: 0, t0: now };
  if (now - w.t0 > 60_000) { w.n = 0; w.t0 = now; }
  w.n += 1;
  floodMap.set(chatId, w);
  return w.n > 12;
}

// ---------------------------------------------------------------------------
// Telegram API helpers
// ---------------------------------------------------------------------------

export function tgToken(env) {
  const t = env.BOT_TOKEN;
  if (!t) throw new Error('BOT_TOKEN belum diset (env/secret).');
  return t;
}

export async function api(env, method, body) {
  const res = await fetch(`https://api.telegram.org/bot${tgToken(env)}/${method}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body || {}),
  });
  const json = await res.json().catch(() => ({}));
  if (!json.ok) {
    const err = new Error(`Telegram ${method} gagal: ${json.description || res.status}`);
    err.telegram = json;
    throw err;
  }
  return json.result;
}

async function sendMessage(env, chatId, html, opts = {}) {
  let text = sanitizeText(html);
  if (text.length > MAX_MSG) {
    text = text.slice(0, MAX_MSG - 1);
    const open = (text.match(/<pre>/g) || []).length;
    const close = (text.match(/<\/pre>/g) || []).length;
    if (open > close) text += '</pre>';
    text += '\u2026';
  }
  const body = {
    chat_id: chatId,
    text,
    parse_mode: 'HTML',
    disable_web_page_preview: true,
    ...opts,
  };
  try {
    return await api(env, 'sendMessage', body);
  } catch (e) {
    // Fallback: kalau HTML ditolak (mis. tag rusak), kirim versi teks polos
    // supaya hasil sniff TETAP sampai ke user.
    const plain = text.replace(/<\/?(b|pre|i|code)>/g, '').slice(0, MAX_MSG);
    return api(env, 'sendMessage', { chat_id: chatId, text: plain, disable_web_page_preview: true, ...opts, parse_mode: undefined });
  }
}

async function sendJsonDocument(env, chatId, fileName, jsonText, replyTo) {
  const form = new FormData();
  form.append('chat_id', String(chatId));
  form.append('caption', sanitizeText(`\ud83d\uddc2\ufe0f JSON lengkap \u2014 ${fileName}`).slice(0, 200));
  if (replyTo) form.append('reply_to_message_id', String(replyTo));
  form.append('document', new Blob([sanitizeText(jsonText)], { type: 'application/json' }), sanitizeText(fileName).replace(/[\r\n]/g, '_'));
  const res = await fetch(`https://api.telegram.org/bot${tgToken(env)}/sendDocument`, { method: 'POST', body: form });
  const json = await res.json().catch(() => ({}));
  if (!json.ok) throw new Error(`sendDocument gagal: ${json.description || res.status}`);
  return json.result;
}

export async function notifyAdmin(env, text) {
  const adminId = env.ADMIN_ID;
  if (!adminId) return;
  try {
    await sendMessage(env, adminId, escapeHtml(text).slice(0, MAX_MSG));
  } catch (_e) {
    // Admin belum pernah /start bot \u2192 Telegram menolak; abaikan.
  }
}

// ---------------------------------------------------------------------------
// Webhook management: "claim-if-empty" supaya instance lain tidak dicuri
// webhook-nya. Deploy workflow memanggil dengan force=true (ambil alih).
// ---------------------------------------------------------------------------

export async function ensureWebhook(env, { claimIfEmpty = false, force = false } = {}) {
  const base = String(env.WORKER_URL || '').replace(/\/+$/, '');
  const expected = `${base}/webhook`;
  const info = await api(env, 'getWebhookInfo', {});
  const status = {
    current: info.url || '',
    expected,
    pending: info.pending_update_count || 0,
    lastError: info.last_error_message || null,
  };
  if (force || (claimIfEmpty && !info.url)) {
    const params = {
      url: expected,
      allowed_updates: ['message'],
      max_connections: 40,
    };
    if (env.WEBHOOK_SECRET) params.secret_token = env.WEBHOOK_SECRET;
    await api(env, 'setWebhook', params);
    status.claimed = true;
  } else {
    status.claimed = false;
  }
  return status;
}

// ---------------------------------------------------------------------------
// Update handling
// ---------------------------------------------------------------------------

export async function handleUpdate(env, update) {
  const msg = update && update.message;
  if (!msg) return;
  if (msg.from && msg.from.is_bot) return; // abaikan bot & pesan sendiri

  try {
    if (msg.text && msg.text.startsWith('/')) return await handleCommand(env, msg);
    if (msg.document) return await handleDocument(env, msg);
    const text = msg.text || msg.caption || '';
    if (text && LINK_RE.test(text)) return await handleText(env, msg, text);
  } catch (e) {
    const detail = `[${(msg.chat && (msg.chat.title || msg.chat.first_name)) || msg.chat?.id}] ${e.message}`;
    try {
      await sendMessage(env, msg.chat.id, `\u26a0\ufe0f Terjadi kesalahan saat memproses. Lapor terkirim ke admin.`);
    } catch (_e2) { /* chat mungkin dibatalkan */ }
    await notifyAdmin(env, `\u26a0\ufe0f Error bot sniff\n${detail.slice(0, 800)}`);
  }
}

function baseName(name) {
  const i = String(name || '').lastIndexOf('.');
  return i > 0 ? String(name).slice(0, i) : String(name || 'hasil');
}

async function handleCommand(env, msg) {
  const cmd = (msg.text || '').split(/[\s@]/)[0].toLowerCase();
  const chatId = msg.chat.id;
  const isPrivate = msg.chat.type === 'private';
  if (cmd === '/start' || cmd === '/help') {
    await sendMessage(env, chatId, helpText());
    return;
  }
  if (cmd === '/id') {
    const who = msg.from ? ` | User ID: <code>${msg.from.id}</code>` : '';
    await sendMessage(env, chatId, `\ud83c\udfae Chat ID: <code>${chatId}</code>${who}`);
    return;
  }
  if (cmd === '/hook') {
    if (String(msg.from?.id) !== String(env.ADMIN_ID)) {
      if (isPrivate) await sendMessage(env, chatId, '\u26d4 Khusus admin.');
      return;
    }
    const info = await api(env, 'getWebhookInfo', {});
    await sendMessage(env, chatId, `<b>Webhook info:</b>\n<pre>${escapeHtml(JSON.stringify(info, null, 2))}</pre>`);
    return;
  }
  // Command tak dikenal: di privat jawab bantuan, di grup diam.
  if (isPrivate) await sendMessage(env, chatId, helpText());
}

async function handleText(env, msg, text) {
  const chatId = msg.chat.id;
  if (flooded(chatId)) return;
  const result = await sniffText(text, 'links.txt');
  await replyResult(env, msg, result);
}

async function handleDocument(env, msg) {
  const doc = msg.document;
  const chatId = msg.chat.id;
  const isPrivate = msg.chat.type === 'private';
  const fileName = doc.file_name || 'config';
  const lower = fileName.toLowerCase();
  const dot = lower.lastIndexOf('.');
  const ext = dot >= 0 ? lower.slice(dot) : '';
  const known = KNOWN_EXT.has(ext);

  if ((doc.file_size || 0) > MAX_FILE) {
    await sendMessage(env, chatId, `\ud83d\udcd6 File terlalu besar (${Math.round((doc.file_size || 0) / KB)} KB). Batas 20 MB.`);
    return;
  }
  if (flooded(chatId)) return;

  const file = await api(env, 'getFile', { file_id: doc.file_id });
  if (!file.file_path) throw new Error('getFile tidak mengembalikan file_path');
  const dl = await fetch(`https://api.telegram.org/file/bot${tgToken(env)}/${file.file_path}`);
  if (!dl.ok) throw new Error(`Unduhan file gagal: HTTP ${dl.status}`);
  const bytes = new Uint8Array(await dl.arrayBuffer());

  const result = await sniff(bytes, fileName);

  if (!result.ok && !known && !isPrivate) return; // grup + file acak tak dikenal \u2192 diam
  await replyResult(env, msg, result, true);
}

async function replyResult(env, msg, result, isErrorCard = false) {
  const chatId = msg.chat.id;
  const replyTo = msg.message_id;
  if (result.ok) {
    const { cardHtml, jsonHtml, jsonDoc } = buildResultMessages(result);
    await sendMessage(env, chatId, cardHtml, { reply_to_message_id: replyTo });
    if (jsonHtml) {
      await sendMessage(env, chatId, jsonHtml);
    } else if (jsonDoc) {
      await sendJsonDocument(env, chatId, `hasil-${baseName(result.fileName)}.json`, jsonDoc, replyTo);
    }
  } else {
    const html = buildErrorMessages(result);
    await sendMessage(env, chatId, html, { reply_to_message_id: replyTo });
  }
}
