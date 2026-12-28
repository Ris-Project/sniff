// Logika bot Telegram — framework agnostic: dipakai oleh Cloudflare Worker
// (src/worker.js) maupun server Node biasa (hosting live).
// Perilaku: SEMUA file/link config di chat/grup otomatis di-sniff tanpa command.
//
// Mode ANTI DIAM / PAST RESPON:
//  - Semua panggilan Telegram API di-retry otomatis (backoff + patuh retry_after
//    saat 429 flood / 5xx / gangguan jaringan) → balasan tidak hilang diam-diam.
//  - Balasan gagal karena pesan yang dibalas sudah dihapus → dikirim ulang
//    tanpa reply.
//  - HTML ditolak Telegram → otomatis fallback ke teks polos.
//  - Command tak dikenal, teks biasa, dan file acak tetap dibalas (tidak senyap).
//  - Saat kena limit anti-spam, user diberi tahu alasannya (bukan didiamkan).
//  - Webhook di-self-heal oleh cron worker (termasuk saat error berulang).

import { sniff, sniffText } from './engine/index.js';
import { sanitizeText } from './engine/bytes.js';
import { findLinks } from './engine/sharelink.js';
import { appForExt, formatListText } from './engine/formats.js';
import {
  buildResultMessages,
  buildErrorMessages,
  buildAccountsMessage,
  helpText,
  hintText,
  escapeHtml,
} from './format.js';

const KB = 1024;
const MAX_FILE = 19 * 1024 * KB; // Bot API file download limit 20 MB, sisakan margin
const MAX_MSG = 4000;

const PLAIN_EXT = new Set(['.txt', '.json', '.conf', '.ini', '.yaml', '.yml', '.log']);

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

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

// Jangan diam saat kena limit: kasih tahu user alasannya (maks 1x / 30 detik / chat).
const noticeMap = new Map();
function floodNotice(env, chatId) {
  const now = Date.now();
  if (now - (noticeMap.get(chatId) || 0) < 30_000) return;
  noticeMap.set(chatId, now);
  sendMessage(
    env,
    chatId,
    '⏳ <b>Anti-spam aktif:</b> lebih dari 12 config dalam 1 menit. Tunggu beberapa detik lalu kirim lagi — pesan Anda tidak hilang.',
  ).catch(() => {});
}

// Identitas bot di-cache per-isolate (deteksi mention/reply di grup).
let meCache = null;
export async function botMe(env) {
  if (meCache) return meCache;
  meCache = await api(env, 'getMe', {});
  return meCache;
}

// ---------------------------------------------------------------------------
// Telegram API helpers
// ---------------------------------------------------------------------------

export function tgToken(env) {
  const t = env.BOT_TOKEN;
  if (!t) throw new Error('BOT_TOKEN belum diset (env/secret).');
  return t;
}

export async function api(env, method, body, attempt = 0) {
  let res;
  try {
    res = await fetch(`https://api.telegram.org/bot${tgToken(env)}/${method}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body || {}),
    });
  } catch (e) {
    // Jaringan berantakan → coba lagi, jangan biarkan balasan hilang.
    if (attempt < 2) {
      await sleep(500 * (attempt + 1));
      return api(env, method, body, attempt + 1);
    }
    throw e;
  }
  const json = await res.json().catch(() => ({}));
  if (!json.ok) {
    const ra = json.parameters && Number(json.parameters.retry_after) > 0
      ? Number(json.parameters.retry_after)
      : 0;
    const retriable = res.status === 429 || json.error_code === 429 || res.status >= 500;
    if (retriable && attempt < 3) {
      // Patuh retry_after dari Telegram (429), sisanya backoff pendek.
      await sleep(Math.min(ra ? ra * 1000 + 250 : 400 * (attempt + 1), 10_000));
      return api(env, method, body, attempt + 1);
    }
    const err = new Error(`Telegram ${method} gagal: ${json.description || res.status}`);
    err.telegram = json;
    err.status = res.status;
    throw err;
  }
  return json.result;
}

async function sendMessage(env, chatId, html, opts = {}, attempt = 0) {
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
    const desc = String((e.telegram && e.telegram.description) || e.message || '');
    // Pesan yang dibalas sudah dihapus → kirim ulang tanpa reply.
    if (attempt < 2 && opts.reply_to_message_id && /not found/i.test(desc)) {
      const rest = { ...opts };
      delete rest.reply_to_message_id;
      return sendMessage(env, chatId, html, rest, attempt + 1);
    }
    // Keyboard inline ditolak (klien lama / tombol copy_text tak didukung) →
    // kirim ulang tanpa tombol; blok <pre> tetap bisa disalin long-press.
    if (attempt < 2 && opts.reply_markup && /button|keyboard|copy|query/i.test(desc)) {
      const rest = { ...opts };
      delete rest.reply_markup;
      return sendMessage(env, chatId, html, rest, attempt + 1);
    }
    // Fallback: kalau HTML ditolak (mis. tag rusak), kirim versi teks polos
    // supaya hasil sniff TETAP sampai ke user.
    if (attempt < 2 && /parse|entity|unsupported|tag/i.test(desc)) {
      const plain = text.replace(/<\/?(b|pre|i|code)>/g, '').slice(0, MAX_MSG);
      return sendMessage(env, chatId, plain, { ...opts, parse_mode: undefined }, attempt + 1);
    }
    throw e;
  }
}

async function downloadFile(env, filePath, attempt = 0) {
  try {
    const dl = await fetch(`https://api.telegram.org/file/bot${tgToken(env)}/${filePath}`);
    if (!dl.ok) throw new Error(`Unduhan file gagal: HTTP ${dl.status}`);
    return new Uint8Array(await dl.arrayBuffer());
  } catch (e) {
    if (attempt < 1) {
      await sleep(600);
      return downloadFile(env, filePath, attempt + 1);
    }
    throw e;
  }
}

async function sendTextDocument(env, chatId, fileName, text, replyTo, caption, mime) {
  const form = new FormData();
  form.append('chat_id', String(chatId));
  form.append('caption', sanitizeText(caption).slice(0, 200));
  if (replyTo) form.append('reply_to_message_id', String(replyTo));
  form.append('document', new Blob([sanitizeText(text)], { type: mime }), sanitizeText(fileName).replace(/[\r\n]/g, '_'));
  const res = await fetch(`https://api.telegram.org/bot${tgToken(env)}/sendDocument`, { method: 'POST', body: form });
  const json = await res.json().catch(() => ({}));
  if (!json.ok) throw new Error(`sendDocument gagal: ${json.description || res.status}`);
  return json.result;
}

async function sendJsonDocument(env, chatId, fileName, jsonText, replyTo) {
  return sendTextDocument(
    env,
    chatId,
    fileName,
    jsonText,
    replyTo,
    `\ud83d\uddc2\ufe0f JSON lengkap \u2014 ${fileName}`,
    'application/json',
  );
}

async function sendAccountsDocument(env, chatId, fileName, text, replyTo) {
  return sendTextDocument(
    env,
    chatId,
    fileName,
    text,
    replyTo,
    `\ud83d\udd17 Akun lengkap \u2014 ${fileName}`,
    'text/plain',
  );
}

export async function notifyAdmin(env, text) {
  const adminId = env.ADMIN_ID;
  if (!adminId) return;
  try {
    await sendMessage(env, adminId, escapeHtml(text).slice(0, MAX_MSG));
  } catch (_e) {
    // Admin belum pernah /start bot → Telegram menolak; abaikan.
  }
}

// ---------------------------------------------------------------------------
// Webhook management: "claim-if-empty" supaya instance lain tidak dicuri
// webhook-nya. Deploy workflow memanggil dengan force=true (ambil alih).
// ---------------------------------------------------------------------------

export async function ensureWebhook(env, { claimIfEmpty = false, force = false, selfHeal = false } = {}) {
  const base = String(env.WORKER_URL || '').replace(/\/+$/, '');
  const expected = `${base}/webhook`;
  const info = await api(env, 'getWebhookInfo', {});
  const status = {
    current: info.url || '',
    expected,
    pending: info.pending_update_count || 0,
    lastError: info.last_error_message || null,
  };
  let install = force || (claimIfEmpty && !info.url);
  if (!install && selfHeal && info.url === expected) {
    // Webhook terpasang tapi sehat lagi sakit: error terbaru + update menumpuk
    // → pasang ulang supaya pesan yang tertahan tersalurkan lagi (anti diam).
    const lastErrAt = info.last_error_date ? info.last_error_date * 1000 : 0;
    if (lastErrAt && Date.now() - lastErrAt < 15 * 60_000 && (info.pending_update_count || 0) > 0) {
      install = true;
    }
  }
  if (install) {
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
// Penyimpanan sederhana: KV Cloudflare (binding STORE) bila tersedia, kalau
// tidak fallback ke Map per-isolate (fungsional, tapi hilang saat isolate
// di-recycle). Dipakai untuk sesi password & daftar grup broadcast.
// ---------------------------------------------------------------------------

const memSessions = new Map();
const memGroups = new Map();

function kv(env) {
  return env.STORE || null;
}

export async function getSession(env, chatId) {
  const s = kv(env);
  if (s) {
    try {
      const raw = await s.get(`session:${chatId}`);
      return raw ? JSON.parse(raw) : null;
    } catch {
      return null;
    }
  }
  return memSessions.get(chatId) || null;
}

export async function setSession(env, chatId, value) {
  const s = kv(env);
  if (s) {
    try {
      if (value === null) await s.delete(`session:${chatId}`);
      else await s.put(`session:${chatId}`, JSON.stringify(value));
      return;
    } catch {
      // KV bermasalah → lanjut ke fallback memori
    }
  }
  if (value === null) memSessions.delete(chatId);
  else memSessions.set(chatId, value);
}

export async function registerGroup(env, chatId, title) {
  const s = kv(env);
  if (s) {
    try {
      await s.put(`group:${chatId}`, String(title || 'grup').slice(0, 120));
      return;
    } catch {
      // fallback memori
    }
  }
  memGroups.set(chatId, String(title || 'grup').slice(0, 120));
}

export async function listGroups(env) {
  const s = kv(env);
  if (s) {
    try {
      const out = [];
      let cursor;
      do {
        const page = await s.list({ prefix: 'group:', cursor });
        for (const key of page.keys) out.push(key.name.slice('group:'.length));
        cursor = page.list_complete ? undefined : page.cursor;
      } while (cursor);
      return out;
    } catch {
      return [...memGroups.keys()];
    }
  }
  return [...memGroups.keys()];
}

// ---------------------------------------------------------------------------
// Update handling
// ---------------------------------------------------------------------------

export async function handleUpdate(env, update) {
  const msg = update && update.message;
  if (!msg) return;
  if (msg.from && msg.from.is_bot) return; // abaikan bot & pesan sendiri

  // Catat grup untuk /bc (broadcast admin). Fire & forget.
  if (msg.chat && (msg.chat.type === 'group' || msg.chat.type === 'supergroup')) {
    registerGroup(env, msg.chat.id, msg.chat.title).catch(() => {});
  }

  try {
    if (msg.text && msg.text.startsWith('/')) return await handleCommand(env, msg);
    if (msg.document) return await handleDocument(env, msg);
    const text = msg.text || msg.caption || '';
    if (text && !text.startsWith('/')) {
      const session = await getSession(env, msg.chat.id);
      if (session && session.stage === 'password') {
        return await handlePasswordInput(env, msg, text.trim());
      }
    }
    if (text && findLinks(text).length > 0) return await handleText(env, msg, text);
    if (text) return await handlePlain(env, msg, text);
  } catch (e) {
    const detail = `[${(msg.chat && (msg.chat.title || msg.chat.first_name)) || msg.chat?.id}] ${e.message}`;
    try {
      await sendMessage(env, msg.chat.id, '⚠️ Terjadi kesalahan saat memproses. Sudah dilaporkan ke admin — silakan kirim ulang.');
    } catch (_e2) { /* chat mungkin dibatalkan */ }
    await notifyAdmin(env, `⚠️ Error bot sniff\n${detail.slice(0, 800)}`);
  }
}

function baseName(name) {
  const i = String(name || '').lastIndexOf('.');
  return i > 0 ? String(name).slice(0, i) : String(name || 'hasil');
}

async function handleCommand(env, msg) {
  const token = (msg.text || '').trim().split(/\s+/)[0].toLowerCase();
  const at = token.indexOf('@');
  const cmd = at === -1 ? token : token.slice(0, at);
  const chatId = msg.chat.id;
  const isPrivate = msg.chat.type === 'private';

  // /command@BotLain di grup bukan untuk bot ini → abaikan.
  if (at !== -1) {
    let uname = null;
    try { uname = (await botMe(env)).username; } catch (_e) { /* getMe gagal → anggap untuk bot ini */ }
    if (uname && token.slice(at + 1) !== String(uname).toLowerCase()) return;
  }

  if (cmd === '/start' || cmd === '/help') {
    await sendMessage(env, chatId, helpText());
    return;
  }
  if (cmd === '/format') {
    await sendMessage(env, chatId, formatListText());
    return;
  }
  if (cmd === '/batal') {
    const session = await getSession(env, chatId);
    if (session && session.stage === 'password') {
      await setSession(env, chatId, null);
      await sendMessage(env, chatId, '✅ Sesi input password <b>dibatalkan</b>. Kirim file config lain kapan saja.');
    } else {
      await sendMessage(env, chatId, 'ⓘ Tidak ada sesi aktif. Kirim file config untuk mulai.');
    }
    return;
  }
  if (cmd === '/bc') {
    if (String(msg.from?.id) !== String(env.ADMIN_ID)) {
      if (isPrivate) await sendMessage(env, chatId, '\u26d4 Khusus admin.');
      return;
    }
    const text = (msg.text || '').split(/\s+/).slice(1).join(' ').trim();
    if (!text) {
      await sendMessage(env, chatId, 'Pemakaian: <code>/bc pengumuman-untuk-grup</code>');
      return;
    }
    const chats = await listGroups(env);
    if (chats.length === 0) {
      await sendMessage(env, chatId, 'ⓘ Belum ada grup tersimpan. Tambahkan bot ke grup lalu kirim pesan apa pun di grup itu.');
      return;
    }
    let ok = 0;
    let fail = 0;
    for (const target of chats) {
      try {
        await sendMessage(env, target, `📢 <b>PENGUMUMAN</b>\n\n${escapeHtml(text)}`);
        ok += 1;
      } catch {
        fail += 1;
      }
    }
    await sendMessage(env, chatId, `Broadcast selesai: ${ok} terkirim, ${fail} gagal dari ${chats.length} grup.`);
    return;
  }
  if (cmd === '/ping') {
    await sendMessage(env, chatId, '🏓 <b>Pong!</b> Bot online &amp; responsif.\nKirim file config atau link untuk di-sniff.');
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
  // Command tak dikenal → tetap dibalas singkat (anti diam).
  await sendMessage(env, chatId, `❓ Perintah <b>${escapeHtml(token)}</b> tidak dikenali.\nKetik /start untuk panduan lengkap.`);
}

async function handleText(env, msg, text) {
  const chatId = msg.chat.id;
  if (flooded(chatId)) {
    floodNotice(env, chatId);
    return;
  }
  const result = await sniffText(text, 'links.txt');
  await replyResult(env, msg, result);
}

// Teks biasa tanpa link config → di privat selalu dibalas panduan singkat.
// Di grup hanya jika bot di-mention @username atau pesan itu reply ke bot
// (percakapan grup biasa tidak dibalas supaya bot tidak jadi spammer).
async function handlePlain(env, msg, text) {
  const chatId = msg.chat.id;
  const isPrivate = msg.chat.type === 'private';
  if (!isPrivate) {
    let me = null;
    try { me = await botMe(env); } catch (_e) { /* identitas tidak diketahui → diam */ }
    const uname = me && me.username ? String(me.username).toLowerCase() : null;
    const mentioned = Boolean(uname && text.toLowerCase().includes('@' + uname));
    const replyingToUs = Boolean(
      me && msg.reply_to_message && msg.reply_to_message.from &&
      msg.reply_to_message.from.id === me.id,
    );
    if (!mentioned && !replyingToUs) return;
  }
  await sendMessage(env, chatId, hintText());
}

async function handleDocument(env, msg) {
  const doc = msg.document;
  const chatId = msg.chat.id;
  const isPrivate = msg.chat.type === 'private';
  const fileName = doc.file_name || 'config';
  const ext = resolveExt(fileName);
  const known = appForExt(ext) !== null || PLAIN_EXT.has(`.${ext}`);

  if ((doc.file_size || 0) > MAX_FILE) {
    await sendMessage(env, chatId, `\ud83d\udcd6 File terlalu besar (${Math.round((doc.file_size || 0) / KB)} KB). Batas 20 MB.`);
    return;
  }
  if (flooded(chatId)) {
    floodNotice(env, chatId);
    return;
  }

  const file = await api(env, 'getFile', { file_id: doc.file_id });
  if (!file.file_path) throw new Error('getFile tidak mengembalikan file_path');
  const bytes = await downloadFile(env, file.file_path);

  const result = await sniff(bytes, fileName);

  // File diproteksi password user (mis. export V2Box) → mulai sesi input
  // password, hanya di chat pribadi supaya password tidak bocor di grup.
  if (!result.ok && result.message && /password/i.test(result.message) && isPrivate) {
    await setSession(env, chatId, { fileId: doc.file_id, fileName, stage: 'password', attempts: 0 });
    await sendMessage(
      env,
      chatId,
      '🔐 <b>File ini diproteksi password.</b>\n\n' +
      'Kirim password-nya di chat ini, atau ketik /batal untuk membatalkan.',
      { reply_to_message_id: msg.message_id },
    );
    return;
  }

  if (!result.ok && !known && !isPrivate) {
    // Anti diam di grup: file acak tetap dibalas singkat, bukan didiamkan.
    await sendMessage(
      env,
      chatId,
      `📄 <b>${escapeHtml(fileName)}</b> bukan format config yang dikenali.\n` +
      'Kirim file config yang didukung (ketik /format) atau link config.',
      { reply_to_message_id: msg.message_id },
    );
    return;
  }
  // Privat + file tak dikenal → kartu error lengkap + pratinjau HEX untuk investigasi.
  await replyResult(env, msg, result, true);
}

/** config.ktr.txt → "ktr" (ekstensi ganda di atas .txt tetap dikenali). */
function resolveExt(fileName) {
  const lower = String(fileName || '').toLowerCase();
  const dot = lower.lastIndexOf('.');
  const ext = dot >= 0 ? lower.slice(dot + 1) : '';
  if (ext === 'txt' && dot > 0) {
    const dot2 = lower.lastIndexOf('.', dot - 1);
    const inner = dot2 >= 0 ? lower.slice(dot2 + 1, dot) : '';
    if (appForExt(inner)) return inner;
  }
  return ext;
}

/** Input password dari sesi: coba buka ulang file dengan password user. */
async function handlePasswordInput(env, msg, password) {
  const chatId = msg.chat.id;
  const session = await getSession(env, chatId);
  if (!session || session.stage !== 'password') return;
  const attempts = (session.attempts || 0) + 1;
  let result = null;
  try {
    const file = await api(env, 'getFile', { file_id: session.fileId });
    const bytes = await downloadFile(env, file.file_path);
    result = await sniff(bytes, session.fileName, { password });
  } catch (e) {
    result = { ok: false, message: e.message, fileName: session.fileName };
  }
  if (result && result.ok) {
    await setSession(env, chatId, null);
    await replyResult(env, msg, result);
    return;
  }
  if (attempts >= 5) {
    await setSession(env, chatId, null);
    await sendMessage(env, chatId, '❌ Sudah 5 kali gagal. Sesi dibatalkan — kirim ulang file untuk mulai lagi.');
    return;
  }
  session.attempts = attempts;
  await setSession(env, chatId, session);
  await sendMessage(env, chatId, `❌ Password salah atau belum cocok (${attempts}/5). Coba lagi, atau /batal untuk membatalkan.`);
}

async function replyResult(env, msg, result, isErrorCard = false) {
  const chatId = msg.chat.id;
  const replyTo = msg.message_id;
  if (result.ok) {
    const { cardHtml, jsonHtml, jsonDoc } = buildResultMessages(result);
    await sendMessage(env, chatId, cardHtml, { reply_to_message_id: replyTo });
    // Akun menyatu: semua akun (link utuh, ssh host:port@user:pass + detail)
    // dalam SATU pesan polos + tombol SALIN AKUN (copy_text) per akun.
    // Terlalu panjang → dikirim sebagai .txt.
    const accounts = buildAccountsMessage(result);
    if (accounts && accounts.html) {
      const opts = {};
      if (accounts.buttons) opts.reply_markup = accounts.buttons;
      await sendMessage(env, chatId, accounts.html, opts);
    } else if (accounts && accounts.docText) {
      await sendAccountsDocument(env, chatId, accounts.docName, accounts.docText, replyTo);
    }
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
