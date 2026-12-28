// Format hasil sniff — port dari ShareFormatter (MainActivity.kt) agar gaya
// output bot identik dengan aplikasi + channel sniff_file_hc.

export function sizeLabel(bytes) {
  if (bytes >= 1024 * 1024) {
    return String.format ? String.format('%.1f MB', bytes / (1024 * 1024)) : (bytes / (1024 * 1024)).toFixed(1) + ' MB';
  }
  if (bytes >= 1024) return `${Math.floor((bytes + 512) / 1024)} KB`;
  return `${bytes} B`;
}

export function escapeHtml(s) {
  return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

// Kartu premium ala aplikasi (code block monospace).
export function buildShareText(result) {
  const sb = [];
  const divider = '\u2500'.repeat(38);
  sb.push(`\u250c${divider}`);
  sb.push('\u2502  \ud83d\udd13 SNIFF CONFIG \u2014 HASIL');
  sb.push(`\u251c${divider}`);
  sb.push(`\u2502 File   : ${result.fileName}`);
  sb.push(`\u2502 Ukuran : ${sizeLabel(result.sizeBytes)}`);
  sb.push(`\u2502 Format : ${result.formatName}`);
  if (result.keyInfo) sb.push(`\u2502 Info   : ${result.keyInfo}`);
  const fn = result.formatName || '';
  const ki = result.keyInfo || '';
  if (fn.includes('dibuka paksa') || ki.includes('dibuka paksa')) {
    sb.push('\u2502 Status : TERKUNCI \u2192 DIBUKA PAKSA \u2705');
  }
  const summary = Array.isArray(result.summary) ? result.summary : Object.entries(result.summary || {});
  if (summary.length > 0) {
    sb.push(`\u251c${divider}`);
    for (const [key, value] of summary) {
      const oneLine = String(value).replace(/\n/g, ' \u23ce ').replace(/\r/g, '').slice(0, 600);
      sb.push(`\u2502 ${String(key).padEnd(16).slice(0, 16)}: ${oneLine}`);
    }
  }
  sb.push(`\u2514${divider}`);
  sb.push('\u2728 Ris-Project \u2022 Sniff Config Premium');
  return sb.join('\n');
}

// Pesan HTML Telegram: kartu terpisah dari JSON (JSON panjang jadi file).
export function buildResultMessages(result) {
  const card = `\ud83d\udd13 <b>Hasil sniff</b>\n<pre>${escapeHtml(buildShareText(result))}</pre>`;
  let jsonHtml = null;
  let jsonDoc = null;
  const json = result.prettyJson;
  if (json) {
    if (json.length <= 3400) {
      jsonHtml = `<pre>${escapeHtml(json)}</pre>`;
    } else {
      jsonDoc = json;
    }
  }
  return { cardHtml: card, jsonHtml, jsonDoc };
}

export function buildErrorMessages(result) {
  const lines = [];
  const divider = '\u2500'.repeat(38);
  lines.push(`\u250c${divider}`);
  lines.push('\u2502  \u26a0\ufe0f SNIFF CONFIG \u2014 GAGAL DIBUKA');
  lines.push(`\u251c${divider}`);
  lines.push(`\u2502 File   : ${result.fileName}`);
  lines.push(`\u2502 Ukuran : ${sizeLabel(result.sizeBytes)}`);
  lines.push(`\u2502 Pesan  : ${String(result.message || 'Format tidak dikenali / tidak bisa dibuka').slice(0, 260)}`);
  lines.push(`\u2514${divider}`);
  lines.push('\u2728 Ris-Project \u2022 Sniff Config Premium');
  const card = escapeHtml(lines.join('\n'));
  const parts = [`<pre>${card}</pre>`];
  if (result.rawPreview) {
    parts.push(`<b>Pratinjau HEX (untuk investigasi):</b>\n<pre>${escapeHtml(result.rawPreview.slice(0, 900))}</pre>`);
  }
  return parts.join('\n');
}

function docStem(name) {
  const base = String(name || 'hasil').replace(/\.[^.]+$/, '').replace(/[^\w.-]+/g, '_');
  return base.slice(0, 40) || 'hasil';
}

/**
 * Tombol SALIN AKUN (inline keyboard, tipe copy_text): ketuk → teks akun
 * langsung tersimpan di clipboard, tanpa seleksi manual. Satu tombol per akun
 * (batas teks copy_text Telegram 256 karakter, maks 8 tombol biar ringkas).
 */
function accountButtons(accounts) {
  const rows = [];
  accounts.slice(0, 8).forEach((account, index) => {
    if (account.length > 256) return;
    const firstLine = account.split('\n')[0];
    const scheme = firstLine.includes('://')
      ? firstLine.slice(0, firstLine.indexOf('://')).toUpperCase()
      : 'SSH';
    rows.push([{
      text: `\ud83d\udccb SALIN ${scheme} ${index + 1}`,
      copy_text: { text: account },
    }]);
  });
  return rows.length > 0 ? { inline_keyboard: rows } : null;
}

/**
 * Pesan akun menyatu — SEMUA akun hasil sniff (link vless/vmess/trojan utuh,
 * ssh host:port@user:pass + Bug SNI/Payload/Proxy/NS) dalam satu blok polos,
 * plus tombol SALIN AKUN per akun. Sekali long-press "Copy" di Telegram juga
 * langsung tersalin semua. Terlalu panjang untuk pesan → dikirim sebagai .txt.
 */
export function buildAccountsMessage(result) {
  const accounts = Array.isArray(result.accounts)
    ? result.accounts.filter((a) => typeof a === 'string' && a.trim() !== '')
    : [];
  if (accounts.length === 0) return null;
  const body = accounts.join('\n');
  const buttons = accountButtons(accounts);
  if (body.length <= 3400) {
    const footer = buttons
      ? '<b>Ketuk tombol di bawah untuk menyalin:</b>\n'
      : '<i>Tahan pesan lalu pilih Salin untuk menyalin semua akun.</i>\n';
    const html = `\ud83d\udd17 <b>AKUN SIAP SALIN (${accounts.length})</b>\n` +
      `${footer}<pre>${escapeHtml(body)}</pre>`;
    return { html, docText: null, docName: null, buttons };
  }
  return {
    html: null,
    docText: body,
    docName: `akun-${docStem(result.fileName)}.txt`,
    buttons,
  };
}


export function helpText() {
  return [
    '╭━━━━━━━━━━━━━━━━━━━━━━━━━━━━',
    '┃ 🔓 <b>SNIFF CONFIG — PREMIUM</b>',
    '┃    <b>PREMIUM CONFIG SNIFFER</b>',
    '┣━━━━━━━━━━━━━━━━━━━━━━━━━━━━',
    '┃ Kirim file config atau tempel link ke',
    '┃ bot. Bot otomatis membaca isi konfigurasi',
    '┃ tanpa perlu membuka aplikasi tunnel.',
    '┣━━━━━━━━━━━━━━━━━━━━━━━━━━━━',
    '┃ 📂 <b>INFORMASI YANG DIBACA</b>',
    '┃ • Payload',
    '┃ • Host',
    '┃ • User &amp; Password',
    '┃ • UUID',
    '┃ • Bug',
    '┃ • Akun menyatu siap salin (vmess, ssh, dll)',
    '┣━━━━━━━━━━━━━━━━━━━━━━━━━━━━',
    '┃ 📌 <b>FORMAT FILE DIDUKUNG (28)</b>',
    '┃ .hc .ehi .dark/.dt .ziv .nm .hat .tls',
    '┃ .v2box .ktr .nad .xveon/.xvn .npvs .npvt',
    '┃ .1ftnl .ssc .sip .tnl .v2 .sa/.st .rr',
    '┃ .nx .nv .pkconfig .cld .kozel .lwk',
    '┃ .ct .idl — ketik /format untuk daftar lengkap',
    '┣━━━━━━━━━━━━━━━━━━━━━━━━━━━━',
    '┃ 🔗 <b>LINK / URI YANG DIDUKUNG</b>',
    '┃ VMESS • VLESS • TROJAN • SS • SSR • SSH',
    '┃ HYSTERIA2 • TUIC • zivpn:// • dark://',
    '┃ nad:// • NADIA_SEC_V2: • xveon:// • xvn1:',
    '┃ tls:// • 1ftunnel:// • npvt-ssh:// • nm-*',
    '┃ svpn4: • surya:// • nxvpn:// • nv:// • klmpk://',
    '┃ JSON • BASE64 • TEXT',
    '┣━━━━━━━━━━━━━━━━━━━━━━━━━━━━',
    '┃ 🧩 <b>PERINTAH</b>',
    '┃ /start — panduan • /format — daftar format',
    '┃ /batal — batalkan sesi password',
    '┃ /bc — broadcast grup (khusus admin)',
    '┣━━━━━━━━━━━━━━━━━━━━━━━━━━━━',
    '┃ 👥 <b>SUPPORT GRUP TELEGRAM</b>',
    '┃ Bot bisa digunakan langsung di grup',
    '┃ Telegram masing-masing.',
    '┃ ⚙️ <b>CARA PENGGUNAAN</b>',
    '┃ 1. Tambahkan bot ke grup.',
    '┃ 2. Jadikan bot admin atau nonaktifkan',
    '┃    Group Privacy melalui @BotFather.',
    '┃ 3. Kirim file atau link config.',
    '┃ 4. Bot otomatis membaca konfigurasi.',
    '┣━━━━━━━━━━━━━━━━━━━━━━━━━━━━',
    '┃ 👨‍💻 <b>ADMIN</b>',
    '┃ 📩 Contact: @zenviora_id',
    '┣━━━━━━━━━━━━━━━━━━━━━━━━━━━━',
    '┃ ✨ <b>Ris-Project</b>',
    '┃ 🔓 Sniff Config Premium',
    '┃ ⚡ Praktis • Cepat • Otomatis',
    '╰━━━━━━━━━━━━━━━━━━━━━━━━━━━━',
  ].join('\n');
}

// Balasan singkat untuk pesan yang belum berisi config (anti diam).
export function hintText() {
  return [
    'ⓘ <b>Pesan ini belum berisi config yang bisa dibaca.</b>',
    '',
    'Kirim salah satu:',
    '• File config: .hc .ehi .dark .ziv .nm .hat .tls .v2box .ktr .nad .xveon',
    '  .npvs .npvt .1ftnl .ssc .sip .tnl .v2 .sa .st .rr .nx .nv .pkconfig',
    '  .cld .kozel .lwk .ct .idl (daftar lengkap: /format)',
    '• Link: vmess / vless / trojan / ss / ssr / ssh / zivpn:// / dark://',
    '  nad:// / xveon:// / tls:// / nm-vmess:// dll',
    '• JSON / base64 / teks config',
    '',
    'Ketik /start untuk panduan lengkap.',
  ].join('\n');
}

