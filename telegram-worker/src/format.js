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

export function helpText() {
  return [
    '\ud83d\udd13 <b>SNIFF CONFIG \u2014 Premium Config Sniffer</b>',
    '',
    'Kirim file config (atau tempel link) ke chat ini \u2014 bot otomatis membuka isinya tanpa buka aplikasi tunnel: payload, host, user, password, UUID, masa aktif \u2014 semua tampil lengkap.',
    '',
    '<b>Format didukung:</b> .hc \u2022 .ehi \u2022 .dark \u2022 .ziv \u2022 .nm \u2022 .hat \u2022 .tls \u2022 .v2box \u2022 .slip \u2022 .bpf',
    'Link vmess / vless / trojan / ss / ssr / ssh / hysteria2 / tuic dan config JSON / base64 / teks juga otomatis dibaca.',
    '',
    '\u2139\ufe0f <b>Di grup Telegram:</b> jadikan bot sebagai <b>admin</b> (atau matikan Group Privacy lewat @BotFather) agar semua file yang dikirim anggota lain terbaca otomatis.',
    '',
    '\u2728 Ris-Project \u2022 Sniff Config Premium \u2022 100% offline engine',
  ].join('\n');
}
