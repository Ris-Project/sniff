/**
 * Port of SniffEngine.kt — dispatches a sniffed file to the right decryptor.
 * The extension selects the order; unknown extensions simply try every
 * sniffer until one succeeds. When every decryptor fails, a last-resort
 * plain-text/base64 pass runs so unencrypted configs are still displayed.
 *
 * Two extra safeguards from the Kotlin engine:
 *  1. Files re-saved through a text channel (Latin-1 bytes written as UTF-8)
 *     are repaired and retried on every sniffer (mojibake configs still open).
 *  2. The failure message is ALWAYS attributed to the sniffer matching the
 *     file extension.
 */
import {
  contentEquals,
  decodeBase64Flexible,
  isMostlyAsciiPrintable,
  rawPreview,
  sanitizeText,
  utf8OrNull,
} from "./bytes.js";
import {
  gsonPretty,
  interestingRows,
} from "./gson.js";
import { extractAccounts } from "./accounts.js";
import {
  fileLabel as shareLinkFileLabel,
  findLinks,
  parseLink as shareLinkParseLink,
} from "./sharelink.js";
import { appForExt, fileLabelForExt } from "./formats.js";
import * as HC_LEGACY from "./sniffers/hcLegacy.js";
import * as HC_MODERN from "./sniffers/hcModern.js";
import * as HC_X from "./sniffers/hcX.js";
import * as DARK from "./sniffers/dark.js";
import * as NM from "./sniffers/netmod.js";
import * as ZIV from "./sniffers/ziv.js";
import * as EHI from "./sniffers/ehi.js";
import * as HAT from "./sniffers/hat.js";
import * as TLS from "./sniffers/tls.js";
import * as V2BOX from "./sniffers/v2box.js";
import * as SLIP from "./sniffers/slipnet.js";
import * as BPF from "./sniffers/bpf.js";

/** `key: value` / `key = value` line used by plain-text config files. */
const KEY_VALUE_LINE = /^([\w .\-]{2,40})\s*[:=]\s*(\S.*)$/gm;

function allSniffers() {
  return [
    ["hc", (b, f) => HC_MODERN.sniff(b, f)],
    ["hc-legacy", (b, f) => HC_LEGACY.sniff(b, f)],
    ["hcx", (b, f) => HC_X.sniff(b, f)],
    ["ehi", (b, f) => EHI.sniff(b, f)],
    ["dark", (b, f) => DARK.sniff(b, f)],
    ["nm", (b, f) => NM.sniff(b, f)],
    ["ziv", (b, f) => ZIV.sniff(b, f)],
    ["hat", (b, f) => HAT.sniff(b, f)],
    ["tls", (b, f) => TLS.sniff(b, f)],
    ["v2box", (b, f, o) => V2BOX.sniff(b, f, o)],
    ["slip", (b, f) => SLIP.sniff(b, f)],
    ["bpf", (b, f) => BPF.sniff(b, f)],
  ];
}

function orderFor(ext) {
  switch (ext) {
    case "hc":
      return ["hc", "hc-legacy", "hcx", "dark", "nm", "ziv", "ehi", "hat", "tls", "v2box", "slip", "bpf"];
    case "ehi":
      return ["ehi", "hc", "hc-legacy", "hcx", "dark", "nm", "ziv", "hat", "tls", "v2box", "slip", "bpf"];
    case "dark":
      return ["dark", "hc", "hcx", "hc-legacy", "nm", "ziv", "ehi", "hat", "tls", "v2box", "slip", "bpf"];
    case "ziv":
      return ["ziv", "dark", "hc", "hcx", "hc-legacy", "nm", "ehi", "hat", "tls", "v2box", "slip", "bpf"];
    case "nm":
      return ["nm", "hc", "hcx", "hc-legacy", "dark", "ziv", "ehi", "hat", "tls", "v2box", "slip", "bpf"];
    case "hat":
      return ["hat", "hc", "hc-legacy", "hcx", "dark", "nm", "ziv", "ehi", "tls", "v2box", "slip", "bpf"];
    case "tls":
      return ["tls", "hat", "hc", "hc-legacy", "hcx", "dark", "nm", "ziv", "ehi", "v2box", "slip", "bpf"];
    case "v2box":
      return ["v2box", "bpf", "slip", "tls", "hat", "ehi", "ziv", "nm", "dark", "hcx", "hc-legacy", "hc"];
    case "slip":
      return ["slip", "bpf", "v2box", "tls", "hat", "ehi", "ziv", "nm", "dark", "hcx", "hc-legacy", "hc"];
    case "bpf":
      return ["bpf", "v2box", "slip", "tls", "hat", "ehi", "ziv", "nm", "dark", "hcx", "hc-legacy", "hc"];
    default:
      return ["nm", "hc", "hc-legacy", "hcx", "dark", "ziv", "ehi", "hat", "tls", "v2box", "slip", "bpf"];
  }
}

/**
 * Sniffs a config file. Pure JS — runs on Node.js and Cloudflare Workers.
 *
 * @param {Uint8Array} bytes raw file bytes
 * @param {string} fileName file name (extension drives the sniffer order)
 * @param {{password?: string}} [opts] opsional — password sesi input bot
 *   (mis. export V2Box terproteksi password)
 * @returns {Promise<{ok:boolean, fileName:string, sizeBytes:number,
 *   formatName:string, keyInfo:(string|null),
 *   summary:Array<[string,string]>, prettyJson:(string|null),
 *   rawPreview:(string|null), message:(string|null)}>}
 */
export async function sniff(bytes, fileName, opts = {}) {
  let dotIndex = fileName.lastIndexOf(".");
  let ext = dotIndex === -1 ? "" : fileName.slice(dotIndex + 1).toLowerCase();
  // Ekstensi ganda: config.ktr.txt → perlakukan sebagai .ktr (daftar
  // referensi memakai pola ".ktr dan .ktr.txt").
  if (ext === "txt" && dotIndex > 0) {
    const dot2 = fileName.slice(0, dotIndex).lastIndexOf(".");
    const inner = dot2 >= 0 ? fileName.slice(dot2 + 1, dotIndex).toLowerCase() : "";
    if (appForExt(inner) !== null) ext = inner;
  }
  const order = orderFor(ext);
  const extLabel = fileLabelForExt(ext);

  const attempts = [bytes];
  const repaired = repairMojibake(bytes);
  if (repaired !== null && !contentEquals(repaired, bytes)) attempts.push(repaired);

  let primaryError = null;
  let passwordError = null;
  const tried = [];
  for (const [attemptIndex, candidate] of attempts.entries()) {
    const triedThisPass = new Set();
    for (const which of order) {
      if (triedThisPass.has(which)) continue;
      triedThisPass.add(which);
      if (!tried.includes(which)) tried.push(which);
      const handler = allSniffers().find(([name]) => name === which)?.[1];
      if (handler === undefined) continue;
      try {
        return sanitizeOutcome(await handler(candidate, fileName, opts));
      } catch (e) {
        const msg = e && e.message ? e.message : String(e);
        if (attemptIndex === 0 && primaryError === null) primaryError = msg;
        if (passwordError === null && /Export V2Box ini diproteksi password/i.test(msg)) {
          passwordError = msg;
        }
      }
    }

    // Last resort: maybe the file is simply not encrypted. KECUALI file yang
    // terdeteksi diproteksi password user — isi terenkripsi tidak boleh
    // bocor sebagai "JSON biasa"; minta password lewat sesi bot.
    const plain = await sniffPlain(candidate, fileName, extLabel);
    if (plain !== null) {
      if (passwordError === null) return sanitizeOutcome(plain);
      return sanitizeOutcome({
        ok: false,
        formatName: "Tidak dikenali",
        fileName,
        sizeBytes: bytes.length,
        keyInfo: null,
        summary: [],
        prettyJson: null,
        message: passwordError,
        rawPreview: null,
      });
    }
  }

  const repairNote = attempts.length > 1
    ? "\n\nFile juga sudah dicoba lagi setelah perbaikan encoding (mojibake) — hasilnya sama."
    : "";
  return sanitizeOutcome({
    ok: false,
    formatName: "Tidak dikenali",
    fileName,
    sizeBytes: bytes.length,
    keyInfo: null,
    summary: [],
    prettyJson: null,
    message:
      (primaryError ?? "Format file tidak didukung.") +
      "\n\nSemua mesin dekripsi sudah dicoba satu per satu: " +
      tried.join(", ") +
      repairNote +
      "\n\nFormat yang didukung: .hc (modern HCX4/n11/n15/n19 + legacy + CJK-AES), " +
      ".ehi, .dark/.dt, .ziv, .nm, .hat, .tls, .v2box, .slip, .bpf, .ktr, .nad, " +
      ".xveon/.xvn, .npvs, .npvt, .1ftnl, .ssc, .sip, .tnl, .v2, .sa, .st, .rr, " +
      ".nx, .nv, .pkconfig, .cld, .kozel, .lwk, .ct, .idl — plus semua link/URI " +
      "(vmess, vless, trojan, ss, ssh, zivpn://, dark://, nad://, nm-*, dll). " +
      "File mungkin dibuat app versi lebih baru, diproteksi password/HWID, " +
      "atau format enkripsi lain lagi.",
    rawPreview: rawPreview(bytes),
  });
}

/** Convenience wrapper so plain configs/links work directly from text. */
export async function sniffText(text, fileName) {
  return sniff(new TextEncoder().encode(text), fileName);
}

/**
 * Repairs a double-encoded file: binary bytes saved as Latin-1 text and
 * then UTF-8 encoded (the classic C2/C3 mojibake pattern). Returns null when
 * the bytes are not that pattern.
 */
export function repairMojibake(bytes) {
  const text = utf8OrNull(bytes);
  if (text === null || text.length === 0) return null;
  let high = 0;
  const out = new Uint8Array(text.length);
  for (let index = 0; index < text.length; index++) {
    const code = text.charCodeAt(index);
    if (code > 0xff) return null; // real CJK/Unicode text, not mojibake
    if (code >= 0x80) high++;
    out[index] = code & 0xff;
  }
  if (high < text.length / 4) return null;
  return out;
}

/**
 * Guarantee: every string leaving the engine is valid UTF-8 (Telegram menolak
 * teks berisi lone surrogate dari field biner). Emoji valid tetap utuh.
 * Setiap hasil sukses juga dibekali `accounts`: semua akun tunnel (vmess, ssh,
 * dll) menyatu jadi daftar baris siap salin.
 */
function sanitizeOutcome(outcome) {
  if (!outcome) return outcome;
  const s = sanitizeText;
  const clean = (v) => (v === null || v === undefined ? null : s(String(v)));
  const summary = Array.isArray(outcome.summary)
    ? outcome.summary.map(([k, v]) => [s(String(k)), s(String(v))])
    : outcome.summary;
  const cleanOutcome = {
    ...outcome,
    fileName: clean(outcome.fileName),
    formatName: clean(outcome.formatName),
    keyInfo: clean(outcome.keyInfo),
    message: clean(outcome.message),
    prettyJson: clean(outcome.prettyJson),
    rawPreview: clean(outcome.rawPreview),
    summary,
  };
  try {
    cleanOutcome.accounts = extractAccounts(cleanOutcome);
  } catch {
    // Ekstraksi akun tidak boleh pernah menggagalkan sniff.
    cleanOutcome.accounts = [];
  }
  return cleanOutcome;
}

/**
 * Plain-content fallback: pretty-prints unencrypted JSON, tunnel share
 * links, base64-wrapped text, or key:value config text. extLabel = nama
 * aplikasi dari ekstensi file (mis. "KPN Tunnel Revolution (.ktr)") — dipakai
 * sebagai formatName supaya hasil menyebut aplikasi aslinya.
 */
async function sniffPlain(bytes, fileName, extLabel = null) {
  const text = utf8OrNull(bytes);
  if (text !== null && !isBlankText(text) && isMostlyAsciiPrintable(text)) {
    const outcome = classifyPlainText(text.trim(), false, fileName, bytes.length, extLabel);
    if (outcome !== null) return outcome;
  }

  const b64Candidate = text !== null ? text.trim() : null;
  if (
    b64Candidate !== null &&
    b64Candidate.length > 16 &&
    /^[A-Za-z0-9+/_\-=\s]+$/.test(b64Candidate)
  ) {
    try {
      const decoded = decodeBase64Flexible(b64Candidate);
      const inner = utf8OrNull(decoded);
      if (inner === null) return null;
      const innerTrim = inner.trim();
      if (innerTrim.length > 0 && !isBlankText(innerTrim) && isMostlyAsciiPrintable(innerTrim)) {
        const outcome = classifyPlainText(innerTrim, true, fileName, bytes.length, extLabel);
        if (outcome !== null) return outcome;
      }
    } catch {
      // not base64
    }
  }
  return null;
}

function isBlankText(text) {
  return text.trim().length === 0;
}

/** JsonParser.parseString equivalent — lenient enough for configs. */
function parsesAsJson(text) {
  try {
    JSON.parse(text);
    return true;
  } catch {
    return false;
  }
}

/** Structure detection shared by raw text and base64-decoded inner text. */
function classifyPlainText(trimmed, base64Wrapped, fileName, sizeBytes, extLabel = null) {
  // 1. JSON document
  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    if (parsesAsJson(trimmed)) {
      const detail = base64Wrapped
        ? "Base64 → JSON (isi terbaca tanpa enkripsi)"
        : "JSON (isi terbaca tanpa enkripsi)";
      return plainJsonOutcome(trimmed, detail, fileName, sizeBytes, extLabel);
    }
  }

  // 2. Tunnel share links (vmess://, vless://, zivpn://, nad://, nm-*, ...)
  const links = findLinks(trimmed);
  if (links.length > 0) return linkOutcome(links, trimmed, fileName, sizeBytes, extLabel);

  // 3. key: value / key = value style config text (HTTP Injector style)
  const kvLines = [...trimmed.matchAll(KEY_VALUE_LINE)];
  if (kvLines.length >= 2) {
    const rows = kvLines.slice(0, 60).map((match) => {
      const key = match[1].trim().toLowerCase().split(" ").join("_");
      return [key, match[2].trim().slice(0, 4000)];
    });
    const label = base64Wrapped
      ? "Base64 → teks config (isi terbaca tanpa enkripsi)"
      : "Teks config (isi terbaca tanpa enkripsi)";
    return plainRowsOutcome(rows, trimmed, label, fileName, sizeBytes, extLabel);
  }

  // 4. Raw payload text with [crlf] markers — baris key:value di sekitar
  //    payload (proxy:, sni:, user:, ...) ikut dirangkul.
  if (
    trimmed.toLowerCase().includes("[crlf]") ||
    trimmed.toLowerCase().includes("[lf]")
  ) {
    const rows = [];
    for (const match of kvLines.slice(0, 20)) {
      const key = match[1].trim().toLowerCase().split(" ").join("_");
      rows.push([key, match[2].trim().slice(0, 4000)]);
    }
    if (!rows.some(([k]) => k === "payload")) {
      rows.push(["payload", trimmed.slice(0, 600)]);
    }
    const label = base64Wrapped
      ? "Base64 → payload (isi terbaca tanpa enkripsi)"
      : "Payload mentah (isi terbaca tanpa enkripsi)";
    return plainRowsOutcome(rows, trimmed, label, fileName, sizeBytes, extLabel);
  }
  return null;
}

function plainJsonOutcome(json, label, fileName, sizeBytes, extLabel = null) {
  let pretty;
  try {
    pretty = gsonPretty(JSON.parse(json));
  } catch {
    pretty = json;
  }
  return {
    ok: true,
    formatName: extLabel ?? label,
    fileName,
    sizeBytes,
    keyInfo: label,
    summary: interestingRows(json),
    prettyJson: pretty,
    message: null,
    rawPreview: null,
    plainText: json.slice(0, 200000),
  };
}

function linkOutcome(links, fullText, fileName, sizeBytes, extLabel = null) {
  const parsed = links.slice(0, 10).map((link) => {
    const fields = shareLinkParseLink(link);
    const doc = { link: link.slice(0, 400) };
    for (const [k, v] of fields) doc[k] = v;
    return doc;
  });
  const summary = [];
  const seenKeys = new Set();
  // Baris `key: value` lain di teks (ssh_host: ..., payload: ..., proxy: ...)
  // masuk duluan supaya akun SSH + detailnya ikut terkumpul di blok AKUN.
  let kvCount = 0;
  for (const match of fullText.matchAll(KEY_VALUE_LINE)) {
    if (kvCount >= 60) break;
    const key = match[1].trim().toLowerCase().split(" ").join("_");
    const value = match[2].trim();
    if (!value || value.startsWith("//") || seenKeys.has(key)) continue;
    summary.push([key, value.slice(0, 400)]);
    seenKeys.add(key);
    kvCount += 1;
  }
  const first = parsed[0];
  if (first !== undefined) {
    for (const [key, value] of Object.entries(first)) {
      if (key !== "link" && !seenKeys.has(key.toLowerCase())) {
        summary.push([key, value.slice(0, 300)]);
        seenKeys.add(key.toLowerCase());
      }
    }
  }
  if (links.length > 1) summary.push(["jumlah link", String(links.length)]);

  const doc = {
    format: shareLinkFileLabel(links),
    jumlahLink: links.length,
    links: parsed,
  };
  let pretty;
  try {
    pretty = gsonPretty(doc);
  } catch {
    pretty = fullText.slice(0, 6000);
  }
  return {
    ok: true,
    formatName: extLabel ?? shareLinkFileLabel(links),
    fileName,
    sizeBytes,
    keyInfo: "Isi link terbaca tanpa enkripsi",
    summary,
    prettyJson: pretty,
    message: null,
    rawPreview: null,
    plainText: fullText.slice(0, 200000),
  };
}

function plainRowsOutcome(rows, fullText, label, fileName, sizeBytes, extLabel = null) {
  const doc = { format: label };
  for (const [key, value] of rows) {
    const uniqueKey = key in doc ? `${key} (2)` : key;
    doc[uniqueKey] = value;
  }
  doc["content"] = fullText.slice(0, 20000);
  let pretty;
  try {
    pretty = gsonPretty(doc);
  } catch {
    pretty = fullText.slice(0, 6000);
  }
  return {
    ok: true,
    formatName: extLabel ?? label,
    fileName,
    sizeBytes,
    keyInfo: label,
    summary: rows,
    prettyJson: pretty,
    message: null,
    rawPreview: null,
    plainText: fullText.slice(0, 200000),
  };
}


