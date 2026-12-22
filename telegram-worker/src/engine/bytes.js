/**
 * Byte/text helpers — 1:1 port of the byte-level semantics of the Kotlin
 * sniffer code (Crypto.kt + ad-hoc helpers used by SniffEngine and the
 * individual sniffers). Everything is pure JS / WebCrypto-compatible.
 */

const HEX_ALPHABET = "0123456789abcdefABCDEF";

/**
 * Port of Crypto.hexDecode. Java's Character.digit returns -1 for invalid
 * characters instead of throwing, and the Kotlin code does not check it —
 * invalid characters fold to 0xFF bytes. Only odd length throws.
 */
export function hexDecode(value) {
  const clean = value.split("").filter((c) => c !== " " && c !== "\n" && c !== "\r" && c !== "\t").join("");
  if (clean.length % 2 !== 0) throw new Error("hex string has odd length");
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    const d1 = charDigit(clean[i * 2]);
    const d2 = charDigit(clean[i * 2 + 1]);
    out[i] = (((d1 << 4) | d2) & 0xff);
  }
  return out;
}

function charDigit(c) {
  const code = c.charCodeAt(0);
  if (code >= 48 && code <= 57) return code - 48; // 0-9
  if (code >= 97 && code <= 102) return code - 87; // a-f
  if (code >= 65 && code <= 70) return code - 55; // A-F
  return -1;
}

export function isHexChar(c) {
  return HEX_ALPHABET.indexOf(c) >= 0;
}

export function hexEncode(data) {
  let out = "";
  for (let i = 0; i < data.length; i++) out += data[i].toString(16).padStart(2, "0");
  return out;
}

// ---------------------------------------------------------------------------
// UTF-8 / Latin-1 text handling
// ---------------------------------------------------------------------------

const textDecoder = new TextDecoder("utf-8");
const textEncoder = new TextEncoder();

/** Java `new String(bytes, UTF_8)`: lossy decode with U+FFFD replacement. */
export function utf8Lossy(data) {
  return textDecoder.decode(data);
}

/** Port of Crypto.utf8OrNull: null when the bytes are not valid UTF-8. */
export function utf8OrNull(data) {
  const text = textDecoder.decode(data);
  if (text.indexOf("\uFFFD") >= 0) return null;
  return text;
}

export function utf8Encode(text) {
  return textEncoder.encode(text);
}

/** Java `String.getBytes(ISO_8859_1)`: unmappable chars become '?' (0x3f). */
export function latin1Encode(text) {
  const out = new Uint8Array(text.length);
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    out[i] = code > 0xff ? 0x3f : code;
  }
  return out;
}

/** Java `new String(bytes, ISO_8859_1)`: every byte becomes one char. */
export function latin1Decode(data) {
  let out = "";
  for (let i = 0; i < data.length; i++) out += String.fromCharCode(data[i] & 0xff);
  return out;
}

/**
 * Makes a string always valid UTF-8 for Telegram/API consumers:
 * lone UTF-16 surrogates (artefak byte biner 0xD8-0xDF dari dekode Latin-1)
 * dan untagged U+FFFE/U+FFFF menjadi U+FFFD; karakter kontrol < 0x20 selain
 * \t\n\r dibuang. Emoji pasangan valid TIDAK disentuh.
 */
export function sanitizeText(text) {
  let out = "";
  for (const ch of String(text)) {
    const code = ch.codePointAt(0);
    if (code >= 0xd800 && code <= 0xdfff) out += "\ufffd";
    else if (code === 0xfffe || code === 0xffff) out += "\ufffd";
    else if (code < 0x20 && code !== 0x09 && code !== 0x0a && code !== 0x0d) {
      // control char tidak tercetak — buang
    } else out += ch;
  }
  return out;
}

// ---------------------------------------------------------------------------
// Base64 family
// ---------------------------------------------------------------------------

const B64_STD = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_URL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

export function base64Encode(data) {
  let out = "";
  for (let i = 0; i < data.length; i += 3) {
    const b0 = data[i];
    const b1 = i + 1 < data.length ? data[i + 1] : -1;
    const b2 = i + 2 < data.length ? data[i + 2] : -1;
    out += B64_STD[b0 >> 2];
    out += B64_STD[((b0 & 3) << 4) | (b1 >= 0 ? b1 >> 4 : 0)];
    out += b1 >= 0 ? B64_STD[((b1 & 15) << 2) | (b2 >= 0 ? b2 >> 6 : 0)] : "=";
    out += b2 >= 0 ? B64_STD[b2 & 63] : "=";
  }
  return out;
}

function b64Value(c) {
  const code = c.charCodeAt(0);
  if (code >= 65 && code <= 90) return code - 65;
  if (code >= 97 && code <= 122) return code - 71;
  if (code >= 48 && code <= 57) return code + 4;
  if (c === "+") return 62;
  if (c === "/") return 63;
  return -1;
}

/**
 * Java Base64.getDecoder(): strict. Throws on invalid characters, bad
 * padding, or dangling single characters.
 */
export function base64DecodeStrict(value) {
  // validate every char
  let end = value.length;
  while (end > 0 && value[end - 1] === "=") end--;
  const core = value.slice(0, end);
  const padLen = value.length - end;
  const expectedPad = (4 - (core.length % 4)) % 4;
  if (padLen !== expectedPad || padLen > 2) throw new Error("invalid base64 padding");
  if (core.length % 4 === 1) throw new Error("invalid base64 length");
  const out = [];
  let acc = 0;
  let bits = 0;
  for (let i = 0; i < core.length; i++) {
    const v = b64Value(core[i]);
    if (v < 0) throw new Error("invalid base64 character");
    acc = (acc << 6) | v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push((acc >> bits) & 0xff);
    }
  }
  return new Uint8Array(out);
}

/**
 * Java Base64.getMimeDecoder(): ignores every character outside the
 * standard alphabet; '=' terminates the stream.
 */
export function base64DecodeMime(value) {
  const out = [];
  let acc = 0;
  let bits = 0;
  for (let i = 0; i < value.length; i++) {
    const c = value[i];
    if (c === "=") break;
    const v = b64Value(c);
    if (v < 0) continue; // ignore all non-alphabet characters
    acc = (acc << 6) | v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push((acc >> bits) & 0xff);
    }
  }
  return new Uint8Array(out);
}

/**
 * Port of Crypto.decodeBase64Flexible: accepts standard + URL-safe
 * alphabets with or without padding, tolerates junk whitespace.
 */
export function decodeBase64Flexible(value) {
  let clean = "";
  for (const c of value) {
    if (c === "\n" || c === "\r") clean += " ";
    else if (c === "-") clean += "+";
    else if (c === "_") clean += "/";
    else clean += c;
  }
  clean = clean.split("").filter((c) => c !== " " && c !== "\t").join("");
  const padded = clean + "=".repeat((4 - (clean.length % 4)) % 4);
  return base64DecodeMime(padded);
}

// ---------------------------------------------------------------------------
// Kotlin String helpers
// ---------------------------------------------------------------------------

/** Kotlin substringBefore(delimiter, missing = whole string). */
export function before(s, sep, missing = s) {
  const i = s.indexOf(sep);
  return i === -1 ? missing : s.slice(0, i);
}

/** Kotlin substringBeforeLast(delimiter, missing = whole string). */
export function beforeLast(s, sep, missing = s) {
  const i = s.lastIndexOf(sep);
  return i === -1 ? missing : s.slice(0, i);
}

/** Kotlin substringAfter(delimiter, missing = whole string). */
export function after(s, sep, missing = s) {
  const i = s.indexOf(sep);
  return i === -1 ? missing : s.slice(i + sep.length);
}

/** Kotlin substringAfterLast(delimiter, missing = whole string). */
export function afterLast(s, sep, missing = s) {
  const i = s.lastIndexOf(sep);
  return i === -1 ? missing : s.slice(i + sep.length);
}

/**
 * Kotlin/Java String.split(literal): trailing empty strings are removed.
 */
export function splitJvm(s, sep) {
  const parts = s.split(sep);
  while (parts.length > 0 && parts[parts.length - 1] === "") parts.pop();
  return parts;
}

/** Kotlin trim(chars...) — trims only the listed characters. */
export function trimChars(s, chars) {
  let start = 0;
  let end = s.length;
  while (start < end && chars.indexOf(s[start]) >= 0) start++;
  while (end > start && chars.indexOf(s[end - 1]) >= 0) end--;
  return s.slice(start, end);
}

/** Kotlin trimEnd(char) */
export function trimEndChars(s, chars) {
  let end = s.length;
  while (end > 0 && chars.indexOf(s[end - 1]) >= 0) end--;
  return s.slice(0, end);
}

/** Kotlin removePrefix/removeSuffix (single occurrence). */
export function removePrefix(s, prefix) {
  return s.startsWith(prefix) ? s.slice(prefix.length) : s;
}
export function removeSuffix(s, suffix) {
  return s.endsWith(suffix) ? s.slice(0, s.length - suffix.length) : s;
}

/** Kotlin String.isBlank() */
export function isBlank(s) {
  for (const ch of s) {
    if (!isWhitespaceChar(ch)) return false;
  }
  return true;
}

function isWhitespaceChar(ch) {
  // Approximates Java Character.isWhitespace for the inputs seen in configs
  return /[\s\u001C-\u001F]/.test(ch);
}

/**
 * Port of Crypto.isMostlyPrintableUtf8: valid UTF-8 without U+FFFD and at
 * least 95% non-control characters (counting \n \r \t as printable).
 */
export function isMostlyPrintableUtf8(data) {
  if (data.length === 0) return false;
  const text = textDecoder.decode(data);
  if (text.indexOf("\uFFFD") >= 0) return false;
  let ok = 0;
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    const control =
      (code >= 0 && code <= 0x1f) || (code >= 0x7f && code <= 0x9f);
    if (code === 10 || code === 13 || code === 9 || !control) ok++;
  }
  return ok >= text.length * 0.95;
}

/**
 * Port of Crypto.isMostlyAsciiPrintable: at least `minRatio` chars are
 * ASCII printable (or \n \r \t) and the text has no U+FFFD.
 */
export function isMostlyAsciiPrintable(text, minRatio = 0.85) {
  if (text.length === 0) return false;
  if (text.indexOf("\uFFFD") >= 0) return false;
  let ok = 0;
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if ((code >= 32 && code <= 126) || code === 10 || code === 13 || code === 9) ok++;
  }
  return ok >= text.length * minRatio;
}

/** Port of Crypto.rawPreview (hex + printable dump shown on failure). */
export function rawPreview(data, limit = 256) {
  const slice = data.slice(0, Math.min(limit, data.length));
  const hexParts = [];
  for (let i = 0; i < slice.length; i++) hexParts.push(slice[i].toString(16).toUpperCase().padStart(2, "0"));
  let printable = "";
  for (let i = 0; i < slice.length; i++) {
    const code = slice[i] & 0xff;
    printable += code >= 32 && code <= 126 ? String.fromCharCode(code) : ".";
  }
  return `HEX (${slice.length}/${data.length} byte):\n${hexParts.join(" ")}\n\nSTRINGS:\n${printable}`;
}

export function contentEquals(a, b) {
  if (a === b) return true;
  if (!a || !b || a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

/** Kotlin ByteArray reversed(). */
export function reverseBytes(data) {
  const out = new Uint8Array(data.length);
  for (let i = 0; i < data.length; i++) out[i] = data[data.length - 1 - i];
  return out;
}

export function concatBytes(...parts) {
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

/**
 * Gzip inflate (Crypto.gunzip) with a sane output cap. Uses the standard
 * DecompressionStream — available in Node 18+ and Cloudflare Workers.
 */
export async function gunzip(data, maxBytes = 4 * 1024 * 1024) {
  const ds = new DecompressionStream("gzip");
  const stream = new Blob([data]).stream().pipeThrough(ds);
  const reader = stream.getReader();
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > maxBytes) throw new Error("Hasil dekompresi terlalu besar");
    chunks.push(value);
  }
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.length;
  }
  return out;
}
