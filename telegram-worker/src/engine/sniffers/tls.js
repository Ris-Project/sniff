/**
 * Port of TlsSniffer.kt — TLS Tunnel (.tls): the file is a base64 payload
 * written reversed (trailed with ":::::"). The decoded blob interleaves
 * garbage, a 36-byte GCM nonce (each half reversed) and the ciphertext.
 * AES-256-GCM with unicode app key literals or hex key profiles.
 */
import { aesGcmDecrypt } from "../aes.js";
import {
  base64DecodeStrict,
  hexDecode,
  reverseBytes,
  utf8Lossy,
} from "../bytes.js";
import { DecryptionException } from "../gson.js";

const BLOB_PREFIX = 12;
const IV_SIZE = 36;
const IV_PART = IV_SIZE / 2;
const BLOB_SUFFIX = 84;
const BLOB_OVERHEAD = BLOB_PREFIX + IV_SIZE + BLOB_SUFFIX;
const MIN_CIPHER = 2 * 16;
const TLS_TRAILER = ":::::"; // not stripped explicitly; decodePayload ignores it
const BASE64_ALPHABET =
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

const KEY_LITERALS = [
  "0Vtx%\u0431\u043d\u043ea\u06363nh\u01b0nV5\u1ea1\u03c4\u03b7\u03c23",
  "%\u0431\u043d\u043ea\u063623nh\u01b0ng5\u1ea1\u03c4\u03b7\u03c2\u4f1a#",
  "4%\u0431\u043d\u043ea\u063623nh\u01b0ng5B\u1ea1F\u6162\u4f1a#",
  "\u00cbG(FG2e3df|@4%a\u063623\\5FB\u1ea1nHsF#",
  "VxF\u00b03DgKa$\u00a8%\u00b7\u00b0s$5!\u00b2\u00b9\u00ach00k",
];

const HEX_PROFILES = [
  "2474763534327665643235345671c38b72775742627236c2b324254856232433",
  "33cf82ceb7cf84e1baa135566ec6b0686e33d8b661d0bed0bdd0b12578745630",
  "23e4bc9acf82ceb7cf84e1baa135676ec6b0686e3332d8b661d0bed0bdd0b125",
  "23e4bc9ae685a246e1baa14235676ec6b0686e3332d8b661d0bed0bdd0b12534",
  "234673486ee1baa14246355c3332d8b6612534407c666433653247462847c38b",
  "6b303068c2acc2b9c2b221352473c2b0c2b725c2a824614b674433c2b0467856",
];

const PORT_SELECTIONS = ["AUTO", "T 80", "T 443", "CUSTOM"];

const KIND_RAW = 0;
const KIND_TEXT = 1;
const KIND_BOOL = 2;
const KIND_PORT = 3;

const FIELDS = [
  ["tag", "Config tag", KIND_RAW],
  ["server", "Server index", KIND_RAW],
  ["port", "Port", KIND_PORT],
  ["sshServer", "Private Server", KIND_BOOL],
  ["sshUser", "SSH user", KIND_TEXT],
  ["sshPassword", "SSH password", KIND_TEXT],
  ["sshHost", "SSH host", KIND_TEXT],
  ["portSpec", "Port text", KIND_TEXT],
  ["customPort", "Custom port", KIND_TEXT],
  ["sshPort", "SSH port", KIND_TEXT],
  ["reserved10", "Field 10", KIND_RAW],
  ["usePayload", "Use Payload", KIND_BOOL],
  ["payload", "Payload", KIND_TEXT],
  ["useSni", "Use SNI Host", KIND_BOOL],
  ["sniHost", "SNI Host", KIND_TEXT],
  ["usePayloadAt", "Use Payload after TLS", KIND_BOOL],
  ["payloadAt", "Payload after TLS", KIND_TEXT],
  ["useProxy", "Use Proxy", KIND_BOOL],
  ["proxyHost", "Proxy Host", KIND_TEXT],
  ["proxyPort", "Proxy Port", KIND_TEXT],
  ["ipv6", "IPv6", KIND_BOOL],
  ["tcpFastOpen", "TCP Fast Open", KIND_BOOL],
  ["tlsChannelOff", "Obfuscated TLSCH", KIND_BOOL],
  ["tcpProto", "TCP Method", KIND_BOOL],
  ["reserved24", "Field 24", KIND_RAW],
  ["blockMethod", "Block Method", KIND_BOOL],
  ["blockTorrent", "Block Torrent", KIND_BOOL],
  ["message", "Message", KIND_TEXT],
  ["blockRootDevice", "Block Root and DevMode", KIND_BOOL],
];

function configKeys() {
  const keys = KEY_LITERALS.map((literal) =>
    reverseBytes(new TextEncoder().encode(literal.split("").reverse().join("")))
  );
  const profiles = [];
  for (const profile of HEX_PROFILES) {
    try {
      profiles.push(hexDecode(profile));
    } catch {
      // skip malformed profile
    }
  }
  return keys.concat(profiles);
}

function decodePayload(raw) {
  let clean = "";
  for (let i = raw.length - 1; i >= 0; i--) {
    const c = String.fromCharCode(raw[i] & 0xff);
    if (BASE64_ALPHABET.indexOf(c) >= 0) clean += c;
  }
  if (clean.length === 0) {
    throw new DecryptionException("Payload base64 TLS Tunnel tidak ditemukan");
  }
  const padded = clean + "=".repeat((4 - (clean.length % 4)) % 4);
  try {
    return base64DecodeStrict(padded);
  } catch (e) {
    throw new DecryptionException("Base64 TLS Tunnel tidak valid", e);
  }
}

export async function sniff(bytes, fileName) {
  const blob = decodePayload(bytes);
  if (blob.length < BLOB_OVERHEAD + MIN_CIPHER) {
    throw new DecryptionException(`Payload TLS Tunnel terlalu pendek (${blob.length} byte)`);
  }

  const half = (blob.length - BLOB_OVERHEAD) / 2;
  const iv = concat(
    reverseBytes(blob.slice(half + BLOB_PREFIX, half + BLOB_PREFIX + IV_PART)),
    reverseBytes(blob.slice(blob.length - 102, blob.length - 84))
  );
  const ciphertext = concat(
    reverseBytes(blob.slice(BLOB_PREFIX, half + BLOB_PREFIX)),
    reverseBytes(blob.slice(half + IV_PART + BLOB_PREFIX, blob.length - 102))
  );

  let keyIndex = -1;
  let plaintext = null;
  for (const [index, key] of configKeys().entries()) {
    if (key.length !== 32) continue;
    try {
      plaintext = aesGcmDecrypt(key, iv, ciphertext);
      keyIndex = index;
      break;
    } catch {
      plaintext = null;
    }
  }
  if (plaintext === null) {
    throw new DecryptionException(
      "Tidak ada kunci TLS Tunnel yang cocok (verifikasi GCM gagal)."
    );
  }

  let text = utf8Lossy(plaintext);
  while (text.endsWith("\u0000")) text = text.slice(0, text.length - 1);
  text = text.startsWith("\uFEFF") ? text.slice(1) : text;
  const stored = splitJvm(text, ":");
  if (stored.length < FIELDS.length) {
    throw new DecryptionException(
      `Format plaintext TLS Tunnel tidak dikenali (${stored.length} field)`
    );
  }

  const tagValue = /^-?\d+$/.test(stored[0].trim()) ? parseInt(stored[0].trim(), 10) : null;
  const documented = tagValue === 506 || tagValue === 507;

  const summary = [];
  for (const [i, spec] of FIELDS.entries()) {
    const [name, label, kind] = spec;
    const value = decodeField(stored[i].trim(), kind);
    if (documented) {
      if (name === "sshServer") continue;
      if (value === "" || value === "false") continue;
      summary.push([label, value]);
    } else {
      if (value === "") continue;
      summary.push([`Field ${i}`, value]);
    }
  }

  // Pretty JSON built exactly like the Kotlin string builder.
  const parts = summary.map(
    ([k, v], i) =>
      `    "${k.replace(/"/g, '\\"')}": "${v
        .replace(/\\/g, "\\\\")
        .replace(/"/g, '\\"')
        .replace(/\n/g, "\\n")}"` + (i === summary.length - 1 ? "\n" : ",\n")
  );
  const pretty =
    `{\n  "format": "TLS Tunnel (.tls)",\n` +
    `  "configTag": ${tagValue === null ? "null" : String(tagValue)},\n` +
    `  "keyIndex": ${keyIndex},\n` +
    `  "fields": {\n` +
    parts.join("") +
    `  }\n}`;

  return {
    ok: true,
    formatName: "TLS Tunnel (.tls)",
    fileName,
    sizeBytes: bytes.length,
    keyInfo: `AES-256-GCM nonce 36 byte (kunci app #${keyIndex})`,
    summary,
    prettyJson: pretty,
    message: null,
    rawPreview: null,
  };
}

function decodeField(stored, kind) {
  if (stored === "" || kind !== KIND_TEXT) return renderValue(stored, kind);
  let decoded = stored;
  try {
    const padded = stored + "=".repeat((4 - (stored.length % 4)) % 4);
    decoded = utf8Lossy(base64DecodeStrict(padded));
  } catch {
    decoded = stored;
  }
  return renderValue(decoded, kind);
}

function renderValue(value, kind) {
  if (kind === KIND_BOOL) {
    if (value.toLowerCase() === "true") return "true";
    if (value.toLowerCase() === "false") return "false";
    return value;
  }
  if (kind === KIND_PORT) {
    const index = /^-?\d+$/.test(value) ? parseInt(value, 10) : null;
    if (index === null || index < 0 || index >= PORT_SELECTIONS.length) return value;
    return `${PORT_SELECTIONS[index]} (${index})`;
  }
  return value;
}

function splitJvm(s, sep) {
  const parts = s.split(sep);
  while (parts.length > 0 && parts[parts.length - 1] === "") parts.pop();
  return parts;
}

function concat(a, b) {
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

void TLS_TRAILER;
