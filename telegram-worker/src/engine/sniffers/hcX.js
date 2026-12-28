/**
 * Port of HttpCustomXSniffer.kt — HTTP Custom (.hc) for newer releases:
 *  1. "Ordinary" HCX1: XOR + hex + ChaCha20 (nonce 0xdb*8, counter 1).
 *  2. HCCFG envelope: force-open path with HMAC-SHA256 + HKDF-SHA256 keys
 *     (password/HWID flags never change the keys).
 *  3. Clear failure message otherwise.
 */
import { aesEcbDecryptNoPad } from "../aes.js";
import { chachaXor, xChaCha20Xor } from "../chacha.js";
import { hkdfSha256, hmacSha256 } from "../hcnative.js";
import {
  hexDecode,
  hexEncode,
  latin1Decode,
  latin1Encode,
  utf8Encode,
  utf8Lossy,
  utf8OrNull,
} from "../bytes.js";
import {
  DecryptionException,
  gsonPretty,
  interestingRows,
  primitiveAsString,
} from "../gson.js";

export const HC_APP_ID = "xyz.easypro.httpcustom";
export const OUTER_XOR_KEY = hexDecode("e382e4b8adc386f09f9293");
export const STATIC_KEY = hexDecode(
  "88702df6ae8c089c9478b8cd2bd3f30961b3574a58063d024bdc50f6b779e26f"
);
export const SEAL_KEY = hexDecode(
  "9ba7ff3baf33db7aad807a86574b7ca55bef2f048ead51f3a1fe0cff389db3b3"
);
export const SEAL_INFO = hexDecode(
  "95dd433d7e4a0be02d55cc62553edcfc8f077fe780be5a7da7f861c2558dc18138cabb40b2f81a5a30b11a97cbcf0fed755aa8c2b5495e9bc0c1902077a4cd92"
);
export const CHACHA_KEY_1 = hexDecode(
  "3380aa278b744ba5b529a7f32fa803e48749280dae378345d9b526cf1dbce372"
);
const CHACHA_KEY_5 = hexDecode(
  "81342f558a6273bac4548d473f54c4ffc7c41747dee81369acab9c787d41ab9c"
);
const CHACHA_KEY_7 = hexDecode(
  "3d632a251c9820f2baf83e15498d27548fc67921cb437f8ce48505989378adea"
);
const FIELD_MARKER = latin1Decode(
  hexDecode("88a05e8772eac3e5703e0cd26c6e6f23de72fb09f7ee5a43283d1681f19d")
);

const RST_KEYS = [
  "JN1k3YHc2.6_v235", "JN1k3YHc_2.7_v71", "JN1k3YHc2.7.ps69",
  "JN1k3YHc2.7.6950", "Jn1K3yHc2.8.ps08", "Jn1K3yHc2.9.ps6c",
  "Zk:L7>WKaiK*s9>D", "!<f!&WIlM**R.B0X", "b4a5opinx2uloec6",
];

const CONFIG_FIELDS = [
  "payload", "proxy", "lockAllConfig", "blockedByRoot", "expiryTime",
  "noteEnabled", "notes", "sshField", "mobileDataAndLockProvider",
  "unlockUserAndPass", "ovpnConfig", "ovpnUserAndPass", "sni",
  "unlockUserAndPass2", "unknown14", "blockedByHwid", "cloudconfig",
  "psiphon", "name", "blockArea", "connectionMode", "blockedByPassword",
  "unknown22", "extraSniffer", "psiphon2", "v2rayEnabled", "v2rayConfig",
  "version", "slowdnsEnabled", "slowdnsServer", "slowdnsPublickey", "dnsResolver",
];

const DB_NONCE = (() => {
  const nonce = new Uint8Array(12);
  for (let i = 0; i < 8; i++) nonce[4 + i] = 0xdb;
  return nonce;
})();

const MARKER_LINE = "// ";

const LINE_ONLY_REGEX = /^(\w[\w .\-]*?):\s?(.+)$/gm;

export const LEGACY_FIELD_NAMES = [
  "payload", "payloadProxyURL", "shouldNotWorkWithRoot", "lockPayloadAndServers",
  "expiryDate", "hasNotes", "noteField2", "sshAddress", "onlyAllowOnMobileData",
  "unlockRemoteProxy", "unknown", "vpnAddress", "sslSni", "shouldConnectUsingSSH",
  "udpgwPort", "lockPayload", "hasHWID", "hwid", "noteField1",
  "unlockUserAndPassword", "sslAndPayloadMode", "enablePassword", "password",
];

export async function sniff(bytes, fileName) {
  const ordinary = decodeOrdinary(bytes);
  if (ordinary !== null) return outcome(fileName, bytes, ordinary, "HCX1 (ChaCha20)");

  try {
    const hccfg = decodeHccfg(bytes);
    return outcome(
      fileName,
      bytes,
      hccfg.text,
      "HCCFG envelope (XChaCha20 + HKDF)",
      hccfg.lockNote,
      hccfg.summary
    );
  } catch {
    // fall through to the generic failure below
  }
  throw new DecryptionException(
    "File HTTP Custom versi baru tidak bisa dibuka (bukan HCX1/HCCFG yang dikenal, " +
      "atau file korup)."
  );
}

function outcome(fileName, bytes, text, formatLabel, lockNote = null, prebuiltSummary = null) {
  const trimmed = text.trim();
  let summary;
  if (prebuiltSummary !== null && prebuiltSummary.length > 0) {
    // LENGKAP: baris section yang sudah jadi didahulukan, lalu baris lain dari
    // teks terformat (mis. profil HPC1 "host: 1.2.3.4") menyusul tanpa duplikat.
    summary = prebuiltSummary.slice();
    const seen = new Set(summary.map(([key]) => key.toLowerCase()));
    for (const match of trimmed.matchAll(LINE_ONLY_REGEX)) {
      const key = match[1];
      if (!seen.has(key.toLowerCase())) {
        summary.push([key, match[2]]);
        seen.add(key.toLowerCase());
      }
    }
  } else if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    summary = interestingRows(trimmed);
  } else {
    summary = [];
    for (const match of trimmed.matchAll(LINE_ONLY_REGEX)) {
      summary.push([match[1], match[2]]);
    }
  }
  const lockSuffix = lockNote !== null ? ` • ${lockNote}` : "";
  return {
    ok: true,
    formatName: `HTTP Custom baru (${formatLabel})${lockSuffix}`,
    fileName,
    sizeBytes: bytes.length,
    keyInfo: `HCX1/HCCFG: ChaCha20 + HMAC + HKDF (kunci statis app)${lockSuffix}`,
    summary,
    prettyJson: trimmed,
    message: null,
    rawPreview: null,
  };
}

// ---------------------------------------------------------------------------
// Ordinary HCX1 layout
// ---------------------------------------------------------------------------

function latin1(data) {
  const text = utf8OrNull(data);
  if (text === null) return data.slice();
  const out = new Uint8Array(text.length);
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    out[i] = code > 0xff ? 0x3f : code;
  }
  return out;
}

function xorRepeat(data, key) {
  const out = new Uint8Array(data.length);
  for (let i = 0; i < data.length; i++) out[i] = data[i] ^ key[i % key.length];
  return out;
}

function onlyHex(s) {
  let out = "";
  for (const c of s) {
    if ((c >= "0" && c <= "9") || (c >= "a" && c <= "f") || (c >= "A" && c <= "F")) out += c;
  }
  return out;
}

function base64Loose(s) {
  let t = "";
  for (const c of s) {
    if (
      (c >= "A" && c <= "Z") || (c >= "a" && c <= "z") || (c >= "0" && c <= "9") ||
      c === "+" || c === "/" || c === "="
    ) {
      t += c;
    }
  }
  t = t.replace(/=+$/, "");
  const padded = t + "=".repeat((4 - (t.length % 4)) % 4);
  return base64DecodeOf(padded);
}

function base64DecodeOf(padded) {
  const out = [];
  let acc = 0;
  let bits = 0;
  for (const c of padded) {
    if (c === "=") break;
    const code = c.charCodeAt(0);
    let v = -1;
    if (code >= 65 && code <= 90) v = code - 65;
    else if (code >= 97 && code <= 122) v = code - 71;
    else if (code >= 48 && code <= 57) v = code + 4;
    else if (c === "+") v = 62;
    else if (c === "/") v = 63;
    if (v < 0) throw new Error("invalid base64");
    acc = (acc << 6) | v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push((acc >> bits) & 0xff);
    }
  }
  return new Uint8Array(out);
}

function chacha8(key, data) {
  return chachaXor(key, DB_NONCE, 1, data);
}

function openField(value, key) {
  let raw;
  try {
    raw = hexDecode(onlyHex(value));
  } catch {
    return null;
  }
  if (raw.length <= 16) return null;
  return chacha8(key, raw.subarray(0, raw.length - 16));
}

function decodeOrdinary(data) {
  const b = xorRepeat(latin1(data), OUTER_XOR_KEY);
  const text = utf8OrNull(b);
  if (text === null) return null;
  const hx = onlyHex(text);
  if (hx.length <= 32) return null;
  let enc;
  try {
    enc = hexDecode(hx);
  } catch {
    return null;
  }
  if (enc.length <= 16) return null;
  const pt = chacha8(CHACHA_KEY_5, enc.subarray(0, enc.length - 16));
  let root;
  try {
    root = JSON.parse(utf8Lossy(pt));
  } catch {
    return null;
  }
  if (root === null || typeof root !== "object" || Array.isArray(root)) return null;
  return ordinaryText(root);
}

function looksHex(s) {
  if (s.length < 16) return false;
  for (const c of s) {
    if (!((c >= "0" && c <= "9") || (c >= "a" && c <= "f") || (c >= "A" && c <= "F"))) return false;
  }
  return true;
}

function formatSplitConfig(text) {
  if (!text.includes("[splitConfig]")) return null;
  const sb = [];
  let i = 0;
  for (const part of splitJvm(text, "[splitConfig]")) {
    if (i >= LEGACY_FIELD_NAMES.length) break;
    const value = part.trim();
    if (value.length > 0) sb.push(`${LEGACY_FIELD_NAMES[i]}: ${value}\n`);
    i++;
  }
  return sb.join("").trim();
}

function softUnpadPkcs7(data) {
  if (data.length === 0) return data;
  const n = data[data.length - 1] & 0xff;
  if (n === 0 || n > 16 || n > data.length) return data;
  for (let i = data.length - n; i < data.length; i++) {
    if ((data[i] & 0xff) !== n) return data;
  }
  return data.slice(0, data.length - n);
}

function stringOrNull(obj, key) {
  const element = obj?.[key];
  if (element === null || element === undefined) return null;
  if (typeof element === "string" || typeof element === "number" || typeof element === "boolean") {
    return primitiveAsString(element);
  }
  return null;
}

function getObject(obj, key) {
  const value = obj?.[key];
  return value !== null && value !== undefined && typeof value === "object" && !Array.isArray(value)
    ? value
    : null;
}

function ordinaryText(root) {
  let xy = "";
  let uv = "";
  const cfg = getObject(root, "cfg");
  if (cfg !== null) {
    const content = stringOrNull(cfg, "content");
    if (content !== null && content !== "") {
      // Go XORs the raw UTF-8 bytes of the content string.
      const rawContent = utf8Encode(content);
      const shifted = new Uint8Array(rawContent.length);
      for (let i = 0; i < rawContent.length; i++) {
        shifted[i] = rawContent[i] ^ ((i % 20) + 2);
      }
      let decoded = null;
      try {
        decoded = base64Loose(latin1Decode(shifted));
      } catch {
        decoded = null;
      }
      if (decoded !== null) {
        for (const key of RST_KEYS) {
          let plain;
          try {
            plain = aesEcbDecryptNoPad(latin1Encode(key), decoded);
          } catch {
            continue;
          }
          const text = formatSplitConfig(latin1Decode(softUnpadPkcs7(plain)));
          if (text !== null && text !== "") return text;
        }
      }
    }
    xy = stringOrNull(cfg, "xy") ?? "";
    uv = stringOrNull(cfg, "uv") ?? "";
  }

  const a = getObject(root, "a");
  if (a !== null) {
    if (xy === "") xy = stringOrNull(a, "xy") ?? "";
    if (uv === "") uv = stringOrNull(a, "uv") ?? "";
    if (xy !== "" && uv !== "") {
      const text = ordinaryConfig(xy, uv, a);
      if (text !== null) return text;
    }
  }
  if (xy === "") xy = stringOrNull(root, "xy") ?? "";
  if (uv === "") uv = stringOrNull(root, "uv") ?? "";
  if (xy !== "" && uv !== "") {
    const text = ordinaryConfig(xy, uv, a);
    if (text !== null) return text;
  }
  if (a !== null) {
    const sb = [];
    for (const [name, key] of [["hwid", "bb"], ["password", "e"], ["area", "fe"], ["provider", "ed"]]) {
      const value = stringOrNull(a, key) ?? "";
      if (value.length > 0) sb.push(`${name}: ${value}\n`);
    }
    if (sb.length > 0) return sb.join("").trim();
  }
  return null;
}

function ordinaryConfig(xy, uv, a) {
  const plain = openField(xy, CHACHA_KEY_1);
  if (plain === null) return null;
  const plainText = latin1Decode(plain);
  const parts = splitJvm(plainText, uv);
  if (parts.length === 0) return null;

  const protections = {};
  if (a !== null) {
    for (const [name, key] of [["hwid", "bb"], ["password", "e"], ["area", "fe"], ["provider", "ed"]]) {
      const value = stringOrNull(a, key) ?? "";
      if (value.length === 0) continue;
      const out = openField(value, CHACHA_KEY_7);
      if (out !== null && out.length > 0) {
        protections[name] = utf8Lossy(out);
      }
    }
  }

  const config = {};
  for (const [index, rawPart] of parts.entries()) {
    if (index === 22 || index === 24 || index >= CONFIG_FIELDS.length) continue;
    const value = rawPart.split(FIELD_MARKER).join("");
    if (value.length === 0 || looksHex(value)) continue;
    config[CONFIG_FIELDS[index]] = value;
  }
  if (Object.keys(config).length === 0) return null;

  const out = { Protections: protections, Config: config };
  return gsonPretty(out);
}

// ---------------------------------------------------------------------------
// HCCFG envelope layout
// ---------------------------------------------------------------------------

function decodeHccfg(data) {
  const candidates = [data];
  const latin = latin1(data);
  if (!contentEquals(latin, data)) candidates.push(latin);
  for (const b of candidates) {
    if (b.length < 40) continue;
    const pt = xChaCha20Xor(STATIC_KEY, b.subarray(0, 24), b.subarray(24, b.length - 16));
    let env;
    try {
      env = JSON.parse(utf8Lossy(pt));
    } catch {
      continue;
    }
    if (env !== null && typeof env === "object" && !Array.isArray(env) && stringOrNull(env, "a") === "HCCFG") {
      return openHccfg(env);
    }
  }
  let direct = null;
  try {
    const text = utf8OrNull(data);
    const parsed = JSON.parse(text ?? "");
    if (parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)) direct = parsed;
  } catch {
    direct = null;
  }
  if (direct !== null && stringOrNull(direct, "a") === "HCCFG") return openHccfg(direct);
  throw new DecryptionException("Tidak ada envelope HCCFG");
}

function contentEquals(a, b) {
  if (a === b) return true;
  if (!a || !b || a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

function splitJvm(s, sep) {
  const parts = s.split(sep);
  while (parts.length > 0 && parts[parts.length - 1] === "") parts.pop();
  return parts;
}

/**
 * Force-open path. The HCCFG key derivation (HMAC-SHA256 + HKDF-SHA256)
 * never involves the creator's password or the original device.
 */
function openHccfg(env) {
  const schema = intOf(env["b"]);
  if (schema === null) throw new DecryptionException("HCCFG tanpa schema");
  const schedule = stringOrNull(env, "e") ?? "";

  // ---- lock detection (attempted, not refused) ----
  const lockReasons = [];
  const protectedValue = env["h"];
  if (protectedValue !== null && protectedValue !== undefined &&
      (typeof protectedValue === "string" || typeof protectedValue === "number" || typeof protectedValue === "boolean")) {
    const raw = primitiveAsString(protectedValue).trim();
    if (raw === "1" || raw.toLowerCase() === "true") {
      lockReasons.push("password");
    }
  }
  if (schedule === "n2" || schedule === "n8") lockReasons.push("HWID");
  if (schema === 1) lockReasons.push("schema 1");
  const lockNote = lockReasons.length === 0 ? null : `terkunci ${lockReasons.join("+")} — dibuka paksa`;

  let gkey;
  try {
    gkey = hexDecode(stringOrNull(env, "g") ?? "");
  } catch {
    throw new DecryptionException("Kunci HCCFG tidak valid");
  }
  if (gkey.length !== 32) throw new DecryptionException("Kunci HCCFG tidak valid");

  const nElement = env["n"];
  let version = "";
  if (nElement === null || nElement === undefined) version = "";
  else if (typeof nElement === "string" || typeof nElement === "number" || typeof nElement === "boolean") {
    version = primitiveAsString(nElement);
  } else {
    version = JSON.stringify(nElement);
  }
  const fields = [];
  if (Array.isArray(env["f"])) {
    for (const f of env["f"]) {
      if (typeof f === "string" || typeof f === "number" || typeof f === "boolean") {
        fields.push(primitiveAsString(f));
      }
    }
  }
  const fieldCsv = fields.join(",");

  const header = concatBytes(
    utf8Encode("HCCFG"),
    new Uint8Array([0]),
    utf8Encode(HC_APP_ID),
    new Uint8Array([0]),
    utf8Encode("1"),
    new Uint8Array([0]),
    utf8Encode(fieldCsv),
    new Uint8Array([0]),
    utf8Encode(version),
    new Uint8Array([0]),
    gkey
  );

  const headerKey = hmacSha256(
    SEAL_KEY,
    concatBytes(new Uint8Array([0xd3]), SEAL_INFO.subarray(0, 32), header)
  );
  const appCfgBase = `app-config|${schedule}|${HC_APP_ID}|1|${fieldCsv}`;
  const appCfg = version !== "" ? `${appCfgBase}|${version}` : appCfgBase;
  const g = hkdfSha256(headerKey, gkey, utf8Encode(appCfg), 32);

  const parts = [];
  const summaryRows = [];
  let opened = 0;
  const main = getObject(env, "i");
  if (main !== null) {
    let meta = null;
    try {
      meta = openItem(main, g);
    } catch (e) {
      parts.push(`${MARKER_LINE} main config: ${e.message}`);
      meta = null;
    }
    if (meta !== null) {
      opened++;
      parts.push(formatSection("main config", meta));
      collectSummary(meta, summaryRows);
    }
  }
  if (Array.isArray(env["j"])) {
    for (const element of env["j"]) {
      if (element !== null && typeof element === "object" && !Array.isArray(element)) {
        const item = element;
        const label = stringOrNull(item, "a") ?? "?";
        let plain;
        try {
          plain = openItem(item, g);
        } catch (e) {
          parts.push(`${MARKER_LINE} section ${label}: ${e.message}`);
          continue;
        }
        opened++;
        parts.push(formatSection(`section ${label}`, plain));
        collectSummary(plain, summaryRows);
      }
    }
  }
  if (opened === 0) {
    const why = lockReasons.length === 0
      ? ""
      : ` — file terkunci (${lockReasons.join(", ")}) dan upaya ` +
        "buka paksa gagal (kunci turunan tidak cocok)";
    throw new DecryptionException(`Semua section HCCFG gagal dibuka${why}.`);
  }
  return { text: parts.join("\n\n"), lockNote, summary: summaryRows };
}

function intOf(value) {
  if (value === null || value === undefined) return null;
  if (typeof value === "number") return Math.trunc(value);
  if (typeof value === "boolean") return null;
  if (typeof value === "string") {
    const parsed = Number(value);
    return Number.isFinite(parsed) ? Math.trunc(parsed) : null;
  }
  return null;
}

function concatBytes(...parts) {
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

/** Adds ready-made summary rows from one decrypted section (JSON or key:value text). */
function collectSummary(plain, rows) {
  const text = utf8OrNull(plain);
  if (text === null) return;
  const trimmed = text.trim();
  if (trimmed.startsWith("{")) {
    try {
      JSON.parse(trimmed);
      for (const row of interestingRows(trimmed)) rows.push(row);
      return;
    } catch {
      // not JSON after all — fall through to the line parser
    }
  }
  for (const match of trimmed.matchAll(LINE_ONLY_REGEX)) {
    rows.push([match[1], match[2].slice(0, 2000)]);
  }
}

function openItem(item, key) {
  let salt;
  try {
    salt = hexDecode(stringOrNull(item, "b") ?? "");
  } catch {
    throw new DecryptionException("salt section tidak valid");
  }
  if (salt.length !== 24) throw new DecryptionException("salt section tidak valid");
  let ct;
  try {
    ct = hexDecode(stringOrNull(item, "c") ?? "");
  } catch {
    throw new DecryptionException("ciphertext section tidak valid");
  }
  if (ct.length < 16) throw new DecryptionException("ciphertext section tidak valid");
  const plain = xChaCha20Xor(key, salt, ct.subarray(0, ct.length - 16));
  if (
    plain.length >= 44 &&
    plain[0] === 0x48 && plain[1] === 0x50 && plain[2] === 0x52 && plain[3] === 0x31
  ) {
    const rest = plain.subarray(4, plain.length);
    if (rest.length >= 40) {
      return xChaCha20Xor(key, rest.subarray(0, 24), rest.subarray(24, rest.length - 16));
    }
  }
  return plain;
}

function formatSection(label, plain) {
  const hpc1 = parseHpc1(label, plain);
  if (hpc1 !== null) return hpc1;
  const text = utf8OrNull(plain);
  if (text !== null) {
    let pretty = null;
    try {
      pretty = gsonPretty(JSON.parse(text));
    } catch {
      pretty = null;
    }
    return `${MARKER_LINE}${label}\n${pretty ?? text}`;
  }
  return `${MARKER_LINE}${label}\n` + hexEncode(plain);
}

function parseHpc1(label, data) {
  if (data.length < 4) return null;
  if (data[0] !== 0x48 || data[1] !== 0x50 || data[2] !== 0x43 || data[3] !== 0x31) return null;
  let pos = 4;
  const take = (n) => {
    if (pos + n > data.length) return null;
    const out = data.slice(pos, pos + n);
    pos += n;
    return out;
  };
  const readUint32 = () => {
    const b = take(4);
    if (b === null) return null;
    return (((b[0] & 0xff) << 24) | ((b[1] & 0xff) << 16) | ((b[2] & 0xff) << 8) | (b[3] & 0xff)) >>> 0;
  };
  const readString = () => {
    const n = readUint32();
    if (n === null) return null;
    if (n > data.length - pos) return null;
    const b = take(n);
    if (b === null) return null;
    return utf8OrNull(b) ?? latin1Decode(b);
  };

  if (readUint32() === null) return null;
  const name = readString();
  if (name === null) return null;
  const protocol = readString();
  if (protocol === null) return null;
  const host = readString();
  if (host === null) return null;
  const port = readUint32();
  if (port === null) return null;
  const user = readString();
  if (user === null) return null;
  const pass = readString();
  if (pass === null) return null;
  const payload = readString();
  if (payload === null) return null;
  const options = readString();
  if (options === null) return null;

  const sb = [];
  sb.push(`${MARKER_LINE}${label}\n`);
  sb.push(`name: ${name}\n`);
  sb.push(`protocol: ${protocol}\n`);
  sb.push(`host: ${host}\n`);
  sb.push(`port: ${port}\n`);
  sb.push(`username: ${user}\n`);
  sb.push(`password: ${pass}\n`);
  if (payload.length > 0) sb.push(`payload: ${payload}\n`);
  if (options.length > 0 && options !== "{}") sb.push(`options: ${options}\n`);
  return sb.join("").trim();
}
