/**
 * Port of HttpCustomSniffer.kt — HTTP Custom legacy sniffer covering every
 * pre-HCX4 generation:
 *  1. build-810 container (a.xy/uv): char-map + 11-byte XOR -> hex -> ChaCha20
 *     (original 64-bit counter layout, seek 64) with table key #5; slot
 *     stream key #1; metadata/protections key #7 with dynamic nonce.
 *  2. cfg.content: same outer envelope; slot stream AES-128-ECB (rst keys)
 *     over an XOR-transformed base64 payload, or ChaCha with any table key.
 *  3. Ancient obfuscated files: rotating CJK XOR into base64 + AES-128-ECB
 *     with SHA-1(key)[0..15].
 */
import { aesEcbDecryptNoPad, stripPkcs7Soft } from "../aes.js";
import { legacyXor } from "../chacha.js";
import { sha1 } from "@noble/hashes/sha1";
import {
  base64DecodeMime,
  base64DecodeStrict,
  concatBytes,
  decodeBase64Flexible,
  hexDecode,
  hexEncode,
  latin1Decode,
  latin1Encode,
  splitJvm,
  trimEndChars,
  utf8Encode,
  utf8Lossy,
  utf8OrNull,
} from "../bytes.js";
import { DecryptionException, gsonPretty, normalize, primitiveAsString } from "../gson.js";

// Ancient AES-ECB generation key strings (kept for old exports).
const DEFAULT_KEYS = [
  "hc_reborn___7", "hc_reborn_tester", "hc_reborn_tester_5",
  "hc_reborn_7", "hc_reborn_6", "hc_reborn_5", "hc_reborn_4",
  "hc_reborn_3", "hc_reborn_2", "hc_reborn_1", "hc_reborn10",
  "hc_reborn9", "hc_reborn8", "hc_reborn7", "keY_secReaT_hc",
  "keY_secReaT_hc1", "keY_secReaT_hc2", "keY_secReaT_hc_reborn",
  "keY_secReaT_hc_reborn1", "keY_secReaT_hc_2",
  "keY_secReaT_hc_reborn3", "keY_secReaT_hc_reborn4",
  "keY_secReaT_hc_reborn5", "keY_secReaT_hc_reborn6",
  "keY_secReaT_te4Z9", "keY_secReaT_te4Z10", "keY_secReaT_te4Z11",
  "keY_secReaT_e",
];

const FIELD_NAMES = [
  "payload", "proxy", "lockAllConfig", "blockedByRoot", "expiryTime",
  "noteEnabled", "notes", "sshField", "mobileDataAndLockProvider",
  "unlockUserAndPass", "ovpnConfig", "ovpnUserAndPass", "sni",
  "unlockUserAndPass2", "unknown14", "blockedByHwid", "cloudconfig",
  "psiphon", "name", "blockArea", "connectionMode", "blockedByPassword",
  "unknown22", "extraSniffer", "unknown24", "v2rayEnabled", "v2rayConfig",
  "version", "slowdnsEnabled", "slowdnsServer", "slowdnsPublickey",
  "dnsResolver",
];

/** 11-byte outer obfuscation key (the file's unicode obfuscation). */
const OUTER_XOR_KEY = hexDecode("e382e4b8adc386f09f9293");

/** Static legacy ChaCha20 nonce (8 bytes of 0xdb). */
const STATIC_NONCE = new Uint8Array(8).fill(0xdb);

/** The HTTP Custom ChaCha20 key table: #5 container, #1 slots, #7 fields. */
const CHACHA_KEYS = [
  "2be4342943c6f91ff58987f41a1aafd179eeb4e053f5cea55b11d6a7db58bd7d",
  "3380aa278b744ba5b529a7f32fa803e48749280dae378345d9b526cf1dbce372",
  "cea9305c95168b162a335b137c61983b8df54e6375da01136547890f14c5fac3",
  "4beeace0e42bae8f29470cf40cf2dfacd5f4e1f751912bf52e803c8c85792193",
  "f8e5f6ebea90558eb32229da24fd0fb7d813091dafe89bb2954fda33b4c60f63",
  "81342f558a6273bac4548d473f54c4ffc7c41747dee81369acab9c787d41ab9c",
  "45635e6fc70486e2fd10d3c2b4780f02d0b4c5f4aa929fc54f86bb8fa4417944",
  "3d632a251c9820f2baf83e15498d27548fc67921cb437f8ce48505989378adea",
].map((k) => hexDecode(k));

/** rst AES keys for the newer legacy cfg.content generation. */
const RST_KEYS = [
  "JN1k3YHc2.6_v235", "JN1k3YHc_2.7_v71", "JN1k3YHc2.7.ps69",
  "JN1k3YHc2.7.6950", "Jn1K3yHc2.8.ps08", "Jn1K3yHc2.9.ps6c",
  "Zk:L7>WKaiK*s9>D", "!<f!&WIlM**R.B0X", "b4a5opinx2uloec6",
];

/** JKL byte-table for nested base64 slots. */
const JKL_OLD = hexDecode("d5d4d3d2d1d0cfcecdccbdbcbbbab9b8b7b6b5b4");
const JKL_NEW = hexDecode("08090a0b0c0d0e0f1111050403020100fffefdfc");

const BRAILLE =
  "⠁⠃⠉⠙⠑⠋⠛⠓⠊⠚⠅⠇⠍⠝⠕⠏⠟⠗⠎⠞⠥⠧⠺⠭⠽⠵⠼⠁⠼⠃⠼⠉⠼⠙⠼⠑⠼⠋⠼⠛⠼⠓⠼⠊⠼⠚";

const XOR_CHARS = [
  "。", "〃", "〄", "々", "〆", "〇", "〈", "〉", "《", "》",
  "「", "」", "『", "』", "【", "】", "〒", "〓", "〔", "〕",
];

const NUMERIC_PAIRS = /(-?\d+)\.(-?\d+)/g;
const SSH_CRED = /^(.+):([\d-]+)@(.+):(.+)$/;
const CRED = /^([^:]+):(.+)$/;

export async function sniff(bytes, fileName) {
  const errors = [];

  // Generation 1 & 2 share the outer envelope; generation 3 is standalone.
  const outer = outerJson(bytes);
  if (outer !== null) {
    if (isObject(outer["a"])) {
      try {
        return await legacy810(outer, bytes, fileName);
      } catch (e) {
        errors.push(`kontainer 810: ${e.message}`);
      }
    }
    if (isObject(outer["cfg"])) {
      try {
        return await legacyContent(outer, bytes, fileName);
      } catch (e) {
        errors.push(`kontainer content: ${e.message}`);
      }
    }
    errors.push("envelope luar terbuka tapi struktur dalam tidak dikenal");
  } else {
    errors.push("bukan envelope ChaCha legacy (XOR luar gagal)");
  }

  // Generation 3: CJK obfuscation + AES-ECB key list.
  try {
    return await ancientCjk(bytes, fileName);
  } catch (e) {
    errors.push(`generasi CJK/AES: ${e.message}`);
  }

  throw new DecryptionException(
    "Semua generasi lama HTTP Custom sudah dicoba tanpa hasil:\n" +
      errors.map((e) => `• ${e}`).join("\n") +
      "\n\nFile kemungkinan format HCX1/HCCFG/HCX4 modern — mesin modern sudah " +
      "dicoba otomatis sebelumnya; coba kirim file .hc asli (bukan screenshot/text)."
  );
}

function isObject(value) {
  return value !== null && value !== undefined && typeof value === "object" && !Array.isArray(value);
}

function stringOrNull(obj, key) {
  const value = obj?.[key];
  if (typeof value === "string" || typeof value === "number" || typeof value === "boolean") {
    return primitiveAsString(value);
  }
  return null;
}

// ---------------------------------------------------------------------------
// Outer envelope shared by generations 1 and 2
// ---------------------------------------------------------------------------

function outerJson(bytes) {
  const text = utf8OrNull(bytes);
  if (text === null || text.length === 0) return null;
  const mapped = new Uint8Array(text.length);
  for (let index = 0; index < text.length; index++) {
    const code = text.charCodeAt(index);
    if (code > 0xff) return null;
    mapped[index] = code & 0xff;
  }
  const xored = new Uint8Array(mapped.length);
  for (let i = 0; i < mapped.length; i++) {
    xored[i] = mapped[i] ^ OUTER_XOR_KEY[i % OUTER_XOR_KEY.length];
  }
  const hexText = latin1Decode(xored);
  if (hexText.length === 0) return null;
  for (const c of hexText) {
    if (!"0123456789abcdefABCDEF".includes(c)) return null;
  }
  let ciphertext;
  try {
    ciphertext = hexDecode(hexText);
  } catch {
    return null;
  }
  if (ciphertext.length <= 16) return null;
  const plain = legacyXor(
    CHACHA_KEYS[5],
    STATIC_NONCE,
    64,
    ciphertext.subarray(0, ciphertext.length - 16)
  );
  try {
    const root = JSON.parse(utf8Lossy(plain));
    return isObject(root) ? root : null;
  } catch {
    return null;
  }
}

/** ChaCha20 original-layout stream used everywhere in legacy files. */
function chaChaText(hexValue, key, nonce) {
  let ct;
  try {
    ct = hexDecode(hexValue ?? "");
  } catch {
    return null;
  }
  if (ct.length <= 16) return null;
  const plain = legacyXor(key, nonce, 64, ct.subarray(0, ct.length - 16));
  return utf8OrNull(plain);
}

// ---------------------------------------------------------------------------
// Generation 1: build-810 (a.xy)
// ---------------------------------------------------------------------------

async function legacy810(outer, bytes, fileName) {
  const container = outer["a"];
  const ciphertext = stringOrNull(container, "xy");
  if (ciphertext === null) throw new DecryptionException("kontainer 810 tanpa field xy");
  const uv = stringOrNull(container, "uv");
  const delimiter = uv !== null && uv !== "" ? uv : null;
  if (delimiter === null) throw new DecryptionException("kontainer 810 tanpa delimiter uv");

  const password = chaChaText(stringOrNull(outer, "e") ?? "", CHACHA_KEYS[7], STATIC_NONCE) ?? "";
  const hwid = chaChaText(stringOrNull(container, "bb") ?? "", CHACHA_KEYS[7], STATIC_NONCE) ?? "";
  const provider = chaChaText(stringOrNull(container, "ed") ?? "", CHACHA_KEYS[7], STATIC_NONCE) ?? "";
  const area = chaChaText(stringOrNull(container, "fe") ?? "", CHACHA_KEYS[7], STATIC_NONCE) ?? "";

  const nonce = dynamicNonce(password, hwid, provider, area);
  const slotStream = chaChaText(ciphertext, CHACHA_KEYS[1], STATIC_NONCE);
  if (slotStream === null || slotStream === "") {
    throw new DecryptionException("slot stream kontainer 810 gagal dibuka");
  }
  const rawSlots = splitJvm(slotStream, delimiter);
  if (rawSlots.length !== 32) {
    throw new DecryptionException(`slot kontainer 810 = ${rawSlots.length}, bukan 32`);
  }

  const config = {};
  rawSlots.forEach((raw, index) => {
    if (index === 22 || index === 24) return; // unknown semantics
    config[FIELD_NAMES[index] ?? `field_${index}`] = decodeSlot(raw, index, nonce);
  });
  return buildOutcome(
    config,
    bytes,
    fileName,
    { password, hwid, provider, area },
    "HTTP Custom build 810 — ChaCha20 (kunci tabel #5/#1/#7)"
  );
}

// ---------------------------------------------------------------------------
// Generation 2: cfg.content (rstKeys AES / ChaCha)
// ---------------------------------------------------------------------------

async function legacyContent(outer, bytes, fileName) {
  const cfg = outer["cfg"];
  const encrypted = stringOrNull(cfg, "content");
  if (encrypted === null) throw new DecryptionException("kontainer content tanpa field content");
  const delimiter = stringOrNull(cfg, "uv") ?? "[splitConfig]";

  const protections = {};
  for (const [source, target] of [["b", "hwid"], ["f", "area"]]) {
    const value = stringOrNull(outer, source) ?? stringOrNull(cfg, source) ?? "";
    if (value.length > 0) {
      const decoded = chaChaText(value, CHACHA_KEYS[7], STATIC_NONCE);
      if (decoded !== null) protections[target] = decoded;
    }
  }

  let plain = null;
  // rst AES path: XOR-transformed base64 -> AES-128-ECB
  outerLoop: for (const key of RST_KEYS) {
    let transformed;
    try {
      const contentBytes = utf8Encode(encrypted);
      transformed = new Uint8Array(contentBytes.length);
      for (let i = 0; i < contentBytes.length; i++) {
        transformed[i] = contentBytes[i] ^ ((i % 20) + 2);
      }
    } catch {
      continue outerLoop;
    }
    let decoded;
    try {
      decoded = base64DecodeStrictBytes(transformed);
    } catch {
      continue outerLoop;
    }
    if (decoded.length % 16 !== 0 || decoded.length === 0) continue outerLoop;
    let aes;
    try {
      aes = aesEcbDecryptNoPad(latin1Encode(key), decoded);
    } catch {
      continue outerLoop;
    }
    const unpadded = stripPkcs7Soft(aes);
    const text = utf8OrNull(unpadded);
    if (text === null) continue outerLoop;
    if (text.includes(delimiter)) {
      plain = text;
      break outerLoop;
    }
  }
  // ChaCha fallback: hex ciphertext with any table key.
  if (plain === null) {
    for (const key of CHACHA_KEYS) {
      const text = chaChaText(encrypted, key, STATIC_NONCE);
      if (text === null) continue;
      if (text.includes(delimiter)) {
        plain = text;
        break;
      }
    }
  }
  if (plain === null) {
    throw new DecryptionException("slot stream kontainer content gagal dibuka (AES + ChaCha)");
  }

  // Protection material drives the per-slot dynamic nonce.
  const password = "";
  const hwid = protections["hwid"] ?? "";
  const provider = protections["provider"] ?? "";
  const area = protections["area"] ?? "";
  const nonce = dynamicNonce(password, hwid, provider, area);

  const config = {};
  let index = 0;
  for (const token of splitJvm(plain, delimiter)) {
    if (token === "") continue;
    let value = decodeField(token, nonce, true);
    if (index === 7) value = sshCredentials(value);
    if (index === 11) value = plainCredentials(value);
    config[FIELD_NAMES[index] ?? `field_${index}`] = maybeJson(value);
    index++;
  }
  return buildOutcome(
    config,
    bytes,
    fileName,
    protections,
    "HTTP Custom legacy content — AES-ECB rst + ChaCha20 (kunci tabel)"
  );
}

/** Java Base64.getDecoder().decode(bytes) on already-transformed bytes. */
function base64DecodeStrictBytes(bytes) {
  let text = "";
  for (let i = 0; i < bytes.length; i++) text += String.fromCharCode(bytes[i]);
  return base64DecodeStrict(text);
}

// ---------------------------------------------------------------------------
// Generation 3: ancient CJK obfuscation + AES-ECB
// ---------------------------------------------------------------------------

async function ancientCjk(bytes, fileName) {
  const candidates = {};
  const strict = strictDeobfuscate(bytes);
  if (strict !== null) candidates["deobfuscated"] = strict;
  const lenient = lenientDeobfuscate(bytes);
  if (lenient !== null) candidates["deobfuscated-lenient"] = lenient;
  candidates["raw"] = bytes;
  const repaired = repairMojibake(bytes);
  if (repaired !== null) {
    candidates["repaired"] = repaired;
    const repairedStrict = strictDeobfuscate(repaired);
    if (repairedStrict !== null) candidates["repaired-deobfuscated"] = repairedStrict;
  }

  let lastError = null;
  for (const encrypted of Object.values(candidates)) {
    if (encrypted.length < 16) continue;
    for (const key of DEFAULT_KEYS) {
      let plainText = null;
      try {
        const plain = aesEcbDecryptNoPad(sha116(key), encrypted);
        plainText = decodePlaintext(plain);
      } catch (e) {
        lastError = e.message;
        plainText = null;
      }
      if (plainText === null) continue;
      if (!plainText.includes("[splitConfig]")) continue;
      const fields = splitJvm(trimEndChars(plainText, "\u0000"), "[splitConfig]");
      const mapped = {};
      FIELD_NAMES.forEach((name, i) => {
        if (i < fields.length) mapped[name] = fields[i];
      });
      if (fields.length > FIELD_NAMES.length) {
        mapped["extraFields"] = fields.slice(FIELD_NAMES.length);
      }
      return buildOutcome(mapped, bytes, fileName, {}, `HTTP Custom CJK-AES (kunci: ${key})`);
    }
  }
  throw new DecryptionException(lastError ?? "tidak ada kunci CJK/AES yang cocok");
}

/** Port of SniffEngine.repairMojibake (re-shared with the legacy CJK path). */
function repairMojibake(bytes) {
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

// ---------------------------------------------------------------------------
// Slot decoding
// ---------------------------------------------------------------------------

function decodeSlot(raw, index, nonce) {
  let value = raw;
  if (isHexToken(raw)) {
    const decoded = chaChaText(raw, CHACHA_KEYS[7], nonce);
    if (decoded !== null && decoded !== "") value = decoded;
  }
  value = decodeNestedBase64(value);
  if (index === 7) value = sshCredentials(value);
  if (index === 11) value = plainCredentials(value);
  return maybeJson(value);
}

function isHexToken(value) {
  if (value.length < 16) return false;
  for (const c of value) {
    if (!"0123456789abcdefABCDEF".includes(c)) return false;
  }
  return true;
}

/** Nested base64 slot: b64 -> JKL XOR -> b64. */
function decodeNestedBase64(input) {
  if (input.length === 0) return input;
  const padded = input + "=".repeat((4 - (input.length % 4)) % 4);
  let data;
  try {
    data = base64DecodeStrict(padded);
  } catch {
    return input;
  }
  for (const key of [JKL_OLD, JKL_NEW]) {
    const xored = new Uint8Array(data.length);
    for (let i = 0; i < data.length; i++) xored[i] = data[i] ^ key[i % key.length];
    const inner = utf8OrNull(xored);
    if (inner === null) continue;
    let decoded;
    try {
      const innerPadded = inner + "=".repeat((4 - (inner.length % 4)) % 4);
      decoded = base64DecodeStrict(innerPadded);
    } catch {
      continue;
    }
    const text = utf8OrNull(decoded);
    if (text !== null) return text;
  }
  return input;
}

/** Per-field ChaCha decode for the cfg.content generation (all table keys). */
function decodeField(value, nonce, isNew) {
  if (
    value === "" || value === "true" || value === "false" ||
    value === "lifeTime" || value === "[splitPsiphon][splitPsiphon]"
  ) {
    return value;
  }
  const candidates = [];
  if (value.length % 2 === 0) {
    try {
      candidates.push(hexDecode(value));
    } catch {
      // not hex
    }
  }
  if (isNew) {
    candidates.push(latin1Encode(value));
    candidates.push(utf8Encode(value));
  }
  const keys = isNew ? CHACHA_KEYS : [CHACHA_KEYS[7]];
  const seen = new Set();
  for (const record of candidates) {
    const sig = record.join(",");
    if (seen.has(sig)) continue;
    seen.add(sig);
    if (record.length <= 16) continue;
    for (const key of keys) {
      try {
        const decoded = legacyXor(key, nonce, 64, record.subarray(0, record.length - 16));
        const text = utf8OrNull(decoded);
        if (text === null) continue;
        for (const jkl of isNew ? [true, false] : [false]) {
          const transformed = jklDecode(text, jkl);
          if (transformed !== text) return transformed;
        }
        if (
          readable(text) &&
          (["HTTP", "@", ":", "{"].some((marker) => text.includes(marker)) || isAllLetterOrDigit(text))
        ) {
          return text;
        }
      } catch {
        // try the next candidate
      }
    }
  }
  for (const jkl of isNew ? [true, false] : [false]) {
    const transformed = jklDecode(value, jkl);
    if (transformed !== value) return transformed;
  }
  return value;
}

function isAllLetterOrDigit(text) {
  for (const c of text) {
    if (!(/[\p{L}\p{Nd}]/u.test(c))) return false;
  }
  return text.length > 0;
}

/** JKL nested base64 XOR (old and new byte tables). */
function jklDecode(value, isNew) {
  try {
    const record = base64DecodeStrict(value + "=".repeat((4 - (value.length % 4)) % 4));
    const key = isNew ? JKL_NEW : JKL_OLD;
    const decoded = new Uint8Array(record.length);
    for (let i = 0; i < record.length; i++) decoded[i] = record[i] ^ key[i % key.length];
    const text = utf8Lossy(base64DecodeStrictBytes(decoded));
    return readable(text) ? text : value;
  } catch {
    return value;
  }
}

function readable(value) {
  if (value.length === 0) return false;
  let count = 0;
  const extra = "\r\n\t,.:/@-_[]{}#*$!?=&()%+;'\"<>";
  for (const c of value) {
    if (/[\p{L}\p{Nd}]/u.test(c) || /\s/.test(c) || extra.includes(c)) count++;
  }
  return count * 20 >= value.length * 19;
}

/** Dynamic 8-byte nonce from protection material (password first). */
function dynamicNonce(password, hwid, provider, area) {
  const onlyHwid = hwid.length > 0 && password.length === 0 && provider.length === 0 && area.length === 0;
  const material = onlyHwid
    ? utf8Encode(hwid + hwid)
    : utf8Encode([password, hwid, provider, area].filter((p) => p.length > 0).join(""));
  const nonce = new Uint8Array(STATIC_NONCE);
  for (let i = 0; i < Math.min(8, material.length); i++) nonce[i] = material[i];
  return nonce;
}

/** SSH credential slot: Braille pairs then numeric tuples on host:port. */
function sshCredentials(value) {
  if (value.length === 0) return value;
  let v = value;
  const first = value.length > 0 ? value[0] : " ";
  if (BRAILLE.indexOf(first) >= 0) {
    v = decodeBraille(v) ?? v;
  }
  const match = SSH_CRED.exec(v);
  if (match === null) return v;
  const [user, port, host, pass] = [match[1], match[2], match[3], match[4]];
  return `${user}:${port}@${decodeNumericPairs(host)}:${decodeNumericPairs(pass)}`;
}

/** Generic credential slot (ovpn user:pass). */
function plainCredentials(value) {
  if (value.length === 0) return value;
  const match = CRED.exec(value);
  if (match === null) return value;
  return `${decodeNumericPairs(match[1])}:${decodeNumericPairs(match[2])}`;
}

function decodeNumericPairs(value) {
  const pairs = [...value.matchAll(NUMERIC_PAIRS)];
  if (pairs.length === 0) return value;
  const offset = pairs.length;
  const out = [];
  for (const match of pairs) {
    let first;
    let shift;
    try {
      first = BigInt(match[1]);
      shift = BigInt(match[2]);
      if (
        first > 9223372036854775807n || first < -9223372036854775808n ||
        shift > 9223372036854775807n || shift < -9223372036854775808n
      ) {
        continue;
      }
    } catch {
      continue;
    }
    const exponent = shift - BigInt(offset);
    if (exponent < 0n || exponent > 63n) continue;
    const divisor = 1n << exponent;
    const quotient = (first - BigInt(offset)) / divisor; // truncates toward zero
    const byte = ((quotient % 256n) + 256n) % 256n;
    out.push(Number(byte));
  }
  if (out.length === 0) return value;
  const text = utf8Lossy(new Uint8Array(out));
  return readable(text) ? text : value;
}

function decodeBraille(value) {
  const chars = value.split("");
  if (chars.length % 2 !== 0) return null;
  const out = [];
  let i = 0;
  while (i + 1 < chars.length) {
    const first = BRAILLE.indexOf(chars[i]);
    const second = BRAILLE.indexOf(chars[i + 1]);
    if (first < 0 || second < 0) return null;
    out.push((first * 16 + second) & 0xff);
    i += 2;
  }
  const text = utf8Lossy(new Uint8Array(out));
  return readable(text) ? text : null;
}

function maybeJson(value) {
  if (typeof value !== "string") return value;
  if (!(value.startsWith("{") || value.startsWith("["))) return value;
  try {
    return normalize(JSON.parse(value));
  } catch {
    return value;
  }
}

function buildOutcome(config, bytes, fileName, protections, keyInfo) {
  const document = { format: "HTTP Custom legacy" };
  const filteredProtections = {};
  for (const [key, value] of Object.entries(protections)) {
    if (value !== "") filteredProtections[key] = value;
  }
  if (Object.keys(filteredProtections).length > 0) {
    document["protections"] = filteredProtections;
  }
  document["config"] = config;
  const json = gsonPretty(document);

  const summary = [];
  for (const [key, value] of Object.entries(filteredProtections)) {
    summary.push([`Proteksi ${key}`, value.slice(0, 120)]);
  }
  const interesting = new Set([
    "payload", "proxy", "sni", "sshField", "ovpnUserAndPass", "name",
    "version", "dnsResolver", "slowdnsServer", "expiryTime", "notes",
  ]);
  // LENGKAP: semua slot config non-kosong tampil — payload/proxy/ssh didahulukan,
  // slot lain (v2rayConfig, slowdns, dsb.) menyusul. Tidak ada yang dibuang.
  const textOf = (value) => {
    if (value === null || value === undefined) return "";
    if (typeof value === "string") return value;
    return gsonPretty(value);
  };
  const entries = Object.entries(config)
    .map(([name, value]) => [name, textOf(value)])
    .filter(([, text]) => text.length > 0);
  const first = entries.filter(([name]) => interesting.has(name));
  const rest = entries.filter(([name]) => !interesting.has(name));
  for (const [name, text] of first.concat(rest)) {
    summary.push([name, text.slice(0, 600)]);
  }
  return {
    ok: true,
    formatName: "HTTP Custom (.hc)",
    fileName,
    sizeBytes: bytes.length,
    keyInfo,
    summary,
    prettyJson: json,
    message: null,
    rawPreview: null,
  };
}

// ---------------------------------------------------------------------------
// Generation-3 deobfuscation helpers (CJK)
// ---------------------------------------------------------------------------

export function strictDeobfuscate(contents) {
  const text = utf8OrNull(contents);
  if (text === null || text.length === 0) return null;
  const out = [];
  let index = 0;
  for (const code of text) {
    // for..of iterates code points like Kotlin codePoints()
    const value = code.codePointAt(0) ^ XOR_CHARS[index % XOR_CHARS.length].codePointAt(0);
    if (value > 0xff) return null;
    out.push(value);
    index++;
  }
  try {
    return base64DecodeStrictBytes(new Uint8Array(out));
  } catch {
    return null;
  }
}

export function lenientDeobfuscate(contents) {
  const decodedText = utf8OrNull(contents);
  if (decodedText === null || decodedText.length === 0) return null;
  try {
    const lowBytes = new Uint8Array(decodedText.length);
    for (let index = 0; index < decodedText.length; index++) {
      lowBytes[index] = (decodedText.charCodeAt(index) ^ XOR_CHARS[index % XOR_CHARS.length].codePointAt(0)) & 0xff;
    }
    return base64DecodeMime(latin1Decode(lowBytes));
  } catch {
    return null;
  }
}

function decodePlaintext(plain) {
  let end = 0;
  for (let i = plain.length - 1; i >= 0; i--) {
    if (plain[i] !== 0) {
      end = i + 1;
      break;
    }
  }
  const result = utf8Lossy(plain.slice(0, end));
  if (result.includes("\uFFFD")) return null;
  return result;
}

function sha116(text) {
  return sha1(utf8Encode(text)).slice(0, 16);
}

void concatBytes;
void decodeBase64Flexible;
