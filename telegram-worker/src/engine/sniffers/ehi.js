/**
 * Port of EhiSniffer.kt — HTTP Injector (.ehi):
 * container (Java DataOutputStream layout) → AES-256-CBC (static key, one of
 * six static IVs) → base64(iv2):garbage:base64(l2blob) → AES-128-CBC → XXTEA
 * with master key "null=V5kU5+FFrY\0" → JSON (bypass) or configData layer:
 * custom-base64 → reverse → hex → Argon2id(master key fields, salt) →
 * XChaCha20-Poly1305.
 */
import { xchacha20poly1305 } from "@noble/ciphers/chacha";
import { argon2id } from "@noble/hashes/argon2";
import { aesCbcDecrypt } from "../aes.js";
import {
  concatBytes,
  hexDecode,
  latin1Decode,
  latin1Encode,
  utf8Encode,
  utf8Lossy,
} from "../bytes.js";
import { sha256Bytes } from "../hcnative.js";
import { DecryptionException, gsonPretty, interestingRows } from "../gson.js";
import { hChaCha20 } from "../chacha.js";

const L1_KEY = new Uint8Array([
  0x7e, 0x12, 0x10, -0x09 & 0xff, -0x56 & 0xff, -0x47 & 0xff, 0x56, -0x09 & 0xff,
  -0x5a & 0xff, 0x68, -0x43 & 0xff, -0x5a & 0xff, 0x1b, 0x7f, -0x13 & 0xff, -0x25 & 0xff,
  0x7f, -0x7c & 0xff, -0x53 & 0xff, -0x7c & 0xff, 0x0a, -0x11 & 0xff, -0x73 & 0xff, 0x27,
  -0x4f & 0xff, -0x47 & 0xff, 0x69, 0x6b, 0x65, -0x1d & 0xff, -0x55 & 0xff, 0x6c,
]);
const L2_KEY_STATIC = new Uint8Array([
  -0x4e & 0xff, -0x44 & 0xff, 0x61, 0x7c, 0x32, -0x28 & 0xff, -0x47 & 0xff, -0x15 & 0xff,
  0x19, 0x43, -0x5b & 0xff, 0x01, -0x58 & 0xff, 0x05, 0x1e, -0x16 & 0xff,
]);
const EOO_MASTER_KEY = latin1Encode("null=V5kU5+FFrY\u0000");

const SIDE_IVS = [
  new Uint8Array([0x22, 0x1d, 0x57, 0x23, 0x49, 0x55, 0x5f, 0x1d, 0x11, 0x21, 0x33, 0x23, 0x6b, 0x1f, 0x4a, 0x3f]),
  new Uint8Array([0x55, 0x43, 0x49, 0x4c, 0x53, 0x44, 0x3e, 0x3f, 0x4a, 0x6a, 0x45, 0x39, 0x38, 0x4e, 0x77, 0x6a]),
  new Uint8Array([0x37, 0x4c, 0x25, 0x41, 0x57, 0x5e, 0x4d, 0x53, 0x1a, 0x3c, 0x32, 0x7b, 0x75, 0x43, 0x1e, 0x5f]),
];
const STANDARD_IVS = [
  new Uint8Array([0x2c, 0x5d, 0x11, 0x47, -0x45 & 0xff, -0x53 & 0xff, 0x42, 0x2b, 0x3b, 0x33, 0x4d, 0x4d, 0x23, 0x5f, 0x1a, 0x53]),
  new Uint8Array([0x52, 0x2b, 0x01, 0x43, 0x3a, 0x5e, -0x75 & 0xff, 0x2f, -0x39 & 0xff, 0x54, -0x62 & 0xff, 0x1a, -0x2d & 0xff, 0x68, -0x1b & 0xff, 0x41]),
  new Uint8Array([0x33, 0x7a, 0x10, 0x35, -0x56 & 0xff, -0x13 & 0xff, -0x0d & 0xff, 0x45, -0x74 & 0xff, -0x5f & 0xff, 0x67, -0x17 & 0xff, 0x2d, 0x74, -0x48 & 0xff, 0x39]),
];
const ALL_IVS = SIDE_IVS.concat(STANDARD_IVS);

const CUSTOM_ALPHABET = "RkLC2QaVMPYgGJW/A4f7qzDb9e+t6Hr0Zp8OlNyjuxKcTw1o5EIimhBn3UvdSFXs";

const MASTER_KEY_FIELDS = [
  "configAesKey",
  "configIdentifier",
  "configSalt",
  "configTimestamp",
  "configExpiryTimestamp",
  "lockModes",
  "lockModesHash",
  "configHwid",
  "configLockMobileOperatorId",
];

export async function sniff(bytes, fileName) {
  try {
    const json = await decryptEhi(bytes);
    return {
      ok: true,
      formatName: "HTTP Injector (.ehi)",
      fileName,
      sizeBytes: bytes.length,
      keyInfo: "AES-CBC (kunci statis) + XXTEA + Argon2id + XChaCha20-Poly1305",
      summary: interestingRows(json),
      prettyJson: json,
      message: null,
      rawPreview: null,
    };
  } catch (e) {
    if (e instanceof DecryptionException) throw e;
    throw new DecryptionException("Gagal membuka konfigurasi HTTP Injector: " + (e.message || String(e)), e);
  }
}

// ---------------------------------------------------------------------------
// Binary container
// ---------------------------------------------------------------------------

function parseEhiBytes(fileBytes) {
  let pos = 0;
  const readUtf = () => {
    if (pos + 2 > fileBytes.length) return false;
    const l = ((fileBytes[pos] & 0xff) << 8) | (fileBytes[pos + 1] & 0xff);
    pos += 2;
    if (pos + l > fileBytes.length) return false;
    pos += l;
    return true;
  };
  const skip = (n) => {
    if (pos + n > fileBytes.length) return false;
    pos += n;
    return true;
  };
  if (!readUtf()) return null;
  if (!skip(8)) return null;
  if (!readUtf()) return null;
  if (!skip(8)) return null;
  if (pos + 4 > fileBytes.length) return null;
  const pLen =
    ((fileBytes[pos] & 0xff) << 24) |
    ((fileBytes[pos + 1] & 0xff) << 16) |
    ((fileBytes[pos + 2] & 0xff) << 8) |
    (fileBytes[pos + 3] & 0xff);
  pos += 4;
  if ((pLen | 0) < 0) return null;
  if (!skip(8)) return null;
  if (pos + pLen > fileBytes.length) return null;
  return fileBytes.slice(pos, pos + pLen);
}

// ---------------------------------------------------------------------------
// Custom base64 + XOR layers
// ---------------------------------------------------------------------------

function customB64Decode(encoded) {
  let clean = encoded.split("?").join("");
  const rem = clean.length % 4;
  if (rem !== 0) clean += "=".repeat(4 - rem);
  const table = new Int16Array(256).fill(-1);
  for (let i = 0; i < CUSTOM_ALPHABET.length; i++) {
    table[CUSTOM_ALPHABET.charCodeAt(i)] = i;
  }
  let padded = clean;
  while (padded.endsWith("=")) padded = padded.slice(0, padded.length - 1);
  const out = [];
  let acc = 0;
  let bits = 0;
  for (const c of padded) {
    const code = c.charCodeAt(0);
    if (code > 255) return null;
    const value = table[code];
    if (value < 0) return null;
    acc = (acc << 6) | value;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push((acc >> bits) & 0xff);
    }
  }
  return new Uint8Array(out);
}

function reverseBytesToString(s) {
  const bytes = utf8Encode(s);
  const reversed = new Uint8Array(bytes.length);
  for (let i = 0; i < bytes.length; i++) reversed[i] = bytes[bytes.length - 1 - i];
  return latin1Decode(reversed);
}

function decryptXorLayer(ciphertextStr, key) {
  if (ciphertextStr.trim().length === 0) return ciphertextStr;
  const reversed = reverseBytesToString(ciphertextStr);
  const hexBytesRaw = customB64Decode(reversed);
  if (hexBytesRaw === null) return null;
  let hexStr = latin1Decode(hexBytesRaw);
  if (hexStr.length % 2 !== 0) hexStr = "0" + hexStr;
  let rawBytes;
  try {
    rawBytes = hexDecode(hexStr);
  } catch {
    return null;
  }
  const keyBytes = latin1Encode(key);
  if (keyBytes.length === 0) return null;
  const out = [];
  for (let i = 0; i < rawBytes.length; i++) {
    const xored = (rawBytes[i] ^ keyBytes[i % keyBytes.length]) & 0xff;
    if (xored !== 0) out.push(xored);
  }
  const plaintext = latin1Decode(new Uint8Array(out));
  if (plaintext.length > 0) {
    let badChars = 0;
    for (const c of plaintext) {
      const code = c.charCodeAt(0);
      if (code < 32 && code !== 9 && code !== 10 && code !== 13) badChars++;
    }
    if (badChars / plaintext.length > 0.5) return null;
  }
  return plaintext;
}

function decodeConfigMessage(ciphertextStr) {
  if (ciphertextStr.trim().length === 0) return ciphertextStr;
  let padded = ciphertextStr;
  const rem = padded.length % 4;
  if (rem !== 0) padded += "=".repeat(4 - rem);
  let rawBytes;
  try {
    rawBytes = base64Strict(padded);
  } catch {
    return ciphertextStr;
  }
  const text = utf8Lossy(rawBytes);
  const keyChars = ["E", "H", "I", "M", "S", "G"];
  let out = "";
  for (let i = 0; i < text.length; i++) {
    out += String.fromCharCode(text.charCodeAt(i) ^ keyChars[i % keyChars.length].charCodeAt(0));
  }
  return out;
}

function base64Strict(value) {
  const stripped = value.replace(/=+$/, "");
  const padded = stripped + "=".repeat((4 - (stripped.length % 4)) % 4);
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

// ---------------------------------------------------------------------------
// XXTEA (port of the reference implementation)
// ---------------------------------------------------------------------------

function le32(b, off) {
  return (
    ((b[off] & 0xff) |
      ((b[off + 1] & 0xff) << 8) |
      ((b[off + 2] & 0xff) << 16) |
      ((b[off + 3] & 0xff) << 24)) |
    0
  );
}

function putLe32(out, off, v) {
  out[off] = v & 0xff;
  out[off + 1] = (v >>> 8) & 0xff;
  out[off + 2] = (v >>> 16) & 0xff;
  out[off + 3] = (v >>> 24) & 0xff;
}

export function xxteaDecrypt(data, key) {
  if (data.length === 0) return new Uint8Array(0);
  let d = data;
  const rem = d.length % 4;
  if (rem !== 0) {
    const padded = new Uint8Array(d.length + (4 - rem));
    padded.set(d, 0);
    d = padded;
  }
  const paddedKey = new Uint8Array(16);
  paddedKey.set(key.slice(0, Math.min(16, key.length)), 0);
  const k = [le32(paddedKey, 0), le32(paddedKey, 4), le32(paddedKey, 8), le32(paddedKey, 12)];
  const n = d.length / 4;
  if (n === 0) return new Uint8Array(0);
  const v = new Array(n);
  for (let i = 0; i < n; i++) v[i] = le32(d, i * 4);

  const delta = 0x9e3779b9 | 0;
  const rounds = 6 + Math.floor(52 / n);
  let sum = (rounds * delta) | 0;
  let y = v[0];
  while (sum !== 0) {
    const e = (sum >>> 2) & 3;
    for (let p = n - 1; p >= 1; p--) {
      const z = v[p - 1];
      const mx = (
        (((z >>> 5) ^ (y << 2)) + ((y >>> 3) ^ (z << 4))) ^
        ((sum ^ y) + (k[(p & 3) ^ e] ^ z))
      ) | 0;
      v[p] = (v[p] - mx) | 0;
      y = v[p];
    }
    const z = v[n - 1];
    const mx = (
      (((z >>> 5) ^ (y << 2)) + ((y >>> 3) ^ (z << 4))) ^
      ((sum ^ y) + (k[e] ^ z))
    ) | 0;
    v[0] = (v[0] - mx) | 0;
    y = v[0];
    sum = (sum - delta) | 0;
  }
  const decrypted = new Uint8Array(n * 4);
  for (let i = 0; i < n; i++) putLe32(decrypted, i * 4, v[i]);
  const length = v[n - 1];
  if (length > 0 && length <= n * 4) {
    return decrypted.slice(0, length);
  }
  let end = decrypted.length;
  while (end > 0 && decrypted[end - 1] === 0) end--;
  return decrypted.slice(0, end);
}

// ---------------------------------------------------------------------------
// Master key + second layer
// ---------------------------------------------------------------------------

/** Kotlin/Java value.toString()-style rendering of a JSON value. */
function pyStr(value) {
  if (value === null || value === undefined) return "None";
  if (typeof value === "object") return JSON.stringify(value);
  if (typeof value === "boolean") return value ? "True" : "False";
  if (typeof value === "number") {
    if (Number.isInteger(value) && Math.abs(value) < 9.0e15) return String(value);
    return String(value);
  }
  return String(value);
}

function pyTruthy(value) {
  if (value === null || value === undefined) return false;
  if (typeof value === "object") return true;
  if (typeof value === "string") return value.length > 0;
  if (typeof value === "boolean") return value;
  return value !== 0;
}

/**
 * Master key over ALL metadata fields, always present: missing timestamps
 * count as 0, every other missing field as the empty string, and existing
 * values are Python-str()-styled (True/False).
 */
function generateMasterKey(config) {
  let sb = "";
  for (const key of MASTER_KEY_FIELDS) {
    const value = config[key];
    const isTimestamp = key === "configTimestamp" || key === "configExpiryTimestamp";
    sb += pyStr(
      value === null || value === undefined ? (isTimestamp ? 0 : "") : value
    );
  }
  return sha256Bytes(utf8Encode(sb));
}

function argon2idKey(secret, salt, timeCost, memoryCostKiB, parallelism, hashLen) {
  return argon2id(secret, salt, {
    t: timeCost,
    m: memoryCostKiB,
    p: parallelism,
    dkLen: hashLen,
    maxmem: 2 ** 31,
  });
}

function xChaCha20Poly1305Open(key, nonce24, aad, ciphertextWithTag) {
  const subkey = hChaCha20(key, nonce24.subarray(0, 16));
  const nonce12 = new Uint8Array(12);
  nonce12.set(nonce24.subarray(16, 24), 4);
  const cipher = xchacha20poly1305(subkey, nonce12, aad);
  return cipher.decrypt(ciphertextWithTag);
}

// ---------------------------------------------------------------------------
// Field cleanup
// ---------------------------------------------------------------------------

function tryNestedJsonParse(rawStr) {
  const startIdx = rawStr.indexOf("{");
  const endIdx = rawStr.lastIndexOf("}");
  if (startIdx === -1 || endIdx === -1 || endIdx <= startIdx) return null;
  let parsed;
  try {
    parsed = JSON.parse(rawStr.slice(startIdx, endIdx + 1));
  } catch {
    return null;
  }
  if (typeof parsed === "string") {
    try {
      return JSON.parse(parsed);
    } catch {
      return parsed;
    }
  }
  return parsed;
}

function cleanInnerFields(config, saltKey) {
  const cleaned = {};
  for (const [key, value] of Object.entries(config)) {
    const valStr = typeof value === "string" ? value : null;
    if (valStr === null || valStr.trim().length === 0) {
      cleaned[key] = value;
      continue;
    }
    let decrypted = null;
    try {
      decrypted = key === "configMessage" ? decodeConfigMessage(valStr) : decryptXorLayer(valStr, saltKey);
    } catch {
      decrypted = null;
    }
    if (decrypted !== null && decrypted !== "") {
      cleaned[key] = decrypted;
    } else if (key === "overwriteServerData") {
      cleaned[key] = value;
    }
  }
  return cleaned;
}

// ---------------------------------------------------------------------------
// Main entry
// ---------------------------------------------------------------------------

async function decryptEhi(fileBytes) {
  const payload = parseEhiBytes(fileBytes);
  if (payload === null || payload.length === 0) {
    throw new DecryptionException("Gagal memparsing struktur file EHI");
  }

  let config = null;
  let isBypass = false;

  for (const [idx, iv] of ALL_IVS.entries()) {
    let l1Dec;
    try {
      l1Dec = aesCbcDecrypt(L1_KEY, iv, payload);
    } catch {
      continue;
    }
    const parts = splitJvm(latin1Decode(l1Dec), ":");
    if (parts.length < 3) continue;

    let iv2;
    try {
      iv2 = base64Strict(parts[0]);
    } catch {
      continue;
    }
    let garbageRaw;
    try {
      garbageRaw = base64Strict(parts[2]);
    } catch {
      continue;
    }
    let garbage;
    try {
      garbage = aesCbcDecrypt(L2_KEY_STATIC, iv2, garbageRaw);
    } catch {
      continue;
    }
    const finalRaw = xxteaDecrypt(garbage, EOO_MASTER_KEY);
    let startIdx = -1;
    for (let i = 0; i < finalRaw.length; i++) {
      if (finalRaw[i] === 0x7b) {
        startIdx = i;
        break;
      }
    }
    if (startIdx < 0) continue;
    let parsed;
    try {
      parsed = JSON.parse(utf8Lossy(finalRaw.slice(startIdx, finalRaw.length)));
    } catch {
      continue;
    }
    if (parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)) {
      config = parsed;
      isBypass = idx < SIDE_IVS.length;
      break;
    }
  }

  if (config === null) {
    throw new DecryptionException(
      "Dekripsi layer pertama EHI gagal (signature IV tidak dikenal)."
    );
  }

  const configSalt = typeof config["configSalt"] === "string" ? config["configSalt"] : null;
  const targetSalt = configSalt !== null && configSalt !== "" ? configSalt : "EVZJNI";

  let parsedFinal;
  if (isBypass) {
    parsedFinal = config;
  } else {
    const targetData = typeof config["configData"] === "string" ? config["configData"] : null;
    if (targetData === null) {
      throw new DecryptionException("File EHI tidak punya configData");
    }
    const aaaResult = decryptXorLayer(targetData, targetSalt);
    if (aaaResult === null) {
      throw new DecryptionException("Dekripsi xor layer configData gagal");
    }

    let rawPayload;
    try {
      rawPayload = base64Strict(aaaResult);
    } catch {
      throw new DecryptionException("Payload kedua EHI bukan base64 yang valid");
    }
    if (rawPayload.length <= 50) {
      throw new DecryptionException("Payload kedua EHI terlalu pendek");
    }

    const timeCost = le32(rawPayload, 1) >>> 0;
    const memoryCost = le32(rawPayload, 5) >>> 0;
    const parallelism = rawPayload[9] & 0xff;

    const salt = rawPayload.slice(0x0a, 0x1a);
    const nonce = rawPayload.slice(0x1a, 0x32);
    const aad = rawPayload.slice(0, 0x1a);

    const masterKey = generateMasterKey(config);
    const argonKey = argon2idKey(masterKey, salt, timeCost, memoryCost, parallelism, 32);

    let decryptedJsonBytes;
    try {
      decryptedJsonBytes = xChaCha20Poly1305Open(
        argonKey,
        nonce,
        aad,
        rawPayload.slice(0x32, rawPayload.length)
      );
    } catch {
      throw new DecryptionException(
        "Dekripsi XChaCha20-Poly1305 gagal (metadata master key tidak cocok)."
      );
    }
    try {
      parsedFinal = JSON.parse(utf8Lossy(decryptedJsonBytes));
    } catch {
      throw new DecryptionException("Hasil dekripsi EHI bukan JSON yang valid");
    }
    if (parsedFinal === null || typeof parsedFinal !== "object" || Array.isArray(parsedFinal)) {
      throw new DecryptionException("Hasil dekripsi EHI bukan JSON yang valid");
    }
  }

  const cleanedFinalJson = cleanInnerFields(parsedFinal, targetSalt);

  for (const jsonField of ["v2rRawJson", "overwriteServerData"]) {
    const raw = cleanedFinalJson[jsonField];
    if (typeof raw === "string") {
      const parsedObj = tryNestedJsonParse(raw);
      if (parsedObj !== null) cleanedFinalJson[jsonField] = parsedObj;
    }
  }

  return gsonPretty(cleanedFinalJson);
}

/** Kotlin/Java String.split(literal): trailing empty strings removed. */
function splitJvm(s, sep) {
  const parts = s.split(sep);
  while (parts.length > 0 && parts[parts.length - 1] === "") parts.pop();
  return parts;
}

void pyTruthy;
void concatBytes;
void hexDecode;
