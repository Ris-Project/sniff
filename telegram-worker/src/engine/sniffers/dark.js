/**
 * Port of DarkTunnelSniffer.kt — Dark Tunnel (.dark):
 * darktunnel:// base64url JSON → AES-CFB(256) → msgpack → AES-CFB(192) →
 * msgpack; per-field "Encrypted*" fields decrypt with the 192-bit key and
 * the IV reset per field. CFB128 is tried before CFB8.
 */
import {
  aesCfb128Decrypt,
  aesCfb8Decrypt,
} from "../aes.js";
import {
  concatBytes,
  contentEquals,
  decodeBase64Flexible,
  hexEncode,
  isMostlyPrintableUtf8,
  removePrefix,
  trimChars,
  utf8Encode,
  utf8Lossy,
  utf8OrNull,
  after,
} from "../bytes.js";
import {
  DecryptionException,
  darkSummaryBuild,
  gsonPretty,
  normalize,
} from "../gson.js";
import { unpackMsgpack } from "../msgpack.js";

export const KEY_256 = utf8Encode("$B&E)H@McQfThWmZq4t7w!z%C*F-JaNd");
export const KEY_192 = utf8Encode("F)J@NcRfUjXn2r4u7x!A%D*G");
export const IV = (() => {
  const hex = "232e39185523184a5723586242200e05";
  const out = new Uint8Array(16);
  for (let i = 0; i < 16; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
})();

export async function sniff(bytes, fileName) {
  try {
    let raw = utf8Lossy(bytes).trim();
    raw = removePrefix(raw, "\uFEFF");
    if (raw.toLowerCase().startsWith("darktunnel://")) raw = after(raw, "://");
    const outerText = utf8Lossy(decodeBase64Flexible(raw));
    let outer;
    try {
      outer = JSON.parse(outerText);
    } catch {
      throw new DecryptionException("Gagal membuka konfigurasi Dark Tunnel: Unexpected token — bukan JSON");
    }
    const lockedValue = outer["encryptedLockedConfig"];
    const locked = lockedValue !== undefined && lockedValue !== null && (typeof lockedValue === "string" || typeof lockedValue === "number" || typeof lockedValue === "boolean")
      ? String(lockedValue)
      : null;
    if (locked === null) {
      throw new DecryptionException("File Dark Tunnel tidak punya field encryptedLockedConfig");
    }

    const lockedBytes = decodeBase64Flexible(locked);
    const unpacked = unpackCfb(lockedBytes, KEY_256);
    if (unpacked === null) {
      throw new DecryptionException("Payload Dark Tunnel tidak valid setelah dekripsi (CFB128/CFB8).");
    }
    const mutable = decryptEncryptedFields(unpacked);

    // Channel-style output: keep the original nested structure with the
    // decrypted locked config inline under "encryptedLockedConfig".
    const output = {};
    for (const [key, value] of Object.entries(outer)) {
      if (key.toLowerCase() !== "encryptedlockedconfig") output[key] = value;
    }
    if (mutable !== null && typeof mutable === "object" && !Array.isArray(mutable)) {
      // LockedAppConfig.Password is device-derived binary noise — dropped
      // exactly like the reference result files.
      const cleaned = {};
      for (const [key, value] of Object.entries(mutable)) {
        if (key === "LockedAppConfig" && value !== null && typeof value === "object" && !Array.isArray(value)) {
          const inner = {};
          for (const [k, v] of Object.entries(value)) {
            if (k !== "Password") inner[k] = v;
          }
          cleaned[key] = inner;
        } else {
          cleaned[key] = value;
        }
      }
      output["encryptedLockedConfig"] = normalize(cleaned);
    } else {
      output["encryptedLockedConfig"] = normalize(mutable);
    }
    const json = gsonPretty(output);

    return {
      ok: true,
      formatName: "Dark Tunnel (.dark)",
      fileName,
      sizeBytes: bytes.length,
      keyInfo: "AES-CFB 256 + 192 (kunci statis app) + MessagePack — semua section terbuka",
      summary: darkSummaryBuild(json),
      prettyJson: json,
      message: null,
      rawPreview: null,
    };
  } catch (e) {
    if (e instanceof DecryptionException) throw e;
    throw new DecryptionException("Gagal membuka konfigurasi Dark Tunnel: " + (e.message || String(e)), e);
  }
}

/** Decrypts with AES-CFB128 then CFB8, returning the first that unpacks. */
function unpackCfb(data, key) {
  for (const plain of cfbCandidates(data, key)) {
    try {
      return unpackMsgpack(plain);
    } catch {
      // wrong mode or wrong feedback size; try the next
    }
  }
  return null;
}

/** Both CFB variants in reference order: CFB128 (full segment) first. */
export function cfbCandidates(data, key) {
  const out = [];
  try {
    out.push(aesCfb128Decrypt(key, IV, data));
  } catch {
    // ignore
  }
  try {
    const cfb8 = aesCfb8Decrypt(key, IV, data);
    if (out.length === 0 || !contentEquals(out[0], cfb8)) out.push(cfb8);
  } catch {
    // ignore
  }
  return out;
}

/**
 * Walks the whole msgpack tree. Every key starting with "Encrypted" whose
 * value is bytes (or a base64 string) is decrypted with the 192-bit key and
 * the IV reset per field. Original key names are preserved.
 */
function decryptEncryptedFields(value) {
  if (value !== null && typeof value === "object" && !Array.isArray(value) && !(value instanceof Uint8Array)) {
    const out = {};
    for (const [rawKey, rawValue] of Object.entries(value)) {
      const key = String(rawKey);
      let encryptedBytes = null;
      if (rawValue instanceof Uint8Array) encryptedBytes = rawValue;
      else if (typeof rawValue === "string") {
        try {
          encryptedBytes = decodeBase64Flexible(rawValue);
        } catch {
          encryptedBytes = null;
        }
      }
      let decrypted;
      if (key.startsWith("Encrypted") && encryptedBytes !== null && encryptedBytes.length > 0) {
        decrypted = openEncryptedField(encryptedBytes);
      } else if (rawValue instanceof Uint8Array && rawValue.length > 0) {
        decrypted = maybeUnpackMsgpack(rawValue);
      } else {
        decrypted = rawValue;
      }
      out[key] = decryptEncryptedFields(decrypted);
    }
    return out;
  }
  if (Array.isArray(value)) return value.map((v) => decryptEncryptedFields(v));
  return value;
}

/** Nested sections packed as binary instead of maps are still opened. */
function maybeUnpackMsgpack(data) {
  try {
    return unpackMsgpack(data);
  } catch {
    return data;
  }
}

/** One layer-3 field: text first (never corrupted), then nested msgpack. */
function openEncryptedField(data) {
  let firstBinary = null;
  for (const plain of cfbCandidates(data, KEY_192)) {
    if (plain.length === 0) continue;
    if (firstBinary === null) firstBinary = plain;
    // 1. Plain text is the normal case — checked FIRST.
    if (isMostlyPrintableUtf8(plain)) {
      return trimChars(utf8Lossy(plain), ["\u0000", " ", "\r", "\n"].join(""));
    }
    // 2. Some variants nest another msgpack document.
    try {
      return unpackMsgpack(plain);
    } catch {
      // try the next CFB mode
    }
  }
  // 3. Binary result: hex, readable and complete.
  return firstBinary !== null ? hexEncode(firstBinary) : data;
}
