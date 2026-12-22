/**
 * Port of ZivSniffer.kt — ZIVPN Tunnel (.ziv), scheme H1:
 * base64(salt) . base64(nonce) . base64(ciphertext+tag); key =
 * PBKDF2-HMAC-SHA256(password, salt, 1000 iterations, 16 bytes); payload is
 * AES-128-GCM. Plaintext is XML with <entry key="k">v</entry> or JSON.
 */
import { aesGcmDecrypt } from "../aes.js";
import { pbkdf2 } from "@noble/hashes/pbkdf2";
import { sha256 } from "@noble/hashes/sha2";
import { base64DecodeStrict, splitJvm, utf8Lossy } from "../bytes.js";
import { DecryptionException, gsonPretty, primitiveAsString } from "../gson.js";

const PASSWORDS = [
  "SecurePart1SecurePart2SecurePart3SecurePart4SecurePart5",
  "fubvx788b46v",
  "fubvx788B4mev",
  "zivpn",
  "ZIVPN",
  "com.zi.zivpn",
  "zi.zivpn",
];

const ENTRY = /<entry key="([^"]*)">([^<]*)<\/entry>/g;

export async function sniff(bytes, fileName) {
  const content = utf8Lossy(bytes).trim();
  const parts = splitJvm(content, ".");
  if (parts.length !== 3) {
    throw new DecryptionException("Struktur file ZIVPN tidak dikenali (butuh salt.nonce.ciphertext)");
  }

  let salt;
  let nonce;
  let ctMac;
  try {
    salt = base64DecodeStrict(parts[0]);
    nonce = base64DecodeStrict(parts[1]);
    ctMac = base64DecodeStrict(parts[2]);
  } catch (e) {
    throw new DecryptionException("Bagian base64 file ZIVPN tidak valid", e);
  }

  for (const pw of PASSWORDS) {
    try {
      const key = pbkdf2HmacSha256(new TextEncoder().encode(pw), salt, 1000, 16);
      const plain = aesGcmDecrypt(key, nonce, ctMac);
      const text = utf8Lossy(plain);

      // The plaintext is normally a JSON object; some exports use a Java
      // properties XML. Both are fully extracted.
      const rows = [];
      let prettyJson;
      const trimmed = text.trim();
      if (trimmed.startsWith("{")) {
        const element = JSON.parse(trimmed);
        prettyJson = gsonPretty(element);
        flattenJson(element, "", rows);
      } else {
        const fields = {};
        for (const m of text.matchAll(ENTRY)) {
          fields[m[1]] = m[2];
        }
        if (Object.keys(fields).length === 0) {
          throw new DecryptionException(
            "Isi file ZIVPN terbuka tapi formatnya tidak dikenali (bukan JSON/XML config)"
          );
        }
        prettyJson = gsonPretty(fields);
        for (const [k, v] of Object.entries(fields)) rows.push([k, v]);
      }

      return {
        ok: true,
        formatName: "ZIVPN Tunnel (.ziv)",
        fileName,
        sizeBytes: bytes.length,
        keyInfo: `PBKDF2 + AES-128-GCM (password: ${pw})`,
        summary: rows.slice(0, 200),
        prettyJson,
        message: null,
        rawPreview: null,
      };
    } catch (e) {
      if (e instanceof DecryptionException) throw e;
      // Wrong password -> GCM tag mismatch; try the next one.
    }
  }
  throw new DecryptionException(
    "Semua password ZIVPN yang dikenal gagal (verifikasi GCM). File ini mungkin " +
      "dibuat oleh versi ZIVPN dengan password baru."
  );
}

/** Port of Crypto.pbkdf2HmacSha256 (U_c = PRF(U_{c-1}) chain). */
function pbkdf2HmacSha256(password, salt, iterations = 1000, dkLen = 16) {
  return pbkdf2(sha256, password, salt, { c: iterations, dkLen });
}

/** Flattens the decrypted JSON config into ordered summary rows. */
function flattenJson(element, prefix, rows) {
  if (element === null || element === undefined) return;
  if (Array.isArray(element)) {
    element.forEach((child, index) => flattenJson(child, `${prefix}[${index}]`, rows));
    return;
  }
  if (typeof element === "object") {
    for (const [key, child] of Object.entries(element)) {
      flattenJson(child, prefix === "" ? key : `${prefix}.${key}`, rows);
    }
    return;
  }
  const value = primitiveAsString(element);
  if (value.trim().length > 0) rows.push([prefix, value.slice(0, 2000)]);
}
