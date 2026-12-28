/**
 * Port of HatSniffer.kt — HA Tunnel Plus (.hat): base64 of AES-128-ECB
 * blocks with either the app's direct key or SHA-1("8515D40BD04D8C97")[0..16].
 * profilev5 inner fields are XOR-obfuscated base64 and get decoded.
 */
import { aesEcbDecryptNoPad, stripPkcs7Soft } from "../aes.js";
import { sha1 } from "@noble/hashes/sha1";
import {
  base64DecodeMime,
  base64DecodeStrict,
  latin1Encode,
  utf8Lossy,
} from "../bytes.js";
import { DecryptionException, gsonPretty, interestingRows } from "../gson.js";

const HAT_IMPORT_KEY = "8515D40BD04D8C97";

/** Direct AES-128 key shipped inside newer HA Tunnel builds. */
const HAT_AES_KEY = base64DecodeStrict("zbNkuNCGSLivpEuep3BcNA==");

/** XOR password applied to base64 profilev5 fields. */
const V5_XOR_PASSWORD = "**rVg7EkL~c2`D[aNn";
const V5_FIELDS = ["connection_mode", "custom_payload", "custom_host", "custom_sni"];

export async function sniff(bytes, fileName) {
  const text = utf8Lossy(bytes).trim();
  let ciphertext;
  try {
    ciphertext = base64DecodeMime(text);
  } catch (e) {
    throw new DecryptionException("Isi file HA Tunnel bukan base64 yang valid", e);
  }
  if (ciphertext.length === 0 || ciphertext.length % 16 !== 0) {
    throw new DecryptionException("Panjang payload HA Tunnel tidak kelipatan 16 byte");
  }

  let plain = null;
  let usedKey = "";
  // 1. Newer builds: direct AES key.
  try {
    const candidate = aesEcbDecryptNoPad(HAT_AES_KEY, ciphertext);
    const unpadded = stripPkcs7Soft(candidate);
    const result = utf8Lossy(unpadded);
    if (result.length > 0 && !result.includes("\uFFFD")) {
      plain = unpadded;
      usedKey = "AES-128-ECB (kunci langsung app)";
    }
  } catch {
    // ignore
  }
  // 2. Classic builds: SHA-1(import key)[0..16].
  if (plain === null) {
    const keyDigest = sha1(latin1Encode(HAT_IMPORT_KEY));
    try {
      const candidate = aesEcbDecryptNoPad(keyDigest.slice(0, 16), ciphertext);
      const unpadded = stripPkcs7Soft(candidate);
      const result = utf8Lossy(unpadded);
      if (result.length > 0 && !result.includes("\uFFFD")) {
        plain = unpadded;
        usedKey = "AES-128-ECB (kunci turunan SHA-1, statis app)";
      }
    } catch {
      // ignore
    }
  }
  if (plain === null) {
    throw new DecryptionException(
      "Dekripsi HA Tunnel gagal — kedua kunci (langsung + turunan SHA-1) tidak cocok " +
        "atau file korup."
    );
  }
  const result = utf8Lossy(plain);

  // profilev5 inner fields are XOR-obfuscated base64 — decode them.
  let pretty;
  try {
    const element = JSON.parse(result);
    decodeProfileV5(element);
    pretty = gsonPretty(element);
  } catch {
    pretty = gsonPretty({ format: "HA Tunnel Plus", content: result });
  }

  return {
    ok: true,
    formatName: "HA Tunnel Plus (.hat)",
    fileName,
    sizeBytes: bytes.length,
    keyInfo: usedKey,
    summary: interestingRows(pretty),
    prettyJson: pretty,
    message: null,
    rawPreview: null,
  };
}

/** profilev5: connection_mode/custom_payload/custom_host/custom_sni XOR+base64. */
function decodeProfileV5(element) {
  if (element === null || typeof element !== "object" || Array.isArray(element)) return;
  const v5 = element["profilev5"];
  if (v5 === null || v5 === undefined || typeof v5 !== "object" || Array.isArray(v5)) return;
  for (const key of V5_FIELDS) {
    const value = v5[key];
    if (typeof value !== "string" || value.length === 0) continue;
    try {
      const raw = base64DecodeStrict(value + "=".repeat((4 - (value.length % 4)) % 4));
      const decoded = new Uint8Array(raw.length);
      for (let i = 0; i < raw.length; i++) {
        decoded[i] = (raw[i] ^ (V5_XOR_PASSWORD.charCodeAt(i % V5_XOR_PASSWORD.length) & 0xff)) & 0xff;
      }
      const text = utf8Lossy(decoded);
      if (text.length > 0 && !text.includes("\uFFFD")) {
        v5[key] = text;
      }
    } catch {
      // keep the original value
    }
  }
}
