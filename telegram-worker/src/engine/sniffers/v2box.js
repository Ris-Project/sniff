/**
 * Port of V2BoxSniffer.kt — V2Box export / locked profile (.v2box):
 * JSON document with base64 ciphertext/nonce/tag decrypted with
 * AES-256-GCM using the static app key, or plain locked-profile links.
 */
import { aesGcmDecrypt } from "../aes.js";
import { latin1Encode, utf8Lossy } from "../bytes.js";
import { sha256Bytes } from "../hcnative.js";
import { DecryptionException, gsonPretty, interestingRows } from "../gson.js";

const MAGIC = "v2box_export";
const STATIC_KEY = "V2BoxEncryptionKey2026_Secret!#%";

function base64Loose(value) {
  const clean = value.trim();
  try {
    return base64Decode(clean);
  } catch {
    try {
      const noPad = clean.replace(/=+$/, "");
      return base64Decode(noPad + "=".repeat((4 - (noPad.length % 4)) % 4));
    } catch {
      const urlSafe = clean.replace(/-/g, "+").replace(/_/g, "/").replace(/=+$/, "");
      return base64Decode(urlSafe + "=".repeat((4 - (urlSafe.length % 4)) % 4));
    }
  }
}

function base64Decode(value) {
  // standard decoder with padding flexibility inside the retries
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

function jsonToString(value) {
  // JsonElement.toString(): primitives print literally, structures print JSON
  if (value === null || value === undefined) return "null";
  if (typeof value === "string") return value;
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") return String(value);
  return JSON.stringify(value);
}

export async function sniff(bytes, fileName, opts = {}) {
  const text = utf8Lossy(bytes).trim();

  if (text.toLowerCase().startsWith("v2box://")) {
    const body = text.slice("v2box://".length);
    if (!body.startsWith("locked=")) {
      throw new DecryptionException(
        "Ini link install V2Box biasa, bukan profil terkunci (locked=)."
      );
    }
    let plain;
    try {
      plain = utf8Lossy(base64Loose(body.slice("locked=".length)));
    } catch (e) {
      throw new DecryptionException("Isi link locked V2Box bukan base64 yang valid", e);
    }
    const lines = plain
      .split(/\r?\n|\n/)
      .map((l) => l.trim())
      .filter((l) => l.length > 0);
    const pretty = {
      format: "V2Box locked profile link",
      profiles: lines.length,
      content: lines,
    };
    const json = gsonPretty(pretty);
    return {
      ok: true,
      formatName: "V2Box locked link",
      fileName,
      sizeBytes: bytes.length,
      keyInfo: "Tanpa enkripsi (base64 saja)",
      summary: [["profiles", String(lines.length)]],
      prettyJson: json,
      message: null,
      rawPreview: null,
    };
  }

  let root;
  try {
    root = JSON.parse(text);
  } catch (e) {
    throw new DecryptionException("File V2Box bukan JSON export yang valid", e);
  }
  if (root === null || typeof root !== "object" || Array.isArray(root)) {
    throw new DecryptionException("File V2Box bukan JSON export yang valid");
  }

  const str = (key) => {
    const element = root[key];
    return typeof element === "string" || typeof element === "number" || typeof element === "boolean"
      ? jsonToString(element)
      : null;
  };

  if (str("magic") !== MAGIC) {
    throw new DecryptionException('File V2Box tidak punya magic "v2box_export"');
  }
  const ciphertextField = str("ciphertext");
  if (ciphertextField === null) {
    throw new DecryptionException("Export V2Box tidak punya field ciphertext");
  }
  const nonceField = str("nonce");
  if (nonceField === null) {
    throw new DecryptionException("Export V2Box tidak punya field nonce");
  }
  const tagField = str("tag");
  if (tagField === null) {
    throw new DecryptionException("Export V2Box tidak punya field tag");
  }

  const nonce = base64Loose(nonceField);
  const tag = base64Loose(tagField);
  const ciphertext = base64Loose(ciphertextField);
  if (nonce.length !== 12) throw new DecryptionException("Nonce V2Box bukan 12 byte");
  if (tag.length !== 16) throw new DecryptionException("Tag V2Box bukan 16 byte");
  if (ciphertext.length === 0) throw new DecryptionException("Ciphertext V2Box kosong");

  const protFlag = root["isPasswordProtected"];
  const passwordProtected =
    (typeof protFlag === "string" || typeof protFlag === "number" || typeof protFlag === "boolean") &&
    ["true", "1"].includes(jsonToString(protFlag));

  // Password dari sesi input bot (sudah dicoba saat file gagal tanpa password).
  const userPassword =
    opts && typeof opts.password === "string" && opts.password.length > 0
      ? opts.password
      : null;

  let key;
  let usedUserPassword = false;
  if (passwordProtected) {
    // Tanpa password export tidak bisa dibuka; kunci statis dicoba dulu
    // untuk kasus flag yang keliru, lalu password dari user (jika ada).
    const userKey = userPassword !== null
      ? tryPassword(userPassword, nonce, ciphertext, tag)
      : null;
    if (userKey !== null) {
      key = userKey;
      usedUserPassword = true;
    } else {
      key = tryStaticThenFail(nonce, ciphertext, tag);
    }
  } else {
    key = latin1Encode(STATIC_KEY);
  }

  let plain;
  try {
    plain = aesGcmDecrypt(key, nonce, concat(ciphertext, tag));
  } catch (e) {
    throw new DecryptionException(
      passwordProtected
        ? "Password export V2Box salah atau file korup."
        : "Dekripsi export V2Box gagal (file korup).",
      e
    );
  }

  const payloadText = utf8Lossy(plain);
  const pretty = {};
  pretty["format"] = "V2Box export";
  pretty["version"] = root["version"] !== undefined ? jsonToString(root["version"]) : "";
  pretty["passwordProtected"] = passwordProtected;
  let payload = null;
  try {
    const parsed = JSON.parse(payloadText);
    if (parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)) payload = parsed;
  } catch {
    payload = null;
  }
  if (payload !== null) {
    const configs = Array.isArray(payload["configs"]) ? payload["configs"] : Array.isArray(payload["a"]) ? payload["a"] : null;
    const raws = payload["raws"] !== null && payload["raws"] !== undefined && typeof payload["raws"] === "object" && !Array.isArray(payload["raws"])
      ? payload["raws"]
      : payload["b"] !== null && payload["b"] !== undefined && typeof payload["b"] === "object" && !Array.isArray(payload["b"])
        ? payload["b"]
        : null;
    pretty["configCount"] = configs !== null ? configs.length : 0;
    pretty["rawCount"] = raws !== null ? Object.keys(raws).length : 0;
    pretty["payload"] = payload;
  } else {
    pretty["payload"] = payloadText;
  }
  const json = gsonPretty(pretty);

  return {
    ok: true,
    formatName: "V2Box (.v2box)",
    fileName,
    sizeBytes: bytes.length,
    keyInfo: usedUserPassword
      ? "AES-256-GCM (password dari user) ✅"
      : passwordProtected
        ? "AES-256-GCM (password) — dibuka dengan kunci statis"
        : "AES-256-GCM (kunci statis app)",
    summary: interestingRows(json),
    prettyJson: json,
    message: null,
    rawPreview: null,
  };
}

/** Kunci 32-byte dari password user: latin1 zero-pad/truncate + SHA-256. */
function tryPassword(password, nonce, ciphertext, tag) {
  const padded = new Uint8Array(32);
  padded.set(latin1Encode(password).subarray(0, 32));
  for (const key of [padded, sha256Bytes(latin1Encode(password))]) {
    try {
      aesGcmDecrypt(key, nonce, concat(ciphertext, tag));
      return key;
    } catch {
      // kandidat kunci berikutnya
    }
  }
  return null;
}

function tryStaticThenFail(nonce, ciphertext, tag) {
  try {
    aesGcmDecrypt(latin1Encode(STATIC_KEY), nonce, concat(ciphertext, tag));
    // Static key worked despite the password flag — caller reuses it.
    return latin1Encode(STATIC_KEY);
  } catch {
    throw new DecryptionException(
      "Export V2Box ini diproteksi password dan tidak bisa dibuka tanpa passwordnya."
    );
  }
}

function concat(a, b) {
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}
