/**
 * Port of HttpCustomModernSniffer.kt — containers 10/12/14 ("HCX4" envelopes)
 * plus the HCCFG b1/b2/b5/b7 (HCX1 generation) envelopes:
 *  - HCX4: first 24 bytes = XChaCha20-Poly1305 nonce, AAD
 *    "HCX4|xyz.easypro.httpcustom|1"; keys from the native midstate HMAC
 *    (HCNative) per container scheme n11/n15/n19.
 *  - HCCFG: SHA-256/HMAC of the embedded secret with HKDF section keys.
 * Profile plaintexts: JSON, HPC1 packed profiles or HPR1-wrapped runtime
 * profiles (one more AEAD layer).
 */
import { xchacha20poly1305 } from "@noble/ciphers/chacha";
import { hexDecode, hexEncode, latin1Decode, latin1Encode, utf8Encode, utf8Lossy, utf8OrNull, contentEquals } from "../bytes.js";
import { sha256Bytes, hkdfSha256, hmacSha256, deriveKey, deriveV5Key, deriveN19Key, deriveV5PartKey } from "../hcnative.js";
import { chachaXor, xChaCha20Xor, hChaCha20 } from "../chacha.js";
import { DecryptionException, gsonPretty, interestingRows, normalize, primitiveAsString } from "../gson.js";

export const PACKAGE = "xyz.easypro.httpcustom";
const NONCE = 24;
const TAG = 16;

// spdecode HCCFG constants (b1/b2/b5/b7 envelopes)
const SECRET = hexDecode(
  "95dd433d7e4a0be02d55cc62553edcfc8f077fe780be5a7da7f861c2558dc181" +
    "38cabb40b2f81a5a30b11a97cbcf0fed755aa8c2b5495e9bc0c1902077a4cd92"
);
const MAC_KEY = hexDecode(
  "9ba7ff3baf33db7aad807a86574b7ca55bef2f048ead51f3a1fe0cff389db3b3"
);
const HCX1_AAD = `HCX1|${PACKAGE}|1`;

// Wire profile field names (kralonur schema, reviewed build-899)
const PROFILE_FIELDS = {
  a: "name", b: "protocolType", c: "host", d: "port",
  e: "username", f: "password", g: "sni", h: "configJson",
  i: "sortOrder", j: "createdAt", k: "creatorProfileId",
};

export async function sniff(bytes, fileName) {
  let result = null;
  try {
    result = decodeHcx4(bytes);
  } catch {
    result = null;
  }
  if (result === null) {
    try {
      result = decodeHccfgEnvelope(bytes);
    } catch (e) {
      if (e instanceof DecryptionException) throw e;
      throw new DecryptionException(`Envelope HTTP Custom modern tidak valid: ${e.message}`, e);
    }
  }

  return {
    ok: true,
    formatName: "HTTP Custom modern (.hc)",
    fileName,
    sizeBytes: bytes.length,
    keyInfo: result.keyInfo,
    summary: result.summary,
    prettyJson: result.prettyJson,
    message: null,
    rawPreview: null,
  };
}

// ---------------------------------------------------------------------------
// 1. HCX4 envelope + n11/n15/n19 sessions
// ---------------------------------------------------------------------------

function decodeHcx4(bytes) {
  if (bytes.length < NONCE + TAG) return null;
  const envKey = deriveKey(
    utf8Encode(`hc-envelope-seal-v4 ${PACKAGE}`),
    utf8Encode("hc-envelope-seal-salt-v4"),
    utf8Encode("hc-envelope-seal-info-v4")
  );
  let plain;
  try {
    plain = xChaCha20Poly1305Open(
      envKey,
      bytes.subarray(0, NONCE),
      bytes.subarray(NONCE, bytes.length),
      utf8Encode(`HCX4|${PACKAGE}|1`)
    );
  } catch {
    return null;
  }
  let env;
  try {
    env = JSON.parse(utf8Lossy(plain));
  } catch {
    return null;
  }
  if (!isObj(env) || stringOrNull(env, "a") !== "HCCFG") return null;

  const scheme = stringOrNull(env, "e") ?? "";
  const container = intOrNull(env, "b");
  if (container === null) return null;
  let keyInfo;
  let sessionKey;
  let baseAad;

  const flags = arrayOfStrings(env, "f");
  if (flags === null) return null;
  const parts = flags.join(",");
  const reader = intOrNull(env, "n");
  let salt;
  try {
    salt = hexDecode(stringOrNull(env, "g") ?? "");
  } catch {
    return null;
  }
  if (salt.length !== 32) return null;

  const suffix = reader !== null ? `|${reader}` : "";
  baseAad = `HCCFG|${container}|XCHACHA20P1305|NATIVE-HKDF-SHA256|${scheme}|${PACKAGE}|1|${parts}|0${suffix}`;
  const aad = utf8Encode(baseAad);
  if (scheme === "n11" && container === 10) {
    const prefix = concatBytes(
      utf8Encode(`HCCFG\u0000${PACKAGE}\u00001\u0000${parts}\u0000`),
      reader !== null ? utf8Encode(`${reader}\u0000`) : new Uint8Array(0),
      salt
    );
    const info = utf8Encode(`app-config|n11|${PACKAGE}|1|${parts}${suffix}`);
    sessionKey = deriveKey(prefix, salt, info);
    keyInfo = "HCX4 container 10 (n11) — XChaCha20-Poly1305 + HKDF native";
  } else if (scheme === "n15" && container === 12) {
    sessionKey = deriveV5Key(aad, salt);
    keyInfo = "HCX4 container 12 (n15) — XChaCha20-Poly1305 + HKDF native";
  } else if (scheme === "n19" && container === 14) {
    sessionKey = deriveN19Key(aad, salt);
    keyInfo = "HCX4 container 14 (n19) — XChaCha20-Poly1305 + HKDF native";
  } else {
    return null;
  }
  if ("o" in env || intOrNull(env, "h") !== 0) return null;

  const document = {};
  document["format"] = "HTTP Custom modern";
  document["container"] = container;
  document["keyScheme"] = scheme;

  // manifest
  const manifest = objOrNull(env, "i");
  let configJson = null;
  if (manifest !== null) {
    try {
      const pt = openSection(sessionKey, aad, manifest, scheme);
      configJson = JSON.parse(utf8Lossy(pt));
      document["config"] = normalize(configJson);
    } catch (e) {
      document["configError"] = e.message;
    }
  }

  // sections / profiles
  const profiles = {};
  const decodedProfiles = {};
  const payloads = {};
  const summary = [];
  const sections = arrayOrNull(env, "j");
  if (sections !== null) {
    for (const element of sections) {
      const section = isObj(element) ? element : null;
      if (section === null) continue;
      const id = stringOrNull(section, "a");
      if (id === null) continue;
      try {
        let pt = openSection(sessionKey, aad, section, scheme);
        if (
          pt.length > 4 &&
          pt[0] === 0x48 && pt[1] === 0x50 && pt[2] === 0x52 && pt[3] === 0x31
        ) {
          const runtime = pt.subarray(4, pt.length);
          pt = openAead(
            sectionKey(sessionKey, scheme, aadFor(baseAad, `${id}:r`)),
            runtime.subarray(0, NONCE),
            runtime.subarray(NONCE, runtime.length),
            utf8Encode(aadFor(baseAad, `${id}:r`))
          );
        }
        const profileJson = parseHpc1(pt);
        if (profileJson !== null) {
          profiles[id] = normalize(namedView(profileJson, PROFILE_FIELDS, ["h"]));
          decodedProfiles[id] = namedView(profileJson, PROFILE_FIELDS, ["h"]);
          const name = stringOrNull(profileJson, "a") ?? id;
          const host = stringOrNull(profileJson, "c") ?? "";
          const portValue = intOrNull(profileJson, "d");
          const port = portValue !== null ? String(portValue) : "";
          summary.push([`Profile [${id}]`, name]);
          if (host !== "") summary.push([`Host [${id}]`, host]);
          if (port !== "") summary.push([`Port [${id}]`, port]);
          const username = stringOrNull(profileJson, "e");
          if (username !== null && username !== "") summary.push([`Username [${id}]`, username]);
          const password = stringOrNull(profileJson, "f");
          if (password !== null && password !== "") summary.push([`Password [${id}]`, password]);
          const sni = stringOrNull(profileJson, "g");
          if (sni !== null && sni !== "") summary.push([`SNI [${id}]`, sni]);
          // vmess/vless link from the embedded configJson
          const link = extractShareLink(stringOrNull(profileJson, "h"));
          if (link !== null) summary.push([`Link [${id}]`, link]);
        } else {
          const text = utf8OrNull(pt) ?? hexEncode(pt);
          decodedProfiles[id] = text;
          summary.push([`Section [${id}]`, text.slice(0, 300)]);
        }
      } catch (e) {
        decodedProfiles[id] = { error: e.message ?? "gagal dibuka" };
      }
      // protected custom payload sidecar
      const secret = objOrNull(section, "d");
      if (secret !== null) {
        try {
          const nonce = hexDecode(stringOrNull(secret, "a") ?? "");
          const ct = hexDecode(stringOrNull(secret, "b") ?? "");
          const payload = openAead(
            sectionKey(sessionKey, scheme, aadFor(baseAad, `${id}:x`)),
            nonce,
            ct,
            utf8Encode(aadFor(baseAad, `${id}:x`))
          );
          payloads[id] = utf8Lossy(payload);
        } catch {
          // ignore sidecar failures
        }
      }
    }
  }
  if (Object.keys(profiles).length === 0 && configJson === null) {
    throw new DecryptionException(
      "Envelope HTTP Custom HCX4 valid tapi semua section gagal dibuka (kunci tidak cocok)."
    );
  }
  if (Object.keys(profiles).length > 0) document["profiles"] = profiles;
  if (Object.keys(payloads).length > 0) document["protectedPayloads"] = payloads;
  document["decoded"] = decodedProfiles;

  const json = gsonPretty(document);
  summary.unshift(["Kontainer", `${container} (${scheme})`]);
  return { prettyJson: json, summary, keyInfo };
}

function aadFor(base, context) {
  return `${base}\u0000${context}`;
}

/** Per-section key for n15/n19: HKDF-expand of the session key. */
function sectionKey(sessionKey, scheme, sectionAad) {
  return scheme === "n11" ? sessionKey : deriveV5PartKey(sessionKey, utf8Encode(sectionAad));
}

/** Opens a manifest/section record with the per-scheme key schedule. */
function openSection(sessionKey, baseAad, section, scheme) {
  const id = stringOrNull(section, "a");
  if (id === null) throw new DecryptionException("section tanpa id");
  let nonce;
  try {
    nonce = hexDecode(stringOrNull(section, "b") ?? "");
  } catch {
    throw new DecryptionException("nonce section tidak valid");
  }
  let ct;
  try {
    ct = hexDecode(stringOrNull(section, "c") ?? "");
  } catch {
    throw new DecryptionException("ciphertext section tidak valid");
  }
  const sectionAad = aadFor(latin1Decode(baseAad), id);
  return openAead(
    sectionKey(sessionKey, scheme, sectionAad),
    nonce,
    ct,
    utf8Encode(sectionAad)
  );
}

function openAead(key, nonce, ct, aad) {
  if (nonce.length !== NONCE || ct.length < TAG) {
    throw new DecryptionException("Panjang nonce/ciphertext HCX4 tidak valid");
  }
  return xChaCha20Poly1305Open(key, nonce, ct, aad);
}

/** XChaCha20-Poly1305 AEAD open via @noble/ciphers (tag verified). */
export function xChaCha20Poly1305Open(key, nonce24, ciphertextWithTag, aad) {
  if (nonce24.length !== 24) throw new DecryptionException("XChaCha20 nonce must be 24 bytes");
  const cipher = xchacha20poly1305(key, nonce24, aad);
  return cipher.decrypt(ciphertextWithTag);
}

// ---------------------------------------------------------------------------
// 2. HCCFG b1/b2/b5/b7 envelopes (HCX1 generation, spdecode reference)
// ---------------------------------------------------------------------------

function decodeHccfgEnvelope(bytes) {
  const env = openEnvelope(bytes);
  if (stringOrNull(env, "a") !== "HCCFG") {
    throw new DecryptionException("Bukan envelope HCCFG HTTP Custom");
  }
  const version = intOrNull(env, "b");
  if (version === null) throw new DecryptionException("HCCFG HTTP Custom tanpa schema");
  if (![1, 2, 5, 7].includes(version)) {
    throw new DecryptionException(`HCCFG HTTP Custom schema ${version} tidak dikenal`);
  }
  const mode = stringOrNull(env, "e") ?? "";
  if (!["n1", "n2", "n7", "n8"].includes(mode)) {
    throw new DecryptionException(`HCCFG HTTP Custom mode ${mode} tidak dikenal`);
  }
  if (
    stringOrNull(env, "c") !== (version === 1 ? "XCHACHA20P1305" : "s1") ||
    stringOrNull(env, "d") !== (version === 1 ? "NATIVE-HKDF-SHA256" : "h1")
  ) {
    throw new DecryptionException("Profil kripto HCCFG HTTP Custom tidak dikenal (c/d)");
  }
  const flags = arrayOfStrings(env, "f");
  if (flags === null) throw new DecryptionException("HCCFG tanpa flags");
  const flagsCsv = flags.join(",");
  let salt;
  try {
    salt = hexDecode(stringOrNull(env, "g") ?? "");
  } catch {
    throw new DecryptionException("Salt HCCFG tidak valid");
  }
  if (salt.length !== 32) throw new DecryptionException("Salt HCCFG bukan 32 byte");
  const build = stringOrNull(env, "n");
  const hwidRequired = mode === "n2" || mode === "n8";
  if (hwidRequired) {
    throw new DecryptionException(
      `File HTTP Custom HCCFG ini terikat HWID perangkat pembuatnya (mode ${mode}) ` +
        "dan tidak bisa dibuka di perangkat lain."
    );
  }
  const passwordProtected = (intOrNull(env, "h") ?? 0) !== 0;
  if (passwordProtected) {
    throw new DecryptionException(
      "File HTTP Custom HCCFG ini diproteksi password (Argon2id) dan hanya bisa " +
        "dibuka oleh pembuatnya dengan password asli."
    );
  }

  const pieces = [
    utf8Encode("HCCFG"),
    utf8Encode(PACKAGE),
    utf8Encode("1"),
    utf8Encode(flagsCsv),
  ];
  if (build !== null) pieces.push(utf8Encode(build));
  // \0-join between pieces (NO leading zero), then \0 + salt.
  let context = pieces[0].slice();
  for (const piece of pieces.slice(1)) {
    context = concatBytes(context, new Uint8Array([0]), piece);
  }
  context = concatBytes(context, new Uint8Array([0]), salt);
  const key =
    mode === "n7" || mode === "n8"
      ? hmacSha256(MAC_KEY, concatBytes(new Uint8Array([0xd3]), SECRET.subarray(0, 32), context))
      : sha256Bytes(concatBytes(SECRET, context));
  let info = utf8Encode(`app-config|${mode}|${PACKAGE}|1|${flagsCsv}`);
  if (build !== null) info = concatBytes(info, utf8Encode(`|${build}`));
  const protection = "|0";
  const aad = utf8Encode(
    `HCCFG|${version}|XCHACHA20P1305|NATIVE-HKDF-SHA256|${mode}|${PACKAGE}|1|${flagsCsv}${protection}` +
      (build !== null ? `|${build}` : "")
  );
  const derived = hkdfSha256(key, salt, info, 32);

  const document = {};
  document["format"] = "HTTP Custom modern";
  document["schema"] = version;
  document["mode"] = mode;
  const summary = [];
  summary.push(["Mode", mode]);

  let opened = 0;
  const main = objOrNull(env, "i");
  if (main !== null) {
    try {
      const pt = openHccfgSection(derived, aad, main);
      opened++;
      let parsed = null;
      try {
        parsed = JSON.parse(utf8Lossy(pt));
      } catch {
        parsed = null;
      }
      if (parsed !== null) document["mainConfig"] = normalize(parsed);
      else document["mainConfig"] = latin1Decode(pt);
      for (const row of interestingRows(utf8Lossy(pt))) summary.push(row);
    } catch (e) {
      document["mainConfigError"] = e.message;
    }
  }
  const profiles = {};
  const sections = arrayOrNull(env, "j");
  if (sections !== null) {
    for (const element of sections) {
      const section = isObj(element) ? element : null;
      if (section === null) continue;
      const label = stringOrNull(section, "a") ?? "?";
      try {
        let pt = openHccfgSection(derived, aad, section);
        if (
          pt.length > 4 &&
          pt[0] === 0x48 && pt[1] === 0x50 && pt[2] === 0x52 && pt[3] === 0x31
        ) {
          const runtime = pt.subarray(4, pt.length);
          pt = xChaCha20Poly1305Open(
            derived,
            runtime.subarray(0, NONCE),
            runtime.subarray(NONCE, runtime.length),
            utf8Encode(`${latin1Decode(aad)}\u0000${label}:r`)
          );
        }
        opened++;
        const hpc1 = parseHpc1(pt);
        if (hpc1 !== null) {
          profiles[label] = normalize(namedView(hpc1, PROFILE_FIELDS, ["h"]));
          summary.push([`Profile [${label}]`, stringOrNull(hpc1, "a") ?? ""]);
          const host = stringOrNull(hpc1, "c");
          if (host !== null && host !== "") summary.push([`Host [${label}]`, host]);
          const portValue = intOrNull(hpc1, "d");
          if (portValue !== null) summary.push([`Port [${label}]`, String(portValue)]);
          const username = stringOrNull(hpc1, "e");
          if (username !== null && username !== "") summary.push([`Username [${label}]`, username]);
          const password = stringOrNull(hpc1, "f");
          if (password !== null && password !== "") summary.push([`Password [${label}]`, password]);
          const sni = stringOrNull(hpc1, "g");
          if (sni !== null && sni !== "") summary.push([`SNI [${label}]`, sni]);
          const configJsonText = stringOrNull(hpc1, "h");
          if (configJsonText !== null) {
            const link = extractShareLink(configJsonText);
            if (link !== null) summary.push([`Link [${label}]`, link]);
          }
        } else {
          const text = utf8OrNull(pt) ?? hexEncode(pt);
          profiles[label] = text.slice(0, 4000);
          summary.push([`Section [${label}]`, text.slice(0, 300)]);
        }
      } catch (e) {
        profiles[label] = { error: e.message ?? "gagal dibuka" };
      }
    }
  }
  if (opened === 0) {
    throw new DecryptionException("Semua section HCCFG HTTP Custom gagal dibuka (kunci tidak cocok).");
  }
  if (Object.keys(profiles).length > 0) document["profiles"] = profiles;
  return {
    prettyJson: gsonPretty(document),
    summary,
    keyInfo: `HCCFG v${version} (${mode}) — XChaCha20-Poly1305 + HKDF`,
  };
}

function openHccfgSection(key, aad, section) {
  const label = stringOrNull(section, "a") ?? "";
  let nonce;
  try {
    nonce = hexDecode(stringOrNull(section, "b") ?? "");
  } catch {
    throw new DecryptionException("nonce section tidak valid");
  }
  let ct;
  try {
    ct = hexDecode(stringOrNull(section, "c") ?? "");
  } catch {
    throw new DecryptionException("ciphertext section tidak valid");
  }
  if (nonce.length !== NONCE || ct.length < TAG) {
    throw new DecryptionException("Panjang nonce/ciphertext section tidak valid");
  }
  const fullAad = utf8Encode(`${latin1Decode(aad)}\u0000${label}`);
  try {
    return xChaCha20Poly1305Open(key, nonce, ct, fullAad);
  } catch {
    // Some exports use the unauthenticated stream layout (no Poly1305 tag).
    return xChaCha20Xor(key, nonce, ct.subarray(0, ct.length - TAG));
  }
}

/** Three candidate envelopes: AEAD HCX1, historical stream, inline JSON. */
function openEnvelope(bytes) {
  if (bytes.length >= NONCE + TAG) {
    const key = hkdfSha256(
      sha256Bytes(concatBytes(SECRET, utf8Encode(`hc-envelope-seal-v1 ${PACKAGE}`))),
      utf8Encode("hc-envelope-seal-salt-v1"),
      utf8Encode("hc-envelope-seal-info-v1"),
      32
    );
    try {
      const pt = xChaCha20Poly1305Open(
        key,
        bytes.subarray(0, NONCE),
        bytes.subarray(NONCE, bytes.length),
        utf8Encode(HCX1_AAD)
      );
      const obj = JSON.parse(utf8Lossy(pt));
      if (isObj(obj)) return obj;
    } catch {
      // try the historical envelope
    }
    // Historical unauthenticated outer envelope (accepted by the APK).
    try {
      const oldKey = hexDecode(
        "88702df6ae8c089c9478b8cd2bd3f30961b3574a58063d024bdc50f6b779e26f"
      );
      const pt = xChaCha20Xor(
        oldKey,
        bytes.subarray(0, NONCE),
        bytes.subarray(NONCE, bytes.length - TAG)
      );
      const obj = JSON.parse(utf8Lossy(pt));
      if (isObj(obj) && stringOrNull(obj, "a") === "HCCFG") return obj;
    } catch {
      // fall through to the direct JSON attempt
    }
  }
  let direct = null;
  const text = utf8OrNull(bytes);
  if (text !== null) {
    try {
      const parsed = JSON.parse(text.trim());
      if (isObj(parsed)) direct = parsed;
    } catch {
      direct = null;
    }
  }
  if (direct !== null) return direct;
  throw new DecryptionException("Tidak ada envelope HCX1/HCCFG HTTP Custom yang dikenali");
}

// ---------------------------------------------------------------------------
// HPC1 packed profile reader + readable view
// ---------------------------------------------------------------------------

/** Strict "HPC1\0\0\0\x0b" packed profile: strings a..k, i32 d/i, i64 j. */
export function parseHpc1(data) {
  if (data.length < 8) return null;
  if (
    !(
      data[0] === 0x48 && data[1] === 0x50 && data[2] === 0x43 && data[3] === 0x31 &&
      data[4] === 0 && data[5] === 0 && data[6] === 0 && data[7] === 11
    )
  ) {
    return null;
  }
  let pos = 8;
  const take = (n) => {
    if (pos + n > data.length) return null;
    const out = data.slice(pos, pos + n);
    pos += n;
    return out;
  };
  const i32 = () => {
    const b = take(4);
    if (b === null) return null;
    return (
      ((b[0] << 24) | ((b[1] & 0xff) << 16) | ((b[2] & 0xff) << 8) | (b[3] & 0xff)) | 0
    );
  };
  const i64 = () => {
    const b = take(8);
    if (b === null) return null;
    let v = 0n;
    for (const byte of b) v = (v << 8n) | BigInt(byte & 0xff);
    return v <= BigInt(Number.MAX_SAFE_INTEGER) && v >= BigInt(Number.MIN_SAFE_INTEGER)
      ? Number(v)
      : v;
  };
  const str = () => {
    const n = i32();
    if (n === null) return null;
    if (n < 0 || n > data.length - pos) return null;
    const b = take(n);
    if (b === null) return null;
    return utf8Lossy(b);
  };
  const fields = {};
  for (const name of ["a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k"]) {
    let value;
    if (name === "j") {
      value = i64();
    } else if (name === "d" || name === "i") {
      value = i32();
    } else {
      value = str();
    }
    if (value === null) return null;
    fields[name] = value;
  }
  if (pos !== data.length) return null;
  return fields;
}

/** Renames wire keys via schema and expands JSON-string jsonFields. */
function namedView(raw, schema, jsonFields) {
  const out = {};
  const unmapped = {};
  for (const [key, value] of Object.entries(raw)) {
    const name = schema[key];
    if (name === undefined) {
      unmapped[key] = value;
      continue;
    }
    let decoded = value;
    if (jsonFields.includes(key) && typeof value === "string") {
      try {
        const parsed = JSON.parse(value);
        if (parsed !== null && typeof parsed === "object") decoded = parsed;
      } catch {
        // keep the raw string
      }
    }
    out[name] = decoded;
  }
  if (Object.keys(unmapped).length > 0) out["_unmapped"] = unmapped;
  return out;
}

/** Best-effort vmess:// link out of an embedded configJson. */
function extractShareLink(configJson) {
  if (configJson === null) return null;
  let obj;
  try {
    obj = JSON.parse(configJson);
  } catch {
    return null;
  }
  if (!isObj(obj)) return null;
  const str = (k) => {
    const value = obj[k];
    if (typeof value === "string" || typeof value === "number" || typeof value === "boolean") {
      return primitiveAsString(value);
    }
    return "";
  };
  if (str("v") !== "" || str("add") !== "") {
    const payload = {};
    payload["v"] = str("v") !== "" ? str("v") : "2";
    payload["ps"] = str("ps");
    payload["add"] = str("add");
    payload["port"] = str("port");
    payload["id"] = str("id");
    payload["aid"] = str("aid") !== "" ? str("aid") : "0";
    payload["scy"] = str("scy") !== "" ? str("scy") : "auto";
    payload["net"] = str("net");
    payload["type"] = str("type") !== "" ? str("type") : "none";
    payload["host"] = str("host");
    payload["path"] = str("path");
    payload["tls"] = str("tls");
    payload["sni"] = str("sni");
    // Kotlin encodes gson.toJson(payload) with the pretty-printing gson.
    const encoded = base64StandardEncode(utf8Encode(gsonPretty(payload)));
    return `vmess://${encoded}`;
  }
  return null;
}

function base64StandardEncode(data) {
  let out = "";
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  for (let i = 0; i < data.length; i += 3) {
    const b0 = data[i];
    const b1 = i + 1 < data.length ? data[i + 1] : -1;
    const b2 = i + 2 < data.length ? data[i + 2] : -1;
    out += alphabet[b0 >> 2];
    out += alphabet[((b0 & 3) << 4) | (b1 >= 0 ? b1 >> 4 : 0)];
    out += b1 >= 0 ? alphabet[((b1 & 15) << 2) | (b2 >= 0 ? b2 >> 6 : 0)] : "=";
    out += b2 >= 0 ? alphabet[b2 & 63] : "=";
  }
  return out;
}

// ---------------------------------------------------------------------------
// shared helpers
// ---------------------------------------------------------------------------

function isObj(value) {
  return value !== null && value !== undefined && typeof value === "object" && !Array.isArray(value);
}

function stringOrNull(obj, key) {
  const value = obj?.[key];
  if (value === null || value === undefined) return null;
  if (typeof value === "string" || typeof value === "number" || typeof value === "boolean") {
    return primitiveAsString(value);
  }
  return null;
}

function intOrNull(obj, key) {
  const value = obj?.[key];
  if (value === null || value === undefined) return null;
  if (typeof value === "number") {
    return Number.isFinite(value) ? Math.trunc(value) : null;
  }
  if (typeof value === "boolean") return null;
  if (typeof value === "string") {
    const parsed = Number(value);
    return Number.isFinite(parsed) ? Math.trunc(parsed) : null;
  }
  return null;
}

function objOrNull(obj, key) {
  const value = obj?.[key];
  return isObj(value) ? value : null;
}

function arrayOrNull(obj, key) {
  const value = obj?.[key];
  return Array.isArray(value) ? value : null;
}

function arrayOfStrings(obj, key) {
  const array = arrayOrNull(obj, key);
  if (array === null) return null;
  const out = [];
  for (const element of array) {
    if (typeof element !== "string" && typeof element !== "number" && typeof element !== "boolean") {
      return null;
    }
    out.push(primitiveAsString(element));
  }
  return out;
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

void chachaXor;
void contentEquals;
void hChaCha20;
