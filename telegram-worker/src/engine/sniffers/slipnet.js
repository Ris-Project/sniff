/**
 * Port of SlipNetSniffer.kt — SlipNet (.slip): slipnet-enc blobs (0xB0-less
 * prefix byte + AES-256-GCM with 12-byte nonce at offset 1..13), plain
 * slipnet:// links, and password-protected bundles (refused).
 */
import { aesGcmDecrypt } from "../aes.js";
import { base64DecodeMime, base64DecodeStrict, hexDecode, utf8Lossy } from "../bytes.js";
import { DecryptionException, gsonPretty } from "../gson.js";

const KEY = hexDecode(
  "214F052025B2F949605A5429EC3D5FA80C2022C168AD946E68852D447214DBD3"
);

const SCHEMA_1 = [
  "Version", "Tunnel Type/Mode", "Name", "Domain", "Resolvers", "AuthMode",
  "KeepAlive", "CC", "Port", "Host", "GSO",
];

const SCHEMA_V20 = SCHEMA_1.concat([
  "DNSTT Public Key", "SOCKS Username", "SOCKS Password", "SSH Enabled", "SSH Username",
  "SSH Password", "SSH Port", "Forward DNS thru SSH", "SSH Host", "Use Server DNS",
  "DoH URL", "DNS Transport", "SSH Auth Type", "SSH Private Key (B64)", "SSH Key Passphrase (B64)",
  "Tor Bridge Lines (B64)", "DNSTT Authoritative", "Naive Port", "Naive Username", "Naive Password (B64)",
  "Is Locked", "Lock Password Hash", "Expiration Date", "Allow Sharing", "Bound Device ID",
  "Resolvers Hidden", "Hidden Resolvers", "NoizDNS Stealth", "DNS Payload Size", "SOCKS5 Server Port",
  "VayDNS DNSTT Compat", "VayDNS Record Type", "VayDNS Max Qname Len", "VayDNS RPS", "VayDNS Idle Timeout",
  "VayDNS Keepalive", "VayDNS UDP Timeout", "VayDNS Max Num Labels", "VayDNS Client Id Size",
]);

const SCHEMA_V21 = SCHEMA_V20.concat([
  "SSH TLS Enabled", "SSH TLS SNI", "SSH HTTP Proxy Host", "SSH HTTP Proxy Port",
  "SSH HTTP Proxy Custom Host", "SSH WS Enabled", "SSH WS Path", "SSH WS Use TLS",
  "SSH WS Custom Host",
]);

const SCHEMA_V22 = SCHEMA_V21.concat(["SSH Payload (B64)"]);
const SCHEMA_V24 = SCHEMA_V22.concat(["Resolver Mode", "RR Spread Count"]);
const SCHEMA_V25 = SCHEMA_V24.concat([
  "VLESS UUID", "VLESS Security", "VLESS Transport", "VLESS WS Path", "CDN IP",
  "CDN Port", "SNI Fragment Enabled", "SNI Fragment Strategy", "SNI Fragment Delay MS",
  "Legacy SNI (Empty)",
]);
const SCHEMA_V27 = SCHEMA_V25.concat([
  "CH Padding Enabled", "WS Header Obfuscation", "WS Padding Enabled",
  "SNI Spoof TTL", "Fake Decoy Host", "TCP Max Seg",
]);
const SCHEMA_V28 = SCHEMA_V27.concat(["VLESS SNI"]);

const SCHEMAS = {
  1: SCHEMA_1, 20: SCHEMA_V20, 21: SCHEMA_V21, 22: SCHEMA_V22,
  23: SCHEMA_V24, 24: SCHEMA_V24, 25: SCHEMA_V25, 26: SCHEMA_V27,
  27: SCHEMA_V27, 28: SCHEMA_V28,
};

function parseProfile(decryptedText) {
  const trimmed = trimEndPipe(decryptedText);
  const parts = splitPipe(trimmed);
  if (parts.length === 0 || parts[0].length === 0) {
    return [[["error", "Profil SlipNet kosong"]], "{}"];
  }
  const schema = SCHEMAS[parts[0].trim()];
  const rows = [];
  for (const [i, value] of parts.entries()) {
    let label = schema !== undefined && i < schema.length ? schema[i] : `Field ${i}`;
    if (label === "") label = `Field ${i}`;
    rows.push([label, value === "" ? "(kosong)" : value]);
  }
  return [rows, parts[0]];
}

/** Kotlin trimEnd('|') */
function trimEndPipe(s) {
  let end = s.length;
  while (end > 0 && s[end - 1] === "|") end--;
  return s.slice(0, end);
}

/** Java/Kotlin String.split("|"): trailing empty strings removed. */
function splitPipe(s) {
  const parts = s.split("|");
  while (parts.length > 0 && parts[parts.length - 1] === "") parts.pop();
  return parts;
}

function outcome(fileName, bytes, text, keyInfo, formatName) {
  const [rows, version] = parseProfile(text);
  const fields = {};
  for (const [k, v] of rows) fields[k] = v;
  const pretty = gsonPretty({
    format: formatName,
    profileVersion: version,
    fields,
  });
  return {
    ok: true,
    formatName,
    fileName,
    sizeBytes: bytes.length,
    keyInfo,
    summary: rows,
    prettyJson: pretty,
    message: null,
    rawPreview: null,
  };
}

export async function sniff(bytes, fileName) {
  const text = utf8Lossy(bytes).trim();

  if (text.toLowerCase().startsWith("slipnet-bundle-enc://")) {
    throw new DecryptionException(
      "Bundle SlipNet ini diproteksi password (PBKDF2 600.000 iterasi) dan " +
        "tidak bisa dibuka tanpa password pembuatnya."
    );
  }

  if (
    text.toLowerCase().startsWith("slipnet://") &&
    !text.toLowerCase().startsWith("slipnet-enc://")
  ) {
    const body = text.slice(text.indexOf("://") + 3).trim();
    let plain;
    try {
      plain = utf8Lossy(base64DecodeStrict(body));
    } catch {
      throw new DecryptionException("Link slipnet:// bukan base64 yang valid");
    }
    return outcome(fileName, bytes, plain, "Tanpa enkripsi (base64 saja)", "SlipNet (.slip)");
  }

  const body = text.toLowerCase().startsWith("slipnet-enc://")
    ? text.slice(text.indexOf("://") + 3).trim()
    : text;

  let data;
  try {
    data = base64DecodeMime(body);
  } catch (e) {
    throw new DecryptionException("Isi file SlipNet bukan base64 yang valid", e);
  }
  if (data.length < 13) {
    throw new DecryptionException("Blob SlipNet terlalu pendek");
  }

  const nonce = data.slice(1, 13);
  let plaintext;
  try {
    plaintext = aesGcmDecrypt(KEY, nonce, data.slice(13, data.length));
  } catch {
    throw new DecryptionException(
      "Dekripsi SlipNet gagal (kunci statis tidak cocok — mungkin versi app lebih baru)."
    );
  }
  return outcome(
    fileName,
    bytes,
    utf8Lossy(plaintext),
    "AES-256-GCM (kunci statis app) + nonce di offset 1",
    "SlipNet terenkripsi (.slip)"
  );
}
