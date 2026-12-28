/**
 * Ports of the representative SniffersTest.kt cases (the JVM suite that is
 * green on the Kotlin side): primitive known-answer vectors, round-trip
 * fixtures built with the target apps' own algorithms, fallback behaviour and
 * regression guards. Fixtures are rebuilt in JS with the exact same builders;
 * constants come straight from the Kotlin test file.
 */
import assert from "node:assert/strict";
import { gzipSync } from "node:zlib";
import { gcm } from "@noble/ciphers/aes";
import { sha1 } from "@noble/hashes/sha1";
import { pbkdf2 } from "@noble/hashes/pbkdf2";
import { sha256 } from "@noble/hashes/sha2";
import { encode as msgpackEncode } from "@msgpack/msgpack";
import { describe, it } from "node:test";

import { sniff } from "../src/engine/index.js";
import { chachaXor, hChaCha20, xChaCha20Xor } from "../src/engine/chacha.js";
import { aesEcbEncryptNoPad } from "../src/engine/aes.js";
import { hkdfSha256, hmacSha256 } from "../src/engine/hcnative.js";
import {
  base64Encode,
  concatBytes,
  hexDecode,
  hexEncode,
  latin1Encode,
  utf8Encode,
} from "../src/engine/bytes.js";
import { xxteaDecrypt } from "../src/engine/sniffers/ehi.js";
import {
  HC_APP_ID,
  OUTER_XOR_KEY,
  SEAL_KEY,
  SEAL_INFO,
  STATIC_KEY,
  CHACHA_KEY_1,
} from "../src/engine/sniffers/hcX.js";
import { KEY_256, KEY_192, IV as DARK_IV } from "../src/engine/sniffers/dark.js";

// ---------------------------------------------------------------------------
// builders mirroring the Kotlin test helpers
// ---------------------------------------------------------------------------

const utf8 = (s) => utf8Encode(s);
const latin1 = (s) => latin1Encode(s);
const hex = (s) => hexDecode(s);
const b64std = (data) => base64Encode(data);

function pkcs7Pad(data) {
  const padLen = 16 - (data.length % 16);
  const out = new Uint8Array(data.length + padLen);
  out.set(data);
  out.fill(padLen, data.length);
  return out;
}

const aesEcbEncryptPkcs7 = (key, plain) => aesEcbEncryptNoPad(key, pkcs7Pad(plain));

function aesCbcEncryptPkcs7(key, iv, plain) {
  const padded = pkcs7Pad(plain);
  let prev = new Uint8Array(iv);
  const chunks = [];
  for (let off = 0; off < padded.length; off += 16) {
    const xored = new Uint8Array(16);
    for (let i = 0; i < 16; i++) xored[i] = padded[off + i] ^ prev[i];
    prev = aesEcbEncryptNoPad(key, xored);
    chunks.push(prev);
  }
  return concatBytes(...chunks);
}

const aesGcmEncrypt = (key, iv, plain) => gcm(key, iv).encrypt(plain);

/** Java AES/CFB8/NoPadding (validated against node's aes-128-cfb8). */
function cfb8Encrypt(key, iv, plain) {
  let feedback = new Uint8Array(iv);
  const out = new Uint8Array(plain.length);
  for (let i = 0; i < plain.length; i++) {
    const ks = aesEcbEncryptNoPad(key, feedback);
    const c = plain[i] ^ ks[0];
    out[i] = c;
    feedback = concatBytes(feedback.subarray(1), new Uint8Array([c]));
  }
  return out;
}

/** Java AES/CFB128/NoPadding (validated against node's aes-128-cfb). */
function cfb128Encrypt(key, iv, plain) {
  let feedback = new Uint8Array(iv);
  const chunks = [];
  for (let off = 0; off < plain.length; off += 16) {
    const n = Math.min(16, plain.length - off);
    const ks = aesEcbEncryptNoPad(key, feedback);
    const block = new Uint8Array(n);
    for (let i = 0; i < n; i++) block[i] = plain[off + i] ^ ks[i];
    chunks.push(block);
    const next = new Uint8Array(16);
    next.set(ks.subarray(n));
    next.set(block, 16 - n);
    feedback = next;
  }
  return concatBytes(...chunks);
}

function chachaDbNonce() {
  const nonce = new Uint8Array(12);
  nonce.fill(0xdb, 4, 12);
  return nonce;
}

const K1 = CHACHA_KEY_1;
const K5 = hex("81342f558a6273bac4548d473f54c4ffc7c41747dee81369acab9c787d41ab9c");

function be32Bytes(v) {
  return new Uint8Array([(v >>> 24) & 0xff, (v >>> 16) & 0xff, (v >>> 8) & 0xff, v & 0xff]);
}

function beStrBytes(s) {
  const bytes = utf8(s);
  return concatBytes(be32Bytes(bytes.length), bytes);
}

// ---------------------------------------------------------------------------
// primitive known-answer vectors (RFC 8439, draft-irtf-cfrg-xchacha, RFC 5869,
// RFC 7914 + the real-fixture PBKDF2 vector)
// ---------------------------------------------------------------------------

describe("primitive known-answer vectors", () => {
  it("chaCha20 matches the RFC 8439 block vector", () => {
    const key = hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    const nonce = hex("000000090000004a00000000");
    const ks = chachaXor(key, nonce, 1, new Uint8Array(64));
    assert.equal(
      hexEncode(ks),
      "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e" +
        "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e"
    );
  });

  it("chaCha20 matches the RFC 8439 sunscreen vector", () => {
    const key = hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    const nonce = hex("000000000000004a00000000");
    const plain = utf8(
      "Ladies and Gentlemen of the class of '99: If I could offer you only " +
        "one tip for the future, sunscreen would be it."
    );
    const ct = chachaXor(key, nonce, 1, plain);
    assert.equal(
      hexEncode(ct),
      "6e2e359a2568f98041ba0728dd0d6981" + "e97e7aec1d4360c20a27afccfd9fae0b" +
        "f91b65c5524733ab8f593dabcd62b357" + "1639d624e65152ab8f530c359f0861d8" +
        "07ca0dbf500d6a6156a38e088a22b65e" + "52bc514d16ccf806818ce91ab7793736" +
        "5af90bbf74a35be6b40b8eedf2785e42" + "874d"
    );
  });

  it("hChaCha20 matches the draft-irtf-cfrg-xchacha vector", () => {
    const key = hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    const nonce = hex("000000090000004a0000000031415927");
    assert.equal(
      hexEncode(hChaCha20(key, nonce)),
      "82413b4227b27bfed30e42508a877d73" + "a0f9e4d58a74a853c12ec41326d3ecdc"
    );
  });

  it("hkdfSha256 matches RFC 5869 case 1", () => {
    const okm = hkdfSha256(
      new Uint8Array(22).fill(0x0b),
      hex("000102030405060708090a0b0c"),
      hex("f0f1f2f3f4f5f6f7f8f9"),
      42
    );
    assert.equal(
      hexEncode(okm),
      "3cb25f25faacd57a90434f64d0362f2a" + "2d2d0a90cf1a5a4c5db02d56ecc4c5bf" +
        "34007208d5b887185865"
    );
  });

  it("pbkdf2Sha256 cross-checked vector (real .ziv parameters)", () => {
    const key = pbkdf2(
      sha256,
      utf8("fubvx788b46v"),
      hex("d1f4a899d5fed0dd49580f4f4df6cfe65f5605038f0cf643eba0ebcdbe25bfee"),
      { c: 1000, dkLen: 16 }
    );
    assert.equal(hexEncode(key), "1f2426c9db74859038fc5256436a0b7c");
  });

  it("pbkdf2Sha256 matches the RFC 7914 vector", () => {
    const key = pbkdf2(sha256, utf8("passwd"), utf8("salt"), { c: 1, dkLen: 64 });
    assert.equal(
      hexEncode(key),
      "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacb" +
        "c49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783"
    );
  });
});

// ---------------------------------------------------------------------------
// HTTP Custom — legacy CJK + HCX1 ordinary + HCCFG b7 + lock handling
// ---------------------------------------------------------------------------

const HC_LEGACY_XOR = [
  "。", "〃", "〄", "々", "〆", "〇", "〈", "〉", "《", "》",
  "「", "」", "『", "』", "【", "】", "〒", "〓", "〔", "〕",
];

function sha1Key16(key) {
  return sha1(latin1(key)).subarray(0, 16);
}

describe("HTTP Custom legacy / ordinary / HCCFG", () => {
  it("httpCustomLegacy_sniffsRoundTrip", async () => {
    const plain = "PAYLOAD[splitConfig]PROXY[splitConfig]false[splitConfig]false";
    const blob = aesEcbEncryptPkcs7(sha1Key16("hc_reborn_4"), latin1(plain));
    const b64 = b64std(blob);
    let file = "";
    for (let i = 0; i < b64.length; i++) {
      file += String.fromCharCode(b64.charCodeAt(i) ^ HC_LEGACY_XOR[i % HC_LEGACY_XOR.length].codePointAt(0));
    }
    const result = await sniff(utf8(file), "config.hc");
    assert.ok(result.ok);
    assert.ok(result.formatName.startsWith("HTTP Custom"));
    const payload = result.summary.find(([k]) => k === "payload");
    assert.equal(payload?.[1], "PAYLOAD");
  });

  it("httpCustomOrdinary_sniffsRoundTrip", async () => {
    const parts = latin1("payloadtext|proxytext|false");
    const xyField = hexEncode(
      concatBytes(chachaXor(K1, chachaDbNonce(), 1, parts), new Uint8Array(16))
    );
    const rootJson = `{"xy":"${xyField}","uv":"|"}`;
    const rootBytes = concatBytes(chachaXor(K5, chachaDbNonce(), 1, latin1(rootJson)), new Uint8Array(16));
    const hx = hexEncode(rootBytes);
    const data = new Uint8Array(hx.length);
    for (let i = 0; i < hx.length; i++) {
      data[i] = (hx.charCodeAt(i) ^ OUTER_XOR_KEY[i % OUTER_XOR_KEY.length]) & 0xff;
    }
    const result = await sniff(data, "config.hc");
    assert.ok(result.ok);
    assert.ok(result.prettyJson.includes("payloadtext"));
    assert.ok(result.prettyJson.includes("proxytext"));
  });

  // buildHccfgFile — full HCCFG envelope with the app's own derivation
  function buildHccfgFile(schema, hJson, schedule) {
    const gkey = new Uint8Array(32).fill(0x42);
    const version = "test";
    const fieldCsv = "ssh";
    const header = concatBytes(
      utf8("HCCFG"), new Uint8Array([0]),
      utf8(HC_APP_ID), new Uint8Array([0]),
      utf8("1"), new Uint8Array([0]),
      utf8(fieldCsv), new Uint8Array([0]),
      utf8(version), new Uint8Array([0]),
      gkey
    );
    const headerKey = hkdfMacHeader(header);
    const appCfg = `app-config|${schedule}|${HC_APP_ID}|1|${fieldCsv}|${version}`;
    const g = hkdfSha256(headerKey, gkey, utf8(appCfg), 32);

    const meta = utf8('{"g":{"v":"hello"}}');
    const metaSalt = new Uint8Array(24).fill(0x11);
    const metaCt = concatBytes(xChaCha20Xor(g, metaSalt, meta), new Uint8Array(16));

    const sec = concatBytes(
      utf8("HPC1"), be32Bytes(11),
      beStrBytes("name"), beStrBytes("SSH"), beStrBytes("1.2.3.4"),
      be32Bytes(22),
      beStrBytes("u"), beStrBytes("p"), beStrBytes(""), beStrBytes("{}"),
      be32Bytes(0), new Uint8Array(8),
      beStrBytes("direct")
    );
    const secSalt = new Uint8Array(24).fill(0x22);
    const secCt = concatBytes(xChaCha20Xor(g, secSalt, sec), new Uint8Array(16));

    const envJson = utf8(
      `{"a":"HCCFG","b":${schema},"c":"s1","d":"h1","e":"${schedule}",` +
        `"f":["ssh"],"g":"${hexEncode(gkey)}","h":${hJson},` +
        `"i":{"a":"m","b":"${hexEncode(metaSalt)}","c":"${hexEncode(metaCt)}"},` +
        `"j":[{"a":"s0","b":"${hexEncode(secSalt)}","c":"${hexEncode(secCt)}"}],` +
        `"n":"${version}"}`
    );
    const outerSalt = new Uint8Array(24).fill(0x33);
    const outerCt = xChaCha20Xor(STATIC_KEY, outerSalt, envJson);
    return concatBytes(outerSalt, outerCt, new Uint8Array(16));
  }

  function hkdfMacHeader(header) {
    // hmacSha256(SEAL_KEY, 0xd3 + SEAL_INFO[0..32] + header)
    return hmacSha256(SEAL_KEY, concatBytes(new Uint8Array([0xd3]), SEAL_INFO.subarray(0, 32), header));
  }

  it("httpCustomHccfg_sniffsRoundTrip", async () => {
    const file = buildHccfgFile(7, "0", "n7");
    const result = await sniff(file, "config.hc");
    assert.ok(result.ok, `harus terbuka: ${result.message}`);
    assert.ok(result.prettyJson.includes('"v": "hello"'), `pretty=${result.prettyJson.slice(0, 400)}`);
    assert.ok(result.prettyJson.includes('"host": "1.2.3.4"'));
    assert.ok(result.prettyJson.includes('"port": "22"'));
    assert.ok(result.summary.some(([k, v]) => k.startsWith("Host") && v === "1.2.3.4"));
    assert.ok(result.summary.some(([k, v]) => k.startsWith("Username") && v === "u"));
  });

  it("httpCustomHccfg_passwordLocked_forcedOpen", async () => {
    const file = buildHccfgFile(7, '"1"', "n7");
    const result = await sniff(file, "locked-password.hc");
    assert.ok(result.ok, "file ber-password harus terbuka");
    assert.ok(result.formatName.includes("dibuka paksa"));
    assert.ok(result.keyInfo.includes("dibuka paksa"));
    assert.ok(result.prettyJson.includes('"v": "hello"'));
    assert.ok(result.summary.some(([k, v]) => k === "host" && v === "1.2.3.4"));
  });

  it("httpCustomHccfg_hwidLocked_n2_forcedOpen", async () => {
    const file = buildHccfgFile(2, "0", "n2");
    const result = await sniff(file, "locked-hwid.hc");
    assert.ok(result.ok, "file terkunci HWID harus terbuka");
    assert.ok(result.formatName.includes("dibuka paksa"));
    assert.ok(result.prettyJson.includes("host: 1.2.3.4"));
  });

  it("httpCustomHccfg_hwidLocked_n8_booleanH_forcedOpen", async () => {
    const file = buildHccfgFile(5, "true", "n8");
    const result = await sniff(file, "locked-hwid-n8.hc");
    assert.ok(result.ok, "file terkunci HWID n8 harus terbuka");
    assert.ok(result.formatName.includes("dibuka paksa"));
  });

  it("httpCustomHccfg_schema1_nowAttempted", async () => {
    const file = buildHccfgFile(1, "0", "n7");
    const result = await sniff(file, "schema1.hc");
    assert.ok(result.ok, "schema 1 harus dicoba, bukan langsung ditolak");
    assert.ok(result.prettyJson.includes('"v": "hello"'));
  });
});

// ---------------------------------------------------------------------------
// Dark Tunnel — full 3-layer chain
// ---------------------------------------------------------------------------

describe("Dark Tunnel builders", () => {
  function buildDarkFile(v2rayJson, mode) {
    const encrypt = (key, plain) =>
      mode === "cfb128" ? cfb128Encrypt(key, DARK_IV, plain) : cfb8Encrypt(key, DARK_IV, plain);
    const payloadText = "GET http://serverku.example.com/ HTTP/1.1[crlf]Host: serverku.example.com[crlf][crlf]";
    const inject = msgpackEncode({
      EncryptedPayload: encrypt(KEY_192, utf8(payloadText)),
      EncryptedMode: encrypt(KEY_192, utf8("ssh")),
    });
    const ssh = msgpackEncode({
      EncryptedHost: encrypt(KEY_192, utf8("103.55.12.9")),
      SSHPort: 22,
      EncryptedUser: encrypt(KEY_192, utf8("bidirect")),
      EncryptedPass: encrypt(KEY_192, utf8("rahasia99")),
    });
    const v2ray = msgpackEncode({
      EncryptedConfig: encrypt(KEY_192, utf8(v2rayJson)),
    });
    const layer2 = msgpackEncode({ InjectConfig: inject, SshConfig: ssh, V2RayConfig: v2ray });
    const layer1 = msgpackEncode({
      LockedAppConfig: msgpackEncode({
        VersionCode: 32,
        VersionName: "1.0.26",
        TunnelType: "v2ray",
        ExpiredAtTimestamp: "1767225600",
      }),
      EncryptedLockedConfig: encrypt(KEY_192, layer2),
    });
    const outerJson = JSON.stringify({
      name: "Config Siang",
      type: "v2ray",
      encryptedLockedConfig: b64urlNoPad(encrypt(KEY_256, layer1)),
    });
    return utf8("darktunnel://" + b64urlNoPad(utf8(outerJson)));
  }

  function b64urlNoPad(data) {
    return Buffer.from(data).toString("base64url");
  }

  it("darkTunnel_textFields_completeUnpack_cfb128", async () => {
    const v2ray =
      '{"outbounds":[{"settings":{"vnext":[{"address":"104.18.7.11","port":443,' +
      '"users":[{"id":"b831381d-6324-4d53-ad4f-8cda48b30811"}]}]}}]}';
    const file = buildDarkFile(v2ray, "cfb128");
    const result = await sniff(file, "config.dark");
    assert.ok(result.ok, `dark harus terbuka: ${result.message}`);
    const rows = Object.fromEntries(result.summary.map(([k, v]) => [k, v]));
    assert.ok(rows["EncryptedPayload"].startsWith("GET http://"));
    assert.equal(rows["EncryptedMode"], "ssh");
    assert.equal(rows["EncryptedHost"], "103.55.12.9");
    assert.equal(rows["EncryptedUser"], "bidirect");
    assert.equal(rows["EncryptedPass"], "rahasia99");
    assert.equal(rows["SSHPort"], "22");
    assert.ok(result.prettyJson.includes("EncryptedPayload"));
    assert.ok(result.prettyJson.includes("EncryptedHost"));
    assert.ok(result.prettyJson.includes("1.0.26"));
    assert.ok(result.prettyJson.includes("v2ray"));
    assert.ok(result.prettyJson.includes("b831381d-6324-4d53-ad4f-8cda48b30811"));
    assert.ok(result.prettyJson.includes("104.18.7.11"));
  });

  it("darkTunnel_cfb8Variant_stillOpens", async () => {
    const file = buildDarkFile('{"log":{"level":"info"},"inbounds":[],"outbounds":[]}', "cfb8");
    const result = await sniff(file, "lama.dark");
    assert.ok(result.ok, `dark CFB8 harus terbuka: ${result.message}`);
    assert.ok(result.summary.some(([k, v]) => k === "EncryptedHost" && v === "103.55.12.9"));
  });

  it("darkTunnel_v2rayTemplateVars_stillParsed", async () => {
    const withVar = '{"outbounds":[{"port":' + "$PORT" + ',"settings":{"vnext":[]}}]}';
    const file = buildDarkFile(withVar, "cfb128");
    const result = await sniff(file, "template.dark");
    assert.ok(result.ok);
    assert.ok(result.prettyJson.includes("$PORT"));
  });
});

// ---------------------------------------------------------------------------
// ZIVPN / NetMod / HA Tunnel / TLS Tunnel / V2Box / SlipNet / sing-box
// ---------------------------------------------------------------------------

describe("other tunnel formats", () => {
  it("zivpn_sniffsRoundTrip", async () => {
    const salt = latin1("0123456789abcdef");
    const nonce = new Uint8Array(12).fill(0x0a);
    const xml =
      '<entry key="host">ssh.example.com</entry>' +
      '<entry key="user">bidirect</entry>' +
      '<entry key="pass">secret123</entry>';
    const key = pbkdf2(sha256, utf8("zivpn"), salt, { c: 1000, dkLen: 16 });
    const ct = aesGcmEncrypt(key, nonce, utf8(xml));
    const file = utf8(`${b64std(salt)}.${b64std(nonce)}.${b64std(ct)}`);
    const result = await sniff(file, "config.ziv");
    assert.ok(result.ok, result.message);
    const rows = Object.fromEntries(result.summary.map(([k, v]) => [k, v]));
    assert.equal(rows["host"], "ssh.example.com");
    assert.equal(rows["pass"], "secret123");
  });

  it("netMod_sniffsUriPayload", async () => {
    const plain = "trojan://user:secret@1.2.3.4:443?sni=example.com&type=ws";
    const ct = aesEcbEncryptPkcs7(latin1("<n3t5yn4^n3tm0d>"), utf8(plain));
    const result = await sniff(utf8(b64std(ct)), "config.nm");
    assert.ok(result.ok);
    const rows = Object.fromEntries(result.summary.map(([k, v]) => [k, v]));
    assert.equal(rows["protocol"], "trojan");
    assert.equal(rows["host"], "1.2.3.4");
    assert.equal(rows["username"], "user");
    assert.equal(rows["password"], "secret");
    assert.equal(rows["sni"], "example.com");
  });

  it("hat_sniffsRoundTrip", async () => {
    const key = sha1(latin1("8515D40BD04D8C97")).subarray(0, 16);
    const json = '{"sni":"example.com","user":"hatuser","password":"hatpass"}';
    const ct = aesEcbEncryptPkcs7(key, utf8(json));
    const result = await sniff(utf8(b64std(ct)), "config.hat");
    assert.ok(result.ok);
    assert.ok(result.prettyJson.includes("example.com"));
    assert.ok(result.prettyJson.includes("hatuser"));
  });

  it("tlsTunnel_sniffsRoundTrip", async () => {
    const TLS_KEY_LITERAL = "0Vtx%\u0431\u043d\u043ea\u06363nh\u01b0nV5\u1ea1\u03c4\u03b7\u03c23";
    const key = utf8([...TLS_KEY_LITERAL].reverse().join(""));
    assert.equal(key.length, 32);
    const iv = new Uint8Array(36).map((_, i) => (i * 7 + 3) & 0xff);
    const prefix = new Uint8Array(12).fill(0x11);
    const suffix = new Uint8Array(84).fill(0x22);
    const fields = [
      "507", "0", "1", "false",
      b64std(utf8("sshuser")),
      b64std(utf8("sshpass")),
      b64std(utf8("ssh.example.com")),
      "", "", "", "",
      "true",
      b64std(utf8("GET / HTTP/1.1")),
      "true",
      b64std(utf8("sni.example.com")),
      "false", "", "false", "", "",
      "false", "false", "false", "false", "",
      "false", "false",
      b64std(utf8("hello note")),
      "true",
    ];
    assert.ok(fields.length >= 29);
    const plaintext = fields.join(":");
    const ciphertext = aesGcmEncrypt(key, iv, utf8(plaintext));
    const half = ciphertext.length / 2;
    const rev = (b) => new Uint8Array([...b].reverse());
    const blob = concatBytes(
      prefix,
      rev(ciphertext.subarray(0, half)),
      rev(iv.subarray(0, 18)),
      rev(ciphertext.subarray(half, ciphertext.length)),
      rev(iv.subarray(18, 36)),
      suffix
    );
    const text = b64std(blob).replace(/=+$/, "");
    const reversed = [...text].reverse().join("");
    const file = latin1(reversed + ":::::");
    const result = await sniff(file, "config.tls");
    assert.ok(result.ok, result.message);
    assert.ok(result.prettyJson.includes("ssh.example.com"));
    assert.ok(result.prettyJson.includes("sni.example.com"));
    assert.ok(result.prettyJson.includes("sshuser"));
  });

  it("v2box_sniffsRoundTrip", async () => {
    const file = buildV2boxFile(false, "Test 1");
    const result = await sniff(file, "config.v2box");
    assert.ok(result.ok);
    assert.ok(result.prettyJson.includes("v.example.com"));
    assert.ok(result.prettyJson.includes("Test 1"));
  });

  it("v2box_passwordFlagButStaticKey_stillOpens", async () => {
    const file = buildV2boxFile(true, "Locked 1");
    const result = await sniff(file, "locked.v2box");
    assert.ok(result.ok, "flag password dengan kunci statis harus tetap terbuka");
    assert.ok(result.prettyJson.includes("v.example.com"));
    assert.ok(result.prettyJson.includes("Locked 1"));
  });

  function buildV2boxFile(passwordFlag, remarks) {
    const key = latin1("V2BoxEncryptionKey2026_Secret!#%");
    const nonce = new Uint8Array(12).fill(0x05);
    const payload =
      `{"configs":[{"configType":"vless","remarks":"${remarks}",` +
      `"server":"v.example.com","serverPort":"443"}],"raws":{}}`;
    const ct = aesGcmEncrypt(key, nonce, utf8(payload));
    const ciphertext = ct.subarray(0, ct.length - 16);
    const tag = ct.subarray(ct.length - 16, ct.length);
    return utf8(
      `{"version":1,"magic":"v2box_export","isPasswordProtected":${passwordFlag},` +
        `"ciphertext":"${b64std(ciphertext)}",` +
        `"nonce":"${b64std(nonce)}",` +
        `"tag":"${b64std(tag)}"}`
    );
  }

  it("slipnet_sniffsRoundTrip", async () => {
    const key = hex("214F052025B2F949605A5429EC3D5FA80C2022C168AD946E68852D447214DBD3");
    const nonce = new Uint8Array(12).fill(0x07);
    const profile = "1|ssh|My Slip Profile|tunnel.example.com|1.1.1.1|none|10|SG|443|direct|0";
    const blob = concatBytes(
      new Uint8Array([0x01]),
      nonce,
      aesGcmEncrypt(key, nonce, utf8(profile))
    );
    const result = await sniff(utf8(b64std(blob)), "config.slip");
    assert.ok(result.ok);
    assert.ok(result.prettyJson.includes("My Slip Profile"));
    assert.ok(result.prettyJson.includes("tunnel.example.com"));
  });

  it("bpf_sniffsRoundTrip", async () => {
    const config =
      '{"outbounds":[{"type":"vless","server":"sb.example.com",' +
      '"server_port":443,"uuid":"11111111-2222-3333-4444-555555555555"}]}';
    const uvarint = (v) => {
      const out = [];
      let x = v;
      for (;;) {
        if ((x & 0x7f) === 0) {
          out.push(x);
          break;
        }
        out.push((x & 0x7f) | 0x80);
        x >>>= 7;
      }
      return new Uint8Array(out);
    };
    const name = utf8("My Sing-box");
    const inner = concatBytes(
      uvarint(name.length),
      name,
      be32Bytes(0),
      uvarint(config.length),
      utf8(config)
    );
    const file = concatBytes(new Uint8Array([0x03, 0x01]), new Uint8Array(gzipSync(inner)));
    const result = await sniff(file, "profile.bpf");
    assert.ok(result.ok);
    assert.ok(result.prettyJson.includes("My Sing-box"));
    assert.ok(result.prettyJson.includes("sb.example.com"));
  });
});

// ---------------------------------------------------------------------------
// HTTP Injector — bypass container + XXTEA
// ---------------------------------------------------------------------------

const EOO_MASTER_KEY = latin1("null=V5kU5+FFrY\u0000");
const EHI_L1_KEY = hex(
  "7e1210f7aab956f7a668bda61b7feddb7f84ad840aef8d27b1b9696b65e3ab6c"
);
const EHI_L2_KEY_STATIC = hex("b2bc617c32d8b9eb1943a501a8051eea");
const EHI_SIDE_IV_0 = hex("221d572349555f1d112133236b1f4a3f");

function xxteaEncrypt(data, key) {
  let d = data;
  const rem = d.length % 4;
  if (rem !== 0) {
    const padded = new Uint8Array(d.length + (4 - rem));
    padded.set(d);
    d = padded;
  }
  const paddedKey = new Uint8Array(16);
  paddedKey.set(key.subarray(0, Math.min(16, key.length)));
  const n = d.length / 4;
  const v = new Int32Array(n);
  for (let i = 0; i < n; i++) {
    v[i] =
      (d[i * 4] | (d[i * 4 + 1] << 8) | (d[i * 4 + 2] << 16) | (d[i * 4 + 3] << 24)) | 0;
  }
  const k = new Int32Array(4);
  for (let i = 0; i < 4; i++) {
    k[i] =
      (paddedKey[i * 4] | (paddedKey[i * 4 + 1] << 8) | (paddedKey[i * 4 + 2] << 16) | (paddedKey[i * 4 + 3] << 24)) | 0;
  }
  const delta = 0x9e3779b9 | 0;
  let sum = 0 | 0;
  let z = v[n - 1];
  let rounds = 6 + Math.floor(52 / n);
  while (rounds-- > 0) {
    sum = (sum + delta) | 0;
    const e = (sum >>> 2) & 3;
    for (let p = 0; p < n - 1; p++) {
      const y = v[p + 1];
      const mx =
        (((z >>> 5) ^ (y << 2)) + ((y >>> 3) ^ (z << 4))) ^
        ((sum ^ y) + (k[(p & 3) ^ e] ^ z));
      v[p] = (v[p] + mx) | 0;
      z = v[p];
    }
    const y = v[0];
    const mx =
      (((z >>> 5) ^ (y << 2)) + ((y >>> 3) ^ (z << 4))) ^
      ((sum ^ y) + (k[((n - 1) & 3) ^ e] ^ z));
    v[n - 1] = (v[n - 1] + mx) | 0;
    z = v[n - 1];
  }
  const out = new Uint8Array(n * 4);
  for (let i = 0; i < n; i++) {
    out[i * 4] = v[i] & 0xff;
    out[i * 4 + 1] = (v[i] >>> 8) & 0xff;
    out[i * 4 + 2] = (v[i] >>> 16) & 0xff;
    out[i * 4 + 3] = (v[i] >>> 24) & 0xff;
  }
  return out;
}

function encodeConfigMessage(text) {
  const keyChars = "EHIMSG";
  let xored = "";
  for (let i = 0; i < text.length; i++) {
    xored += String.fromCharCode(text.charCodeAt(i) ^ keyChars.charCodeAt(i % keyChars.length));
  }
  return b64std(utf8(xored));
}

describe("HTTP Injector", () => {
  it("xxtea_roundTrips", () => {
    const plain = latin1("just a small xxtea test string!");
    const round = xxteaDecrypt(xxteaEncrypt(plain, EOO_MASTER_KEY), EOO_MASTER_KEY);
    assert.equal(Buffer.from(round).toString("latin1"), Buffer.from(plain).toString("latin1"));
  });

  it("ehi_sniffsBypassContainer", async () => {
    const iv2 = new Uint8Array(16).fill(0x13);
    const configJson =
      '{"configSalt":"EVZJNI",' +
      '"version":2,"locked":false,' +
      '"configMessage":"' + encodeConfigMessage("user: secret-user") + '"}';
    const inner = xxteaEncrypt(latin1(configJson), EOO_MASTER_KEY);
    const garbage = aesCbcEncryptPkcs7(EHI_L2_KEY_STATIC, iv2, inner);
    const parts = `${b64std(iv2)}:filler:${b64std(garbage)}`;
    const payload = aesCbcEncryptPkcs7(EHI_L1_KEY, EHI_SIDE_IV_0, latin1(parts));

    const container = [];
    const writeUtf = (s) => {
      const bytes = utf8(s);
      container.push((bytes.length >>> 8) & 0xff, bytes.length & 0xff, ...bytes);
    };
    writeUtf("EHI-HEADER");
    container.push(...new Uint8Array(8));
    writeUtf("EHI-NAME");
    container.push(...new Uint8Array(8));
    container.push(...be32Bytes(payload.length));
    container.push(...new Uint8Array(8));
    container.push(...payload);
    const file = new Uint8Array(container);

    const result = await sniff(file, "config.ehi");
    assert.ok(result.ok, result.message);
    assert.ok(result.prettyJson.includes("secret-user"));
    assert.ok(result.prettyJson.includes("2"));
  });
});

// ---------------------------------------------------------------------------
// fallbacks + regression guards
// ---------------------------------------------------------------------------

describe("fallbacks and regression guards", () => {
  it("plainJson_fallsBackToUnencryptedResult", async () => {
    const file = utf8('{"payload":"GET / HTTP/1.1","host":"plain.example.com"}');
    const result = await sniff(file, "unknown.cfg");
    assert.ok(result.ok);
    assert.ok(result.formatName.includes("JSON"));
    assert.ok(result.prettyJson.includes("plain.example.com"));
  });

  it("base64Json_fallsBackToUnencryptedResult", async () => {
    const inner = '{"host":"b64.example.com","port":"443"}';
    const result = await sniff(utf8(b64std(utf8(inner))), "unknown.cfg");
    assert.ok(result.ok);
    assert.ok(result.prettyJson.includes("b64.example.com"));
  });

  it("unknownBinary_reportsSupportedFormats", async () => {
    const file = new Uint8Array(64).map((_, i) => (i * 37 + 11) & 0xff);
    const result = await sniff(file, "mystery.bin");
    assert.ok(!result.ok);
    assert.ok(result.message.includes(".hc"));
    assert.ok(result.message.includes(".ehi"));
    assert.ok(result.rawPreview.length > 0);
  });

  it("corruption_reportsErrorNotCrash", async () => {
    const result = await sniff(new Uint8Array(16).fill(0x5a), "broken.hat");
    assert.ok(!result.ok);
  });

  it("binaryMojibake_isNeverReportedAsPlainTextConfig", async () => {
    const sample =
      "è?6áu- B«Ç[ðI®gI±i°©1sêêèa%1H¾¤m+üüLeFêàz¼È¾¿2_è¿õâèôÂÃè=+h¾9¾È¤ý0ÔÃ+Jã";
    let sb = "";
    while (sb.length < 9000) {
      sb += sample;
      if (sb.length % 7 === 0) sb += "@";
    }
    const result = await sniff(utf8(sb), "v2ray.hc");
    assert.ok(!result.ok, "mojibake tidak boleh dianggap teks config");
    assert.ok(result.message.includes(".hc"));
  });

  it("asciiNoise_isNeverReportedAsPlainTextConfig", async () => {
    let noise = "";
    for (let i = 0; i < 600; i++) {
      noise += i % 11 === 0 ? "@" : String.fromCharCode(33 + ((i * 17) % 90));
    }
    const result = await sniff(utf8(noise), "noise.hc");
    assert.ok(!result.ok);
  });

  it("vmessLink_isDecodedIntoFields", async () => {
    const json =
      '{"v":"2","ps":"MyVPS","add":"103.1.2.3","port":"443",' +
      '"id":"b831381d-6324-4d53-ad4f-8cda48b30811","aid":"0","net":"ws",' +
      '"type":"none","host":"cdn.example.com","path":"/wss","tls":"tls",' +
      '"sni":"sni.example.com"}';
    const result = await sniff(utf8(`vmess://${b64std(utf8(json))}`), "v2ray.txt");
    assert.ok(result.ok);
    assert.ok(result.formatName.toLowerCase().includes("vmess"));
    assert.ok(result.summary.some(([k, v]) => k === "address" && v === "103.1.2.3"));
    assert.ok(result.summary.some(([k, v]) => k === "port" && v === "443"));
    assert.ok(result.summary.some(([k, v]) => k === "sni" && v === "sni.example.com"));
    assert.ok(result.prettyJson.includes("b831381d-6324-4d53-ad4f-8cda48b30811"));
  });

  it("vlessLink_isDecodedIntoFields", async () => {
    const link =
      "vless://b831381d-6324-4d53-ad4f-8cda48b30811@1.2.3.4:443" +
      "?encryption=none&security=tls&sni=cdn.example.com&type=ws&host=cdn.example.com" +
      "&path=%2Fvless#MyVLESS";
    const result = await sniff(utf8(link), "akun.txt");
    assert.ok(result.ok);
    assert.ok(result.formatName.toLowerCase().includes("vless"));
    assert.ok(result.summary.some(([k, v]) => k === "address" && v === "1.2.3.4"));
    assert.ok(result.summary.some(([k, v]) => k === "sni" && v === "cdn.example.com"));
    assert.ok(result.summary.some(([k, v]) => k === "name" && v === "MyVLESS"));
  });

  it("plainKeyText_stillDetectedAsTeksConfig", async () => {
    const text =
      "payload: GET / HTTP/1.1[crlf]Host: example.com[crlf][crlf]\n" +
      "sshAddress: 5.6.7.8:22\npassword: rahasia123";
    const result = await sniff(utf8(text), "catatan.txt");
    assert.ok(result.ok);
    assert.ok(result.formatName.includes("Teks config"));
    assert.ok(result.summary.some(([k, v]) => k === "password" && v === "rahasia123"));
    assert.ok(result.summary.some(([k, v]) => k === "sshaddress" && v === "5.6.7.8:22"));
  });

  it("httpCustom_mojibakeRepaired_sniffsRoundTrip", async () => {
    const plain = "PAYLOAD[splitConfig]HOSTKU[splitConfig]false[splitConfig]false";
    const padded = pkcs7PadZero(latin1(plain));
    const blob = aesEcbEncryptNoPad(sha1Key16("hc_reborn_4"), padded);
    const mangled = doubleEncodeAsUtf8(blob);
    const result = await sniff(mangled, "rusak.hc");
    assert.ok(result.ok, `mojibake .hc harus terbuka: ${result.message}`);
    assert.ok(result.formatName.startsWith("HTTP Custom"));
    const rows = Object.fromEntries(result.summary.map(([k, v]) => [k, v]));
    assert.equal(rows["payload"], "PAYLOAD");
    assert.equal(rows["proxy"], "HOSTKU");
  });

  it("httpCustom_textChannelMangledClassic_sniffsRoundTrip", async () => {
    const plain = "PAYLOADKU[splitConfig]ssh.server.com:22[splitConfig]false";
    const blob = aesEcbEncryptNoPad(sha1Key16("hc_reborn_4"), pkcs7PadZero(latin1(plain)));
    const b64 = b64std(blob);
    let chars = "";
    for (let i = 0; i < b64.length; i++) {
      chars += String.fromCharCode(b64.charCodeAt(i) ^ HC_LEGACY_XOR[i % HC_LEGACY_XOR.length].codePointAt(0));
    }
    const latinBytes = new Uint8Array([...chars].map((c) => c.charCodeAt(0) & 0xff));
    const mangled = doubleEncodeAsUtf8(latinBytes);
    const result = await sniff(mangled, "kiriman.hc");
    assert.ok(result.ok, `file kirim-teks harus terbuka: ${result.message}`);
    const rows = Object.fromEntries(result.summary.map(([k, v]) => [k, v]));
    assert.equal(rows["payload"], "PAYLOADKU");
  });

  function pkcs7PadZero(data) {
    const out = new Uint8Array(data.length + ((16 - (data.length % 16)) % 16));
    out.set(data);
    return out;
  }

  function doubleEncodeAsUtf8(data) {
    let s = "";
    for (const b of data) s += String.fromCharCode(b & 0xff);
    return utf8(s);
  }

  it("hcFailure_errorIsAttributedToHcEngine_notBpf", async () => {
    const garbage = new Uint8Array(600).map((_, i) => ((i * 31 + 7) % 256) & 0xff);
    const result = await sniff(garbage, "bener.hc");
    assert.ok(!result.ok);
    const message = result.message ?? "";
    const primary = message.split("\n\nSemua mesin dekripsi")[0];
    assert.ok(
      primary.includes("HTTP Custom"),
      `error utama harus menyebut HTTP Custom: ${message}`
    );
    assert.ok(!primary.includes(".bpf"), `error utama tidak boleh salah tunjuk engine .bpf: ${primary}`);
  });
});
