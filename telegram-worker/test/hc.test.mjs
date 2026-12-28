/**
 * HTTP Custom (.hc) tests:
 *  - HCX4 n19 (container 14) via the synthetic file from scripts/proto_n19.py
 *    AND the real-world Kotlin fixture constant (test/fixtures.mjs).
 *  - legacy build-810 / legacy cfg.content / HCCFG b7 (synthetic + fixtures).
 *  - the truncated user sample must fail gracefully (ok=false, no throw).
 *
 * Every expected value below comes from the generator scripts
 * (scripts/proto_n19.py, scripts/gen_hc_fixtures.py) or from the proven
 * Kotlin expectations in SniffersFixtureTest.kt.
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import { sniff } from "../src/engine/index.js";
import { deriveKey } from "../src/engine/hcnative.js";
import { hexEncode, utf8Encode } from "../src/engine/bytes.js";
import {
  HCX4_N19,
  HC_LEGACY_810,
  HC_LEGACY_CONTENT,
  HC_HCCFG_B7,
} from "./fixtures.mjs";

const b64 = (s) => Uint8Array.from(Buffer.from(s, "base64"));
const read = (p) => new Uint8Array(readFileSync(p));
/** Fixture di-commit di repo (test/fixtures/); /tmp/samples hanya fallback. */
function readFixture(name) {
  try {
    return new Uint8Array(readFileSync(new URL(`./fixtures/${name}`, import.meta.url)));
  } catch {
    return new Uint8Array(readFileSync(`/tmp/samples/${name}`));
  }
}

describe("HCX4 n19 (container 14)", () => {
  it("decodes synth_n19.hc with the proto_n19.py payload", async () => {
    const result = await sniff(readFixture("synth_n19.hc"), "synth_n19.hc");
    assert.equal(result.ok, true, result.message ?? "must open");
    assert.equal(result.formatName, "HTTP Custom modern (.hc)");
    assert.equal(result.keyInfo, "HCX4 container 14 (n19) — XChaCha20-Poly1305 + HKDF native");

    const summary = Object.fromEntries(result.summary.map(([k, v]) => [k, v]));
    assert.equal(summary["Kontainer"], "14 (n19)");
    assert.equal(summary["Profile [p0]"], "cloud.fikystore.my.id");
    assert.equal(summary["Host [p0]"], "cloud.fikystore.my.id");
    assert.equal(summary["Port [p0]"], "80");
    assert.ok(summary["Link [p0]"]?.startsWith("vmess://"));

    const doc = JSON.parse(result.prettyJson);
    assert.equal(doc.container, 14);
    assert.equal(doc.keyScheme, "n19");
    // manifest section (proto_n19.py: config object)
    assert.equal(doc.config.schemaVersion, "14");
    assert.equal(doc.config.createdAtMillis, "1735000000000");
    assert.equal(doc.config.protection.accessMode, "public");
    // profile section (proto_n19.py: profile object, HPR1 runtime-wrapped)
    const profile = doc.profiles.p0;
    assert.equal(profile.name, "cloud.fikystore.my.id");
    assert.equal(profile.protocolType, "vless");
    assert.equal(profile.host, "cloud.fikystore.my.id");
    assert.equal(profile.port, "80");
    assert.equal(profile.createdAt, "1735000000000");
    assert.equal(profile.configJson.id, "c5c60d90-dcfa-420e-9a9b-0242da7776c5");
    assert.equal(profile.configJson.ps, "cloud");
    assert.equal(profile.configJson.net, "ws");
    assert.equal(profile.configJson.path, "/vmess");
    assert.equal(profile.configJson.sni, "cloud.fikystore.my.id");
  });

  it("decodes the Kotlin HCX4_N19 real-world fixture identically", async () => {
    const result = await sniff(b64(HCX4_N19), "cloud.hc");
    assert.equal(result.ok, true, result.message ?? "must open");
    assert.ok(result.formatName.startsWith("HTTP Custom modern"));
    const json = result.prettyJson;
    assert.ok(json.includes("cloud.fikystore.my.id"));
    assert.ok(json.includes("c5c60d90-dcfa-420e-9a9b-0242da7776c5"));
    assert.ok(json.includes("vless"));
    assert.ok(result.summary.some(([k]) => k.startsWith("Link")));
    assert.ok(result.summary.some(([k, v]) => k.startsWith("Host") && v === "cloud.fikystore.my.id"));
  });

  it("native midstate HMAC envelope key matches the reference derivation", () => {
    // Regression for the SHA-256 K-table bug: the HCX4 envelope key must equal
    // the constant derived by scripts/proto_n19.py / HCNative.kt.
    const key = deriveKey(
      utf8Encode("hc-envelope-seal-v4 xyz.easypro.httpcustom"),
      utf8Encode("hc-envelope-seal-salt-v4"),
      utf8Encode("hc-envelope-seal-info-v4")
    );
    assert.equal(
      hexEncode(key),
      "aa69ca025625f2bd9c675f5d7091dda06ad98cb38ba4476683eb0d8d8025af49"
    );
  });
});

describe("HC legacy build-810 (a.xy)", () => {
  it("decodes synth_legacy810.hc with the generator's slot values", async () => {
    const result = await sniff(readFixture("synth_legacy810.hc"), "synth_legacy810.hc");
    assert.equal(result.ok, true, result.message ?? "must open");
    assert.ok(result.formatName.startsWith("HTTP Custom"));
    const rows = Object.fromEntries(result.summary.map(([k, v]) => [k, v]));
    assert.equal(rows["Proteksi password"], "https://example.com/ref");
    assert.equal(rows["payload"], "GET /HTTP/1.1[crlf]Host: example.com[crlf]");
    assert.equal(rows["proxy"], "103.3.60.21:8000");
    assert.equal(rows["sshField"], "user1:22@ssh1.example.com:443");
    assert.equal(rows["ovpnUserAndPass"], "ovpnuser:ovpnpass");
    assert.equal(rows["sni"], "sni.example.com");
    assert.equal(rows["name"], "My Config");
    assert.equal(rows["version"], "810");
    assert.equal(rows["dnsResolver"], "8.8.8.8");
  });

  it("decodes the Kotlin HC_LEGACY_810 fixture identically", async () => {
    const result = await sniff(b64(HC_LEGACY_810), "legacy.hc");
    assert.equal(result.ok, true, result.message ?? "must open");
    assert.ok(result.formatName.startsWith("HTTP Custom"));
    const json = result.prettyJson;
    assert.ok(json.includes("GET /HTTP/1.1[crlf]Host: example.com[crlf]"));
    assert.ok(json.includes("103.3.60.21:8000"));
    assert.ok(json.includes("user1:22@ssh1.example.com:443"));
    assert.ok(json.includes("My Config"));
  });
});

describe("HC legacy cfg.content (rst AES)", () => {
  it("decodes synth_legacy_content.hc (payload + area protection)", async () => {
    const result = await sniff(readFixture("synth_legacy_content.hc"), "synth_legacy_content.hc");
    assert.equal(result.ok, true, result.message ?? "must open");
    const rows = Object.fromEntries(result.summary.map(([k, v]) => [k, v]));
    assert.equal(rows["Proteksi area"], "area1");
    assert.equal(rows["payload"], "GET /HTTP/1.1[crlf]Host: example.com[crlf]");
    assert.equal(rows["proxy"], "103.3.60.21:8000");
    // Reference (Kotlin HttpCustomSniffer.legacyContent) behaviour pinned:
    // the loop skips empty slots then names fields by running index, so the
    // generator's plaintext slot "ovpnuser:ovpnpass" (17 bytes > 16) goes
    // through the aggressive decodeField and surfaces as the 1-byte ChaCha
    // fragment "J" under expiryTime. The JVM sniffer produces the exact same
    // value; the true slot-4 expiry value in the generator is empty/absent.
    assert.equal(rows["expiryTime"], "J");
    assert.equal(rows["notes"], "My Config");
    assert.equal(rows["sshField"], "ssh");
  });

  it("decodes the Kotlin HC_LEGACY_CONTENT fixture identically", async () => {
    const result = await sniff(b64(HC_LEGACY_CONTENT), "content.hc");
    assert.equal(result.ok, true, result.message ?? "must open");
    const json = result.prettyJson;
    assert.ok(json.includes("GET /HTTP/1.1[crlf]Host: example.com[crlf]"));
    assert.ok(json.includes("area1"));
  });
});

describe("HCCFG b7 envelope (n7 HMAC key schedule)", () => {
  it("decodes synth_hccfg_b7.hc with the generator's profile", async () => {
    const result = await sniff(readFixture("synth_hccfg_b7.hc"), "synth_hccfg_b7.hc");
    assert.equal(result.ok, true, result.message ?? "must open");
    assert.equal(result.formatName, "HTTP Custom modern (.hc)");
    assert.equal(result.keyInfo, "HCCFG v7 (n7) — XChaCha20-Poly1305 + HKDF");
    const rows = Object.fromEntries(result.summary.map(([k, v]) => [k, v]));
    assert.equal(rows["Mode"], "n7");
    assert.equal(rows["Profile [s0]"], "name");
    assert.equal(rows["Host [s0]"], "1.2.3.4");
    assert.equal(rows["Port [s0]"], "22");
    assert.equal(rows["Username [s0]"], "u");
    assert.equal(rows["Password [s0]"], "p");
    const doc = JSON.parse(result.prettyJson);
    assert.equal(doc.mainConfig.g.v, "hello");
  });

  it("decodes the Kotlin HC_HCCFG_B7 fixture identically", async () => {
    const result = await sniff(b64(HC_HCCFG_B7), "hccfg.hc");
    assert.equal(result.ok, true, result.message ?? "must open");
    assert.ok(result.formatName.startsWith("HTTP Custom modern"));
    const json = result.prettyJson;
    assert.ok(json.includes("hello"));
    assert.ok(json.includes('"host": "1.2.3.4"'));
    assert.ok(json.includes('"port": "22"'));
  });
});

describe("Graceful failures", () => {
  it("user_hc_full.hex (truncated) fails without throwing", async () => {
    const bytes = readFixture("user_hc_full.hex");
    const result = await sniff(bytes, "user_hc_full.hex");
    assert.equal(result.ok, false);
    assert.equal(result.formatName, "Tidak dikenali");
    assert.ok(typeof result.message === "string" && result.message.length > 0);
    assert.ok(result.rawPreview !== null);
  });
});
