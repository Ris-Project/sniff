/**
 * ZIVPN Tunnel (.ziv) tests against the real-world sample and the published
 * golden reference result (/tmp/samples/ziv_result.txt).
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import { sniff } from "../src/engine/index.js";

const SAMPLE = "/tmp/samples/original.ziv";
const REFERENCE = "/tmp/samples/ziv_result.txt";

/** Fixture di-commit di repo (test/fixtures/); /tmp/samples hanya fallback. */
function loadFixture(name, encoding) {
  try {
    return readFileSync(new URL(`./fixtures/${name}`, import.meta.url), encoding);
  } catch {
    return readFileSync(`${"/tmp/samples/"}${name}`, encoding);
  }
}

describe("ZIVPN Tunnel sniffer", () => {
  it("decodes original.ziv with the channel reference format name", async () => {
    const bytes = new Uint8Array(loadFixture("original.ziv"));
    const result = await sniff(bytes, "original.ziv");
    assert.equal(result.ok, true, result.message ?? "must open");
    assert.equal(result.formatName, "ZIVPN Tunnel (.ziv)");
    assert.equal(result.message, null);
  });

  it("summary carries the golden-reference key/value pairs", async () => {
    const bytes = new Uint8Array(loadFixture("original.ziv"));
    const result = await sniff(bytes, "original.ziv");
    const reference = loadFixture("ziv_result.txt", "utf8");
    const expected = [
      ["sshPortaLocal", "1080"],
      ["udpResolver", "127.0.0.1:7300"],
      ["file.appVersionCode", "24"],
      ["udpauth", "maxtero"],
      ["tunnelType", "4"],
      ["dnsForward", "0"],
    ];
    for (const [key, value] of expected) {
      const row = result.summary.find(([k]) => k === key);
      assert.ok(row !== undefined, `summary must contain key "${key}"`);
      assert.equal(row[1], value);
      // the pair must literally appear in the published golden result
      const jsonPair =
        reference.includes(`"${key}": ${JSON.stringify(value)}`) ||
        reference.includes(`"${key}": ${value}`);
      assert.ok(jsonPair, `"${key}: ${value}" must appear in ziv_result.txt`);
    }
  });

  it("banner text is decoded, never mojibake", async () => {
    const bytes = new Uint8Array(loadFixture("original.ziv"));
    const result = await sniff(bytes, "original.ziv");
    assert.ok(result.prettyJson.includes("BIENVENIDOS"));
    assert.ok(result.prettyJson.includes("tunnelType"));
  });
});
