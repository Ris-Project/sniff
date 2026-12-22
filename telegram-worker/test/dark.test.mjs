/**
 * Dark Tunnel (.dark) tests against the real-world sample and the published
 * golden reference result (/tmp/samples/dark_result.txt).
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import { sniff } from "../src/engine/index.js";

const SAMPLE = "/tmp/samples/original.dark";
const REFERENCE = "/tmp/samples/dark_result.txt";

describe("Dark Tunnel sniffer", () => {
  it("decodes original.dark with the channel reference format name", async () => {
    const bytes = new Uint8Array(readFileSync(SAMPLE));
    const result = await sniff(bytes, "original.dark");
    assert.equal(result.ok, true, result.message ?? "must open");
    assert.equal(result.formatName, "Dark Tunnel (.dark)");
    assert.equal(result.message, null);
  });

  it("summary carries the golden-reference key/value pairs", async () => {
    const bytes = new Uint8Array(readFileSync(SAMPLE));
    const result = await sniff(bytes, "original.dark");
    const reference = readFileSync(REFERENCE, "utf8");
    const expected = [
      ["type", "SSH"],
      ["name", "🌟SSH Movistar Sin Redes"],
      ["VersionCode", "32"],
      ["VersionName", "1.0.26"],
      ["EncryptedUsername", "romy"],
      ["TunnelType", "SSH"],
      ["ExpiredAtTimestamp", "0"],
    ];
    for (const [key, value] of expected) {
      const row = result.summary.find(([k]) => k === key);
      assert.ok(row !== undefined, `summary must contain key "${key}"`);
      assert.equal(row[1], value);
      // the pair must literally appear in the published golden result
      // (summary values are strings; the reference JSON may hold them quoted
      // or as bare numbers, e.g. "VersionCode": 32)
      const quoted = reference.includes(`"${key}": ${JSON.stringify(value)}`);
      const bare = reference.includes(`"${key}": ${value}`);
      assert.ok(
        quoted || bare,
        `"${key}: ${value}" must appear in dark_result.txt`
      );
    }
  });

  it("banner text is decoded, never mojibake", async () => {
    const bytes = new Uint8Array(readFileSync(SAMPLE));
    const result = await sniff(bytes, "original.dark");
    assert.ok(result.prettyJson.includes("BIENVENIDOS"));
  });
});
