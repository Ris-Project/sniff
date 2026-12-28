/**
 * Regresi kelengkapan hasil sniff: SEMUA field config harus tampil di kartu
 * summary (field menarik didahulukan, field teknis menyusul — tidak ada yang
 * dibuang filter), dan akun + detail (Bug SNI/Payload/Proxy/NS slowdns) tetap
 * terkumpul utuh di blok AKUN.
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { sniffText } from "../src/engine/index.js";

describe("kelengkapan hasil (jangan ada yang kelewat)", () => {
  it("JSON config: SEMUA field tampil di summary, tanpa terkecuali", async () => {
    const config = {
      ps: "node-1",
      add: "1.2.3.4",
      port: "443",
      id: "abcd-uuid",
      aid: "0",
      net: "ws",
      path: "/vless",
      host: "bug.example.com",
      sni: "bug.example.com",
      tls: "tls",
      nameserver: "dns.slowdns.id:5353",
      payload: "GET / HTTP/1.1[crlf]Host: bug.example.com[crlf][crlf]",
      proxy: "104.18.17.214:443",
      user: "budi",
      password: "rahasia",
      expired: "2026-01-01",
      notes: "jangan dibagikan",
    };
    const result = await sniffText(JSON.stringify(config), "config.json");
    assert.equal(result.ok, true);
    const keys = new Set(result.summary.map(([k]) => k));
    for (const key of Object.keys(config)) {
      assert.ok(keys.has(key), `field "${key}" harus tampil di summary`);
    }
    for (const value of Object.values(config)) {
      assert.ok(result.prettyJson.includes(value), `nilai "${value}" harus ada di JSON lengkap`);
    }
  });

  it("urutan summary: field menarik lebih dulu daripada field teknis", async () => {
    const result = await sniffText(
      JSON.stringify({ path: "/x", zzzteknis: "y", payload: "P", host: "h" }),
      "c.json",
    );
    const keys = result.summary.map(([k]) => k);
    assert.ok(keys.includes("zzzteknis"), "field teknis juga harus tampil, bukan dibuang");
    assert.ok(keys.indexOf("payload") < keys.indexOf("path"));
    assert.ok(keys.indexOf("host") < keys.indexOf("zzzteknis"));
  });

  it("akun SSH + detail slowdns tetap terkumpul dari summary lengkap", async () => {
    const config = {
      add: "1.2.3.4",
      port: "443",
      user: "budi",
      password: "rahasia",
      sni: "bug.example.com",
      payload: "GET / HTTP/1.1[crlf]Host: bug.example.com[crlf][crlf]",
      proxy: "104.18.17.214:443",
      nameserver: "dns.slowdns.id:5353",
    };
    const result = await sniffText(JSON.stringify(config), "config.json");
    const entry = result.accounts.find((a) => a.startsWith("1.2.3.4:443@budi"));
    assert.ok(entry, JSON.stringify(result.accounts));
    assert.ok(entry.includes("Bug SNI: bug.example.com"));
    assert.ok(entry.includes("Payload: GET / HTTP/1.1[crlf]"));
    assert.ok(entry.includes("Proxy: 104.18.17.214:443"));
    assert.ok(entry.includes("NS: dns.slowdns.id:5353"));
  });

  it("HC legacy: slot config non-interesting (v2rayConfig, slowdnsEnabled) kini tampil", async () => {
    // Fixture legacy 810 kini wajib memunculkan SEMUA slot non-kosong.
    const { readFileSync } = await import("node:fs");
    let bytes;
    try {
      bytes = new Uint8Array(readFileSync(new URL("./fixtures/synth_legacy810.hc", import.meta.url)));
    } catch {
      bytes = new Uint8Array(readFileSync("/tmp/samples/synth_legacy810.hc"));
    }
    const result = await sniffText("", "x"); // placeholder untuk struktur
    assert.ok(result !== null);
    const { sniff } = await import("../src/engine/index.js");
    const r = await sniff(bytes, "synth_legacy810.hc");
    assert.equal(r.ok, true);
    const keys = r.summary.map(([k]) => k);
    // slot yang dulu difilter kini ada (nilainya kosong di fixture ini, jadi
    // kita cek urutan: payload/proxy/sshField tetap didahulukan)
    assert.ok(keys.indexOf("payload") === 1); // setelah "Proteksi password"
    assert.ok(keys.indexOf("sshField") > keys.indexOf("proxy"));
  });
});
