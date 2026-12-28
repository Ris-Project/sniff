/**
 * Regresi untuk extractor akun menyatu (accounts.js): link, kredensial SSH,
 * pemangkasan duplikat, dan pemangkasan ulang vmess dari JSON.
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { extractAccounts, bareFromSshLink, fieldOf, summarizeAccounts } from "../src/engine/accounts.js";
import { sniffText } from "../src/engine/index.js";

describe("fieldOf", () => {
  it("memetakan nama field (termasuk prefiks) ke peran akun", () => {
    assert.equal(fieldOf("user"), "user");
    assert.equal(fieldOf("Username"), "user");
    assert.equal(fieldOf("ssh_user"), "user");
    assert.equal(fieldOf("Password"), "pass");
    assert.equal(fieldOf("ssh_host"), "host");
    assert.equal(fieldOf("address"), "host");
    assert.equal(fieldOf("port"), "port");
    assert.equal(fieldOf("uuid"), null);
    assert.equal(fieldOf("payload"), null);
    assert.equal(fieldOf("Proteksi"), null);
  });
});

describe("bareFromSshLink", () => {
  it("melepas scheme dan query/fragment", () => {
    assert.equal(bareFromSshLink("ssh://budi:rahasia@1.2.3.4:22"), "budi:rahasia@1.2.3.4:22");
    assert.equal(bareFromSshLink("ssh://budi:rahasia@1.2.3.4:22?timeout=5#nama"), "budi:rahasia@1.2.3.4:22");
    assert.equal(bareFromSshLink("ssh://budi@1.2.3.4"), "budi@1.2.3.4");
    assert.equal(bareFromSshLink("ssh://1.2.3.4:22"), null);
  });
});

describe("summarizeAccounts", () => {
  it("pasangan bergaya HTTP Custom: Username/Password/Host/Port [id]", () => {
    const rows = [
      ["Profile [a1]", "akunku"],
      ["Username [a1]", "budi"],
      ["Password [a1]", "rahasia"],
      ["Host [a1]", "10.0.0.1"],
      ["Port [a1]", "443"],
      ["SNI [a1]", "bug.example.com"],
    ];
    assert.deepEqual(summarizeAccounts(rows), ["budi:rahasia@10.0.0.1:443"]);
  });

  it("JSON nested (path titik) dan JSON datar sama hasilnya", () => {
    const nested = [
      ["ssh.user", "budi"],
      ["ssh.pass", "rahasia"],
      ["ssh.host", "1.2.3.4"],
      ["ssh.port", "22"],
    ];
    const flat = [
      ["ssh_user", "budi"],
      ["ssh_pass", "rahasia"],
      ["ssh_host", "1.2.3.4"],
      ["ssh_port", "22"],
    ];
    const expected = ["budi:rahasia@1.2.3.4:22"];
    assert.deepEqual(summarizeAccounts(nested), expected);
    assert.deepEqual(summarizeAccounts(flat), expected);
  });

  it("host berisi host:port dipisah sendiri; tanpa password tetap jadi baris", () => {
    const withPort = [
      ["user", "budi"],
      ["host", "1.2.3.4:8443"],
    ];
    assert.deepEqual(summarizeAccounts(withPort), ["budi@1.2.3.4:8443"]);
    const noPass = [
      ["username", "budi"],
      ["address", "1.2.3.4"],
      ["port", "22"],
    ];
    assert.deepEqual(summarizeAccounts(noPass), ["budi@1.2.3.4:22"]);
  });

  it("host tanpa user bukan akun", () => {
    assert.deepEqual(summarizeAccounts([["address", "1.2.3.4"], ["port", "443"]]), []);
  });
});

describe("extractAccounts", () => {
  it("mengumpulkan link berurutan + ssh:// dipecah jadi baris polos", () => {
    const vmess =
      "vmess://" + Buffer.from(JSON.stringify({ v: "2", ps: "A", add: "1.1.1.1", port: 443, id: "u1" })).toString("base64");
    const text = `awal\n${vmess}\nvless://uuid-abc@2.2.2.2:443?sni=b.example.com#V\nssh://budi:rahasia@3.3.3.3:22\n`;
    const accounts = extractAccounts({
      ok: true,
      summary: [["link", vmess]],
      keyInfo: "Tanpa enkripsi",
      prettyJson: null,
    });
    assert.deepEqual(accounts, [vmess]);
    const full = extractAccounts({ ok: true, summary: [["teks", text]], keyInfo: null, prettyJson: null });
    assert.deepEqual(full, [
      vmess,
      "vless://uuid-abc@2.2.2.2:443?sni=b.example.com#V",
      "ssh://budi:rahasia@3.3.3.3:22",
      "budi:rahasia@3.3.3.3:22",
    ]);
  });

  it("membangun ulang vmess:// dari objek JSON", () => {
    const doc = {
      profiles: [{ ps: "akunku", add: "1.2.3.4", port: 443, id: "abcd", aid: 0, net: "ws", tls: "tls" }],
    };
    const accounts = extractAccounts({
      ok: true,
      summary: [],
      keyInfo: null,
      prettyJson: JSON.stringify(doc),
    });
    assert.equal(accounts.length, 1);
    assert.match(accounts[0], /^vmess:\/\//);
    const decoded = JSON.parse(Buffer.from(accounts[0].slice(8), "base64").toString("utf8"));
    assert.equal(decoded.add, "1.2.3.4");
    assert.equal(decoded.port, "443");
    assert.equal(decoded.id, "abcd");
    assert.equal(decoded.ps, "akunku");
  });

  it("menggabungkan akun dari summary + JSON, tanpa duplikat", () => {
    const rows = [
      ["Username [a1]", "budi"],
      ["Password [a1]", "rahasia"],
      ["Host [a1]", "10.0.0.1"],
      ["Port [a1]", "443"],
    ];
    const accounts = extractAccounts({
      ok: true,
      summary: rows,
      keyInfo: null,
      prettyJson: JSON.stringify({ user: "budi", password: "rahasia", host: "10.0.0.1", port: 443 }),
    });
    assert.deepEqual(accounts, ["budi:rahasia@10.0.0.1:443"]);
  });

  it("maksimal 50 akun dan hasil gagal selalu kosong", () => {
    const many = [];
    for (let i = 0; i < 60; i++) many.push(`vless://id${i}@1.2.3.${i % 256}:443#N${i}`);
    const accounts = extractAccounts({ ok: true, summary: [["teks", many.join("\n")]] });
    assert.equal(accounts.length, 50);
    assert.deepEqual(extractAccounts({ ok: false }), []);
    assert.deepEqual(extractAccounts(null), []);
  });

  it("integrasi: teks config datar di-sniff → akun SSH menyatu", async () => {
    const text = "ssh_user: budi\nssh_pass: rahasia\nssh_host: 1.2.3.4\nssh_port: 22\nnote: akun utama";
    const result = await sniffText(text, "config.txt");
    assert.equal(result.ok, true);
    assert.ok(Array.isArray(result.accounts));
    assert.ok(result.accounts.includes("budi:rahasia@1.2.3.4:22"), JSON.stringify(result.accounts));
  });

  it("integrasi: link campuran di-sniff → satu blok akun", async () => {
    const vmess =
      "vmess://" + Buffer.from(JSON.stringify({ v: "2", ps: "S", add: "5.5.5.5", port: 80, id: "u9" })).toString("base64");
    const result = await sniffText(`${vmess}\nssh://budi:rahasia@9.9.9.9:22\n`, "links.txt");
    assert.equal(result.ok, true);
    assert.ok(result.accounts.includes(vmess));
    assert.ok(result.accounts.includes("budi:rahasia@9.9.9.9:22"));
  });
});
