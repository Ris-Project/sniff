/**
 * Regresi untuk extractor akun menyatu (accounts.js): link utuh, SSH gaya
 * host:port@user:pass + detail Bug SNI/Payload/Proxy/NS (slowdns), dedup,
 * dan pemangkasan ulang vmess dari JSON.
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  extractAccounts,
  bareFromSshLink,
  fieldOf,
  extraOf,
  extrasFromJson,
  summarizeAccounts,
} from "../src/engine/accounts.js";
import { sniffText } from "../src/engine/index.js";

describe("fieldOf & extraOf", () => {
  it("memetakan nama field (termasuk prefiks) ke peran akun", () => {
    assert.equal(fieldOf("user"), "user");
    assert.equal(fieldOf("Username"), "user");
    assert.equal(fieldOf("ssh_user"), "user");
    assert.equal(fieldOf("Password"), "pass");
    assert.equal(fieldOf("ssh_host"), "host");
    assert.equal(fieldOf("address"), "host");
    assert.equal(fieldOf("port"), "port");
    assert.equal(fieldOf("proxy"), "proxyhost");
    assert.equal(fieldOf("uuid"), null);
    assert.equal(fieldOf("Proteksi"), null);
  });

  it("memetakan field detail (Bug SNI, Payload, Proxy, NS/slowdns)", () => {
    assert.equal(extraOf("payload"), "payload");
    assert.equal(extraOf("Payload"), "payload");
    assert.equal(extraOf("proxy"), "proxy");
    assert.equal(extraOf("sni"), "sni");
    assert.equal(extraOf("Bug"), "sni");
    assert.equal(extraOf("bug_sni"), "sni");
    assert.equal(extraOf("nameserver"), "ns");
    assert.equal(extraOf("ssh_ns"), "ns");
    assert.equal(extraOf("dns_server"), "ns");
    assert.equal(extraOf("uuid"), null);
  });
});

describe("bareFromSshLink", () => {
  it("ssh:// → host:port@user:pass (tanpa scheme/query/fragment)", () => {
    assert.equal(bareFromSshLink("ssh://budi:rahasia@1.2.3.4:22"), "1.2.3.4:22@budi:rahasia");
    assert.equal(
      bareFromSshLink("ssh://budi:rahasia@1.2.3.4:22?timeout=5#nama"),
      "1.2.3.4:22@budi:rahasia",
    );
    assert.equal(bareFromSshLink("ssh://budi@1.2.3.4"), "1.2.3.4@budi");
    assert.equal(bareFromSshLink("ssh://1.2.3.4:22"), null);
  });
});

describe("summarizeAccounts", () => {
  it("pasangan bergaya HTTP Custom → host:port@user:pass + Bug SNI", () => {
    const rows = [
      ["Profile [a1]", "akunku"],
      ["Username [a1]", "budi"],
      ["Password [a1]", "rahasia"],
      ["Host [a1]", "10.0.0.1"],
      ["Port [a1]", "443"],
      ["SNI [a1]", "bug.example.com"],
    ];
    assert.deepEqual(summarizeAccounts(rows), [
      "10.0.0.1:443@budi:rahasia\nBug SNI: bug.example.com",
    ]);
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
    const expected = ["1.2.3.4:22@budi:rahasia"];
    assert.deepEqual(summarizeAccounts(nested), expected);
    assert.deepEqual(summarizeAccounts(flat), expected);
  });

  it("contoh lengkap user: Bug SNI + Payload + Proxy menyatu di bawah akun", () => {
    const rows = [
      ["ssh_host", "freeserver.nevpn.my.id"],
      ["ssh_port", "80"],
      ["ssh_user", "newbie"],
      ["ssh_pass", "Store26"],
      ["sni", "freeserver.nevpn.my.id"],
      [
        "payload",
        "HEAD / HTTP/1.1[crlf]Host: io.ruangguru.com[crlf][crlf]PATCH / HTTP/1.1[crlf]Host: [host][crlf]Upgrade: websocket[crlf][crlf][split]HTTP/ 1[crlf][crlf]",
      ],
      ["proxy", "104.18.17.214:443"],
    ];
    assert.deepEqual(summarizeAccounts(rows), [
      "freeserver.nevpn.my.id:80@newbie:Store26\n" +
        "Bug SNI: freeserver.nevpn.my.id\n" +
        "Payload: HEAD / HTTP/1.1[crlf]Host: io.ruangguru.com[crlf][crlf]PATCH / HTTP/1.1[crlf]Host: [host][crlf]Upgrade: websocket[crlf][crlf][split]HTTP/ 1[crlf][crlf]\n" +
        "Proxy: 104.18.17.214:443",
    ]);
  });

  it("slowdns: NS (nameserver) ikut tampil", () => {
    const rows = [
      ["ssh_host", "1.2.3.4"],
      ["ssh_port", "22"],
      ["ssh_user", "budi"],
      ["ssh_pass", "rahasia"],
      ["ns", "ns.slowdns.example.com:5353"],
    ];
    assert.deepEqual(summarizeAccounts(rows), [
      "1.2.3.4:22@budi:rahasia\nNS: ns.slowdns.example.com:5353",
    ]);
  });

  it("proxy jadi host hanya kalau tidak ada host lain; Proxy tetap tampil", () => {
    const onlyProxy = [
      ["user", "budi"],
      ["pass", "rahasia"],
      ["proxy", "104.18.17.214:443"],
    ];
    assert.deepEqual(summarizeAccounts(onlyProxy), [
      "104.18.17.214:443@budi:rahasia\nProxy: 104.18.17.214:443",
    ]);
    const preferHost = [
      ["user", "budi"],
      ["host", "1.2.3.4"],
      ["port", "22"],
      ["proxy", "104.18.17.214:443"],
    ];
    assert.deepEqual(summarizeAccounts(preferHost), [
      "1.2.3.4:22@budi\nProxy: 104.18.17.214:443",
    ]);
  });

  it("fallback detail dari JSON penuh (field yang difilter dari summary)", () => {
    const rows = [
      ["ssh.user", "budi"],
      ["ssh.pass", "rahasia"],
      ["ssh.host", "1.2.3.4"],
      ["ssh.port", "22"],
    ];
    assert.deepEqual(summarizeAccounts(rows, { payload: "GET / HTTP/1.1[crlf]" }), [
      "1.2.3.4:22@budi:rahasia\nPayload: GET / HTTP/1.1[crlf]",
    ]);
  });

  it("host berisi host:port dipisah sendiri; tanpa password tetap jadi baris", () => {
    const withPort = [["user", "budi"], ["host", "1.2.3.4:8443"]];
    assert.deepEqual(summarizeAccounts(withPort), ["1.2.3.4:8443@budi"]);
    const noPass = [
      ["username", "budi"],
      ["address", "1.2.3.4"],
      ["port", "22"],
    ];
    assert.deepEqual(summarizeAccounts(noPass), ["1.2.3.4:22@budi"]);
  });

  it("config tanpa akun tapi berisi payload/proxy tetap tampil sebagai entri", () => {
    const rows = [["payload", "HEAD / HTTP/1.1[crlf]Host: bug.id[crlf][crlf]"], ["proxy", "1.1.1.1:443"]];
    assert.deepEqual(summarizeAccounts(rows), [
      "Payload: HEAD / HTTP/1.1[crlf]Host: bug.id[crlf][crlf]\nProxy: 1.1.1.1:443",
    ]);
  });
});

describe("extrasFromJson", () => {
  it("mengumpulkan payload/sni/ns dari JSON bersarang", () => {
    const doc = {
      config: { payload: "GET / HTTP/1.1[crlf]", ssh: { ns: "ns.slowdns.id:5353" } },
      sni: "bug.example.com",
    };
    assert.deepEqual(extrasFromJson(JSON.stringify(doc)), {
      payload: "GET / HTTP/1.1[crlf]",
      ns: "ns.slowdns.id:5353",
      sni: "bug.example.com",
    });
  });

  it("JSON rusak → kosong", () => {
    assert.deepEqual(extrasFromJson("{bukan json"), {});
  });
});

describe("extractAccounts", () => {
  it("link utuh (dengan query + fragment) + ssh:// dipecah gaya host dulu", () => {
    const vless =
      "vless://ab3ecb9c-c23f-4b47-8bc7-51493f42b6d9@support.zoom.us:443?encryption=none&type=ws&host=support.zoom.us.testing.priasawit.web.id&headerType=none&path=%2Fvless&security=tls&sni=support.zoom.us.testing.priasawit.web.id#XL%20CONFRINCE";
    const full = extractAccounts({
      ok: true,
      summary: [["teks", `${vless}\nssh://budi:rahasia@3.3.3.3:22\n`]],
      keyInfo: null,
      prettyJson: null,
    });
    assert.deepEqual(full, [
      vless,
      "ssh://budi:rahasia@3.3.3.3:22",
      "3.3.3.3:22@budi:rahasia",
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

  it("maksimal 50 akun dan hasil gagal selalu kosong", () => {
    const many = [];
    for (let i = 0; i < 60; i++) many.push(`vless://id${i}@1.2.3.${i % 256}:443#N${i}`);
    const accounts = extractAccounts({ ok: true, summary: [["teks", many.join("\n")]] });
    assert.equal(accounts.length, 50);
    assert.deepEqual(extractAccounts({ ok: false }), []);
    assert.deepEqual(extractAccounts(null), []);
  });

  it("integrasi: config EHI-style di-sniff → akun SSH + Bug SNI + Payload + Proxy", async () => {
    const text =
      "ssh_host: freeserver.nevpn.my.id\n" +
      "ssh_port: 80\n" +
      "ssh_user: newbie\n" +
      "ssh_pass: Store26\n" +
      "sni: freeserver.nevpn.my.id\n" +
      "payload: HEAD / HTTP/1.1[crlf]Host: io.ruangguru.com[crlf][crlf]\n" +
      "proxy: 104.18.17.214:443\n";
    const result = await sniffText(text, "config.ehi.txt");
    assert.equal(result.ok, true);
    assert.ok(Array.isArray(result.accounts));
    assert.ok(
      result.accounts.some((a) =>
        a.startsWith("freeserver.nevpn.my.id:80@newbie:Store26\nBug SNI: freeserver.nevpn.my.id"),
      ),
      JSON.stringify(result.accounts),
    );
    assert.ok(result.accounts[0].includes("Proxy: 104.18.17.214:443"));
  });

  it("integrasi: link campuran di-sniff → satu blok akun", async () => {
    const vmess =
      "vmess://" + Buffer.from(JSON.stringify({ v: "2", ps: "S", add: "5.5.5.5", port: 80, id: "u9" })).toString("base64");
    const result = await sniffText(`${vmess}\nssh://budi:rahasia@9.9.9.9:22\n`, "links.txt");
    assert.equal(result.ok, true);
    assert.ok(result.accounts.includes(vmess));
    assert.ok(result.accounts.includes("9.9.9.9:22@budi:rahasia"));
  });

  it("integrasi: contoh user (link vless + baris ssh/payload/proxy) persis seperti diharapkan", async () => {
    const vless =
      "vless://ab3ecb9c-c23f-4b47-8bc7-51493f42b6d9@support.zoom.us:443?encryption=none&type=ws&host=support.zoom.us.testing.priasawit.web.id&headerType=none&path=%2Fvless&security=tls&sni=support.zoom.us.testing.priasawit.web.id#XL%20CONFRINCE";
    const text = [
      vless,
      "ssh_host: freeserver.nevpn.my.id",
      "ssh_port: 80",
      "ssh_user: newbie",
      "ssh_pass: Store26",
      "sni: freeserver.nevpn.my.id",
      "payload: HEAD / HTTP/1.1[crlf]Host: io.ruangguru.com[crlf][crlf]",
      "proxy: 104.18.17.214:443",
      "ns: dns.slowdns.example.com:5353",
    ].join("\n");
    const result = await sniffText(text, "contoh.txt");
    assert.equal(result.ok, true);
    assert.equal(result.accounts[0], vless);
    const sshEntry = result.accounts.find((a) => a.startsWith("freeserver.nevpn.my.id:80@newbie:Store26"));
    assert.ok(sshEntry, JSON.stringify(result.accounts));
    assert.ok(sshEntry.includes("Bug SNI: freeserver.nevpn.my.id"));
    assert.ok(sshEntry.includes("Payload: HEAD / HTTP/1.1[crlf]"));
    assert.ok(sshEntry.includes("Proxy: 104.18.17.214:443"));
    assert.ok(sshEntry.includes("NS: dns.slowdns.example.com:5353"));
    // Tidak ada entri "Bug SNI" liar dari field link vless
    assert.ok(!result.accounts.some((a) => a.startsWith("Bug SNI: support.zoom.us")));
  });
});
