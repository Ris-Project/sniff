/**
 * Cakupan format referensi (28 format file + skema URI ala @fzdecrypter_bot):
 *  - parser skema kustom (zivpn://, nad://, NADIA_SEC_V2:, nm-*, dll)
 *  - label nama aplikasi per ekstensi (.ktr, .nad, .1ftnl, ... dan .ktr.txt)
 *  - sesi password V2Box (sniff dengan opts.password)
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { sniff, sniffText } from "../src/engine/index.js";
import { findLinks, parseLink } from "../src/engine/sharelink.js";
import { appForExt, fileLabelForExt, appForLink, formatListText } from "../src/engine/formats.js";

const b64 = (o) => Buffer.from(typeof o === "string" ? o : JSON.stringify(o)).toString("base64");

describe("registry format referensi", () => {
  it("28 ekstensi file dipetakan ke nama aplikasinya", () => {
    const expected = [
      ["hc", "HTTP Custom"], ["ktr", "KPN Tunnel Revolution"], ["nad", "NadiaVPN"],
      ["xveon", "XVEON"], ["xvn", "XVEON"], ["v2box", "V2Box"], ["npvs", "NPVS"],
      ["npvt", "NPVT"], ["1ftnl", "1FTunnel"], ["tls", "TLS Tunnel"], ["hat", "HA Tunnel"],
      ["ssc", "SSC Custom"], ["sip", "SocksIP"], ["dark", "Dark Tunnel"], ["dt", "Dark Tunnel"],
      ["ehi", "HTTP Injector"], ["tnl", "Open Tunnel"], ["v2", "eV2ray"], ["nm", "NetMod"],
      ["ziv", "Zivpn"], ["sa", "Surya Tunnel"], ["st", "Surya Tunnel"], ["rr", "RustRay"],
      ["nx", "NxVPN"], ["nv", "NusaVpn"], ["pkconfig", "Pesawat Kertas"],
      ["cld", "Cloud Custom"], ["kozel", "KOZEL VPN"], ["lwk", "LUWAKLIEUK"],
      ["ct", "Drack VPN / Draksystem"], ["idl", "IDL VPN"],
    ];
    for (const [ext, app] of expected) {
      assert.equal(appForExt(ext), app, `ekstensi ${ext}`);
    }
    assert.equal(fileLabelForExt("ktr"), "KPN Tunnel Revolution (.ktr)");
  });

  it("teks /format berisi semua 28 format + 13 kelompok skema + 4 perintah", () => {
    const text = formatListText();
    assert.ok(text.includes("Format File yang Didukung"));
    assert.ok(text.includes(".1ftnl dan .1ftnl.txt (1FTunnel"));
    assert.ok(text.includes(".pkconfig dan .pkconfig.txt (Pesawat Kertas)"));
    assert.ok(text.includes(".idl (IDL VPN)"));
    assert.ok(text.includes("Format Link atau Teks URI yang Didukung"));
    assert.ok(text.includes("klmpk://"));
    assert.ok(text.includes("nm-xray-json://"));
    assert.ok(text.includes("/batal untuk membatalkan sesi input password"));
    assert.ok(text.includes("/bc untuk broadcast"));
  });
});

describe("parser skema URI kustom", () => {
  const cases = [
    ["zivpn://" + b64({ servername: "1.2.3.4", server_port: "443", uuid: "abc-uuid" }),
      ["app", "Zivpn", "servername", "1.2.3.4"]],
    ["NADIA_SEC_V2:" + b64({ host: "5.6.7.8", port: "22", user: "budi", pass: "pw" }),
      ["app", "NadiaVPN", "user", "budi"]],
    ["NADIA_SEC_PW2:" + b64({ host: "5.6.7.9", user: "budi2" }), ["app", "NadiaVPN"]],
    ["xveon://" + b64({ server: "9.9.9.9", port: "8443", sni: "bug.x.id" }),
      ["app", "XVEON", "sni", "bug.x.id"]],
    ["xveontunnel://" + b64({ server: "9.9.9.9" }), ["app", "XVEON"]],
    ["xvn1:" + b64("Payload: GET /HTTP/1.1[crlf]Host: x.id[crlf][crlf]\nProxy: 1.1.1.1:80"),
      ["app", "XVEON", "payload", "GET /HTTP/1.1"]],
    ["nm-vmess://" + b64({ add: "10.0.0.1", port: "443", id: "uuid-x" }),
      ["app", "NetMod", "add", "10.0.0.1"]],
    ["nm-ssh://budi:pw@10.0.0.2:22", ["app", "NetMod", "address", "10.0.0.2"]],
    ["nm-dns://" + b64("ns.slowdns.id:5353"), ["app", "NetMod", "raw", "ns.slowdns.id"]],
    ["svpn4:" + JSON.stringify({ hostname: "s.id", port: "443", uuid: "zz" }),
      ["app", "Surya Tunnel", "uuid", "zz"]],
    ["surya://" + b64({ host: "s.id" }), ["app", "Surya Tunnel"]],
    ["nxvpn://" + b64({ server: "nx.id", port: "443" }), ["app", "NxVPN"]],
    ["nv://" + b64({ host: "nv.id", port: "8443" }), ["app", "NusaVpn"]],
    ["klmpk://" + b64({ host: "kl.id", port: "443" }), ["app", "KLMPK VPN"]],
    ["1ftunnel://" + b64({ host: "1f.id", port: "443" }), ["app", "1FTunnel"]],
    ["tls://" + b64("payload: GET /HTTP/1.1[crlf]Host: tls.bug.id[crlf][crlf]\nproxy: 2.2.2.2:443"),
      ["app", "TLS Tunnel", "payload", "GET"]],
    ["npvt-ssh://host1.example.com:22@user1:pass1",
      ["address", "host1.example.com", "user", "user1"]],
    ["dark://" + b64({ type: "SSH", name: "Dark Test" }), ["app", "Dark Tunnel", "type", "SSH"]],
    ["dark://initconfig=" + b64({ type: "SSH", EncryptedUsername: "udin" }),
      ["app", "Dark Tunnel", "EncryptedUsername", "udin"]],
    ["v2box://import/?config=" + encodeURIComponent("vless://uuid@1.2.3.4:443?type=ws#V2B"),
      ["app", "V2Box", "config", "vless://uuid@1.2.3.4:443"]],
    ["nad://user:pass@1.2.3.4:443#AKUN", ["app", "NadiaVPN", "address", "1.2.3.4"]],
  ];
  for (const [link, expected] of cases) {
    it(`parse ${link.slice(0, 34)}...`, () => {
      assert.ok(findLinks(link).length === 1, `link "${link.slice(0, 20)}" harus terdeteksi`);
      const rows = parseLink(link);
      const map = Object.fromEntries(rows);
      for (let i = 0; i < expected.length; i += 2) {
        const key = expected[i];
        const value = expected[i + 1];
        const actual = map[key];
        assert.ok(actual !== undefined, `key "${key}" harus ada di ${JSON.stringify(map)}`);
        assert.ok(String(actual).includes(value), `${key}="${actual}" harus memuat "${value}"`);
      }
    });
  }

  it("appForLink menandai semua kelompok skema referensi", () => {
    const schemes = [
      "v2box", "nad", "nadia_sec_v2", "nadia_sec_pw2", "xveontunnel", "xveon", "xvn", "xvn1",
      "tls", "1ftunnel", "zivpn", "dark", "dtunnel", "dt", "npvt-ssh", "nm-vmess", "nm-vless",
      "nm-dns", "nm-trojan", "nm-ssh", "nm-ssr", "nm-xray-json", "nm-anything", "svpn4",
      "surya", "suryatunnel", "nxvpn", "nv", "klmpk",
    ];
    for (const scheme of schemes) {
      assert.ok(appForLink(scheme) !== null, `skema ${scheme}`);
    }
  });
});

describe("file teks format baru terbuka dengan nama aplikasi", () => {
  const cases = [
    ["config.ktr", "GET /HTTP/1.1[crlf]Host: ktr.bug.id[crlf][crlf]\nProxy: 1.2.3.4:443\n",
      "KPN Tunnel Revolution (.ktr)", "proxy"],
    ["config.nad", "server: 1.2.3.4\nport: 443\nuser: budi\npass: pw\n", "NadiaVPN (.nad)", "user"],
    ["config.1ftnl", "host: 1f.example.com\nport: 443\nsni: 1f.bug.id\n", "1FTunnel (.1ftnl)", "sni"],
    ["config.tnl", "payload: GET /HTTP/1.1[crlf]Host: otn.bug.id[crlf][crlf]\nproxy: 1.2.3.4:443\n",
      "Open Tunnel (.tnl)", "payload"],
    ["config.sa", "hostname: surya.id\nport: 443\nuuid: abc\n", "Surya Tunnel (.sa)", "uuid"],
    ["config.nx", "server: nx.example.com:443\nuser: u\npass: p\n", "NxVPN (.nx)", "server"],
    ["config.idl", "host: idl.example.com\nport: 443\nuuid: x-y-z\n", "IDL VPN (.idl)", "host"],
    ["config.ct", "server: drack.example.com:443\nusername: u\n", "Drack VPN / Draksystem (.ct)", "server"],
    ["config.kozel", "host: kozel.example.com\nport: 443\nuser: u\npass: p\n", "KOZEL VPN (.kozel)", "host"],
    ["config.pkconfig", "host: pk.example.com\nport: 443\n", "Pesawat Kertas (.pkconfig)", "host"],
    ["config.cld", "host: cld.example.com\nport: 443\npayload: GET /[crlf]\n",
      "Cloud Custom (.cld)", "payload"],
    ["config.ssc", "server: ssc.example.com:443\nuser: u\npass: p\n", "SSC Custom (.ssc)", "server"],
    ["config.sip", "host: sip.example.com\nport: 443\nuser: u\npass: p\n", "SocksIP (.sip)", "host"],
    ["config.rr", "host: rr.example.com\nport: 443\n", "RustRay (.rr)", "host"],
    ["config.nv", "host: nv.example.com\nport: 443\nuuid: nv-1\n", "NusaVpn (.nv)", "uuid"],
    ["config.v2", '{"add":"1.2.3.4","port":"443","id":"uuid-1","net":"ws"}', "eV2ray (.v2)", null],
  ];
  for (const [fileName, content, formatName, summaryKey] of cases) {
    it(`${fileName} → ${formatName}`, async () => {
      const result = await sniffText(content, fileName);
      assert.equal(result.ok, true, `harus terbuka: ${result.message}`);
      assert.equal(result.formatName, formatName);
      if (summaryKey !== null) {
        const keys = result.summary.map(([k]) => k);
        assert.ok(keys.includes(summaryKey), `${summaryKey} harus tampil di ${JSON.stringify(keys)}`);
      }
    });
  }

  it("ekstensi ganda config.ktr.txt tetap dikenali sebagai .ktr", async () => {
    const result = await sniffText("host: ktr.example.com\nport: 443\n", "config.ktr.txt");
    assert.equal(result.ok, true);
    assert.equal(result.formatName, "KPN Tunnel Revolution (.ktr)");
  });
});

describe("sesi password V2Box", () => {
  // Export V2Box terproteksi password: plaintext {} dengan key = password user.
  it("sniff(bytes, name, {password}) membuka export terproteksi password", async () => {
    const crypto = await import("node:crypto");
    const password = "rahasia123";
    const key = Buffer.concat([Buffer.from(password), Buffer.alloc(32 - password.length)]).subarray(0, 32);
    const nonce = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv("aes-256-gcm", key, nonce);
    const plain = Buffer.from('{"format":"V2Box export","configs":[]}', "utf8");
    const ct = Buffer.concat([cipher.update(plain), cipher.final()]);
    const tag = cipher.getAuthTag();
    const doc = {
      magic: "v2box_export",
      version: "1",
      isPasswordProtected: true,
      nonce: nonce.toString("base64"),
      ciphertext: ct.toString("base64"),
      tag: tag.toString("base64"),
    };
    const bytes = new TextEncoder().encode(JSON.stringify(doc));

    // Tanpa password → gagal dengan pesan password.
    const locked = await sniff(bytes, "locked.v2box");
    assert.equal(locked.ok, false);
    assert.ok(/password/i.test(locked.message));

    // Dengan password → terbuka.
    const opened = await sniff(bytes, "locked.v2box", { password });
    assert.equal(opened.ok, true, opened.message ?? "harus terbuka dengan password");
    assert.ok(opened.keyInfo.includes("password dari user"));
    assert.ok(opened.prettyJson.includes("V2Box export"));
  });
});
