/**
 * Kumpulkan SEMUA akun tunnel dari satu hasil sniff menjadi satu daftar entri
 * polos — satu entri = satu akun siap salin/tempel ke aplikasi tunnel, plus
 * baris detail config yang menyatu di bawah akunnya supaya mudah dipahami.
 *
 * Format (mengikuti kebiasaan aplikasi tunnel Indonesia):
 *   - link : vless://uuid@host:443?...#Nama  (persis seperti aslinya)
 *   - ssh  : host:port@user:pass
 *            Bug SNI: host-bug    (jika ada)
 *            Payload: GET / HTTP/1.1[crlf]...  (jika ada)
 *            Proxy: 1.2.3.4:443   (jika ada)
 *            NS: ns.slowdns       (jika ada — slowdns)
 *
 * Sumber akun (semuanya dipakai, urutan muncul dipertahankan, duplikat dibuang):
 *  1. Link tunnel mentah di mana pun (summary, keyInfo, plainText, prettyJson)
 *  2. Link ssh:// dipecah juga jadi `host:port@user:pass`
 *  3. Pasangan field akun dari summary (Username [id], ssh.user, ssh_user, ...)
 *  4. vmess:// dibangun ulang dari objek JSON (config .dark/.bpf/.v2box)
 *
 * Port of AccountExtractor.kt — perilaku harus identik di kedua sisi.
 */
import { base64Encode, utf8Encode } from "./bytes.js";

const LINK_RE =
  /\b(vmess|vless|trojan|ss|ssr|ssh|sftp|socks|socks5|hysteria|hysteria2|hy2|tuic|juicity|naive|snell|mieru):\/\/[^\s"'<>]+/gi;

const USER_KEYS = new Set(["user", "username", "email", "login", "account"]);
const PASS_KEYS = new Set(["pass", "password", "pwd"]);
const HOST_KEYS = new Set(["host", "address", "server", "add", "hostname", "ip", "bug"]);
const HOST_FALLBACK_KEYS = new Set(["proxy"]);
const PORT_KEYS = new Set(["port"]);
const FIELD_PREFIXES = ["ssh_", "vless_", "vmess_", "v2ray_", "v2_", "proxy_", "server_"];

/** Nama field → jenis detail tambahan yang ditampilkan di bawah akun. */
const EXTRA_KEYS = new Map([
  ["payload", "payload"],
  ["proxy", "proxy"],
  ["sni", "sni"],
  ["bug", "sni"],
  ["bug_sni", "sni"],
  ["snibug", "sni"],
  ["ns", "ns"],
  ["nameserver", "ns"],
  ["dns", "ns"],
  ["dns_server", "ns"],
  ["public_dns", "ns"],
  ["slowdns_ns", "ns"],
  ["dns_ns", "ns"],
]);
const EXTRA_ORDER = ["sni", "payload", "proxy", "ns"];
const EXTRA_LABELS = { sni: "Bug SNI", payload: "Payload", proxy: "Proxy", ns: "NS" };

const BRACKET_KEY = /^(.*?)\s*\[([^\]]*)\]$/;
const HOST_PORT_LINE = /^(\[[^\]]+\]|[^:\s]+):(\d{1,5})$/;

const MAX_ACCOUNTS = 50;
const MAX_LINE = 1500;
const MAX_VALUE = 400;

/**
 * @param {{ok:boolean, summary?:Array<[string,string]>, keyInfo:(string|null),
 *          plainText:(string|null), prettyJson:(string|null)}} outcome hasil sniff
 * @returns {string[]} daftar entri akun (bisa kosong; satu entri bisa multi-baris)
 */
export function extractAccounts(outcome) {
  if (!outcome || outcome.ok !== true) return [];
  const seen = new Set();
  const accounts = [];
  const push = (line) => {
    const t = String(line || "").trim();
    if (!t || t.length > MAX_LINE) return;
    if (!seen.has(t)) {
      seen.add(t);
      accounts.push(t);
    }
  };

  // 1 + 2. Link mentah di mana pun; ssh:// juga dipecah jadi host:port@user:pass.
  const texts = [];
  for (const [, value] of outcome.summary || []) texts.push(String(value));
  if (outcome.keyInfo) texts.push(String(outcome.keyInfo));
  if (outcome.plainText) texts.push(String(outcome.plainText));
  if (outcome.prettyJson) texts.push(String(outcome.prettyJson));
  for (const text of texts) {
    for (const match of text.matchAll(LINK_RE)) {
      const link = match[0];
      push(link);
      const scheme = link.slice(0, link.indexOf("://")).toLowerCase();
      if (scheme === "ssh" || scheme === "sftp") {
        const bare = bareFromSshLink(link);
        if (bare !== null) push(bare);
      }
    }
  }

  // 3. Pasangan field akun dari baris summary (+ Bug SNI/Payload/Proxy/NS).
  const jsonExtras = outcome.prettyJson ? extrasFromJson(outcome.prettyJson) : {};
  for (const entry of summarizeAccounts(outcome.summary || [], jsonExtras)) push(entry);

  // 4. vmess:// dibangun ulang dari objek JSON.
  if (outcome.prettyJson) {
    let root = null;
    try {
      root = JSON.parse(outcome.prettyJson);
    } catch {
      root = null;
    }
    if (root !== null) walkForVmess(root, push);
  }

  return accounts.slice(0, MAX_ACCOUNTS);
}

/**
 * ssh://user:pass@host:port → host:port@user:pass (tanpa scheme, tanpa
 * query/fragment) supaya bisa ditempel langsung ke field akun aplikasi tunnel.
 */
export function bareFromSshLink(link) {
  const body = String(link).replace(/^[a-z0-9]+:\/\//i, "");
  const at = body.lastIndexOf("@");
  if (at <= 0) return null;
  const creds = body.slice(0, at);
  let hostPart = body.slice(at + 1);
  const cut = hostPart.search(/[?#]/);
  if (cut !== -1) hostPart = hostPart.slice(0, cut);
  if (!creds || !hostPart) return null;
  const colon = creds.indexOf(":");
  const user = colon === -1 ? creds : creds.slice(0, colon);
  const pass = colon === -1 ? "" : creds.slice(colon + 1);
  if (!user) return null;
  const cred = pass !== "" ? `${user}:${pass}` : user;
  return `${hostPart}@${cred}`.slice(0, MAX_LINE);
}

/** Burinkkan nama field: lowercase + lepas prefiks (ssh_, vless_, ...). */
export function normalizeField(name) {
  let f = String(name).trim().toLowerCase();
  for (const prefix of FIELD_PREFIXES) {
    if (f.startsWith(prefix)) {
      f = f.slice(prefix.length);
      break;
    }
  }
  return f;
}

/** user → "user", ssh_host → "host", proxy → "proxyhost", dst.; null jika bukan field akun. */
export function fieldOf(name) {
  const f = normalizeField(name);
  if (USER_KEYS.has(f)) return "user";
  if (PASS_KEYS.has(f)) return "pass";
  if (HOST_KEYS.has(f)) return "host";
  if (HOST_FALLBACK_KEYS.has(f)) return "proxyhost";
  if (PORT_KEYS.has(f)) return "port";
  return null;
}

/** payload → "payload", sni/bug → "sni", nameserver/dns → "ns" (slowdns), dst. */
export function extraOf(name) {
  return EXTRA_KEYS.get(normalizeField(name)) || null;
}

function newGroup() {
  return { user: null, pass: null, host: null, hostProxy: null, port: null, extras: {} };
}

/** Detail tambahan dari JSON penuh (fallback untuk field yang difilter dari summary). */
export function extrasFromJson(jsonText) {
  let root = null;
  try {
    root = JSON.parse(String(jsonText));
  } catch {
    return {};
  }
  const extras = {};
  const visit = (node) => {
    if (node === null || typeof node !== "object") return;
    if (Array.isArray(node)) {
      for (const child of node) visit(child);
      return;
    }
    for (const [key, value] of Object.entries(node)) {
      if (value !== null && typeof value === "object") {
        visit(value);
        continue;
      }
      const extra = extraOf(key);
      if (extra && extras[extra] === undefined) {
        if (typeof value === "string" && value.trim() !== "") {
          extras[extra] = value.trim().slice(0, MAX_VALUE);
        } else if (typeof value === "number") {
          extras[extra] = String(value);
        }
      }
    }
  };
  visit(root);
  return extras;
}

/**
 * Pasangkan baris summary jadi akun. Tiga gaya kunci didukung:
 *   "Username [a1]"  → grup a1 (HTTP Custom modern)
 *   "ssh.user"       → grup ssh (JSON nested, dipisah titik)
 *   "ssh_user"       → grup ""  (JSON datar)
 * Grup dengan user+host (opsional pass/port) → `host:port@user:pass` + baris
 * detail (Bug SNI/Payload/Proxy/NS) dari grup itu, dengan fallback ke detail
 * yang ditemukan di JSON penuh.
 */
export function summarizeAccounts(summary, jsonExtras = {}) {
  const groups = new Map();
  for (const [rawKey, rawValue] of summary) {
    const key = String(rawKey).trim();
    const value = String(rawValue).trim();
    if (!key || !value) continue;
    let base = key;
    let group = "";
    const bracket = BRACKET_KEY.exec(key);
    if (bracket) {
      base = bracket[1];
      group = bracket[2];
    }
    if (group === "") {
      const dot = base.lastIndexOf(".");
      if (dot > 0) {
        group = base.slice(0, dot);
        base = base.slice(dot + 1);
      }
    }
    const gk = group.toLowerCase();
    const g = groups.get(gk) || newGroup();
    const field = fieldOf(base);
    if (field === "user" && g.user === null) g.user = value.slice(0, MAX_VALUE);
    else if (field === "pass" && g.pass === null) g.pass = value.slice(0, MAX_VALUE);
    else if (field === "host" && g.host === null) g.host = value.slice(0, MAX_VALUE);
    else if (field === "proxyhost" && g.hostProxy === null) g.hostProxy = value.slice(0, MAX_VALUE);
    else if (field === "port" && g.port === null) g.port = value.slice(0, MAX_VALUE);
    const extra = extraOf(base);
    if (extra && g.extras[extra] === undefined) g.extras[extra] = value.slice(0, MAX_VALUE);
    groups.set(gk, g);
  }

  const out = [];
  for (const g of groups.values()) {
    const entryLines = [];
    let builtAccount = false;
    const host = g.host || g.hostProxy;
    if (g.user && host) {
      let h = host;
      let port = g.port;
      if (!port) {
        const m = HOST_PORT_LINE.exec(h);
        if (m) {
          h = m[1];
          port = m[2];
        }
      }
      h = h.replace(/^\[/, "").replace(/\]$/, "");
      if (h) {
        const cred = g.pass ? `${g.user}:${g.pass}` : g.user;
        entryLines.push(`${h}${port ? `:${port}` : ""}@${cred}`);
        builtAccount = true;
      }
    }
    const extras = { ...jsonExtras, ...g.extras };
    for (const type of EXTRA_ORDER) {
      if (extras[type]) entryLines.push(`${EXTRA_LABELS[type]}: ${extras[type]}`);
    }
    // Entri detail-only (tanpa baris akun) hanya untuk grup yang sama sekali
    // tidak punya field akun/host — mis. config payload/proxy polos. Grup yang
    // punya host/port tapi tanpa user adalah field link (detailnya sudah
    // melekat di link), bukan akun — jangan tampilkan "Bug SNI" liar.
    if (!builtAccount && (g.user || g.pass || g.host || g.port)) continue;
    if (entryLines.length > 0) out.push(entryLines.join("\n"));
  }
  return out;
}

function walkForVmess(node, push) {
  if (Array.isArray(node)) {
    for (const child of node) walkForVmess(child, push);
    return;
  }
  if (node && typeof node === "object") {
    const link = vmessLinkFrom(node);
    if (link !== null) push(link);
    for (const child of Object.values(node)) walkForVmess(child, push);
  }
}

/** vmess:// base64 dari objek JSON bergaya v2ray (add+port+id+v2-ish). */
function vmessLinkFrom(obj) {
  const s = (...keys) => {
    for (const key of keys) {
      const v = obj[key];
      if (typeof v === "number") return String(v);
      if (typeof v === "string" && v.trim() !== "") return v.trim();
    }
    return null;
  };
  const add = s("add", "address", "server", "host");
  const port = s("port");
  const id = s("id", "uuid");
  if (!add || !port || !id) return null;
  if (!/^\d{1,5}$/.test(port)) return null;
  const vmessish =
    s("v") === "2" ||
    "ps" in obj || "aid" in obj || "scy" in obj || "net" in obj || "tls" in obj;
  if (!vmessish) return null;
  const doc = {
    v: s("v") || "2",
    ps: s("ps", "name", "remarks") || "",
    add,
    port,
    id,
    aid: s("aid", "alterId") || "0",
    scy: s("scy", "security") || "auto",
    net: s("net", "network") || "tcp",
    type: s("type") || "none",
    host: s("hostHeader") || "",
    path: s("path") || "",
    tls: s("tls") || "",
    sni: s("sni", "peer") || "",
  };
  let json;
  try {
    json = JSON.stringify(doc);
  } catch {
    return null;
  }
  return `vmess://${base64Encode(utf8Encode(json))}`;
}
