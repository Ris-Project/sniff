/**
 * Kumpulkan SEMUA akun tunnel dari satu hasil sniff menjadi satu daftar baris
 * polos — satu baris = satu akun siap salin/tempel ke aplikasi tunnel
 * (vmess://..., vless://..., ssh user:pass@host:port, dst).
 *
 * Sumber akun (semuanya dipakai, urutan muncul dipertahankan, duplikat dibuang):
 *  1. Link tunnel mentah di mana pun (summary, keyInfo, prettyJson)
 *  2. Link ssh:// dipecah juga jadi baris polos `user:pass@host:port`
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
const HOST_KEYS = new Set(["host", "address", "server", "add", "hostname", "ip", "bug", "proxy"]);
const PORT_KEYS = new Set(["port"]);
const FIELD_PREFIXES = ["ssh_", "vless_", "vmess_", "v2ray_", "v2_", "proxy_", "server_"];

const BRACKET_KEY = /^(.*?)\s*\[([^\]]*)\]$/;
const HOST_PORT_LINE = /^(\[[^\]]+\]|[^:\s]+):(\d{1,5})$/;

const MAX_ACCOUNTS = 50;
const MAX_LINE = 1000;

/**
 * @param {{ok:boolean, summary?:Array<[string,string]>, keyInfo:(string|null),
 *          prettyJson:(string|null)}} outcome hasil sniff
 * @returns {string[]} daftar akun (bisa kosong)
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

  // 1 + 2. Link mentah di mana pun; ssh:// juga dipecah jadi baris polos.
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

  // 3. Pasangan field akun dari baris summary.
  for (const line of summarizeAccounts(outcome.summary || [])) push(line);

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
 * ssh://user:pass@host:port → user:pass@host:port (tanpa scheme, tanpa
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
  return `${creds}@${hostPart}`.slice(0, MAX_LINE);
}

/** user → "user", password → "pass", ssh_host → "host", dst.; null jika bukan field akun. */
export function fieldOf(name) {
  let f = String(name).trim().toLowerCase();
  for (const prefix of FIELD_PREFIXES) {
    if (f.startsWith(prefix)) {
      f = f.slice(prefix.length);
      break;
    }
  }
  if (USER_KEYS.has(f)) return "user";
  if (PASS_KEYS.has(f)) return "pass";
  if (HOST_KEYS.has(f)) return "host";
  if (PORT_KEYS.has(f)) return "port";
  return null;
}

/**
 * Pasangkan baris summary jadi akun. Tiga gaya kunci didukung:
 *   "Username [a1]"  → grup a1 (HTTP Custom modern)
 *   "ssh.user"       → grup ssh (JSON nested, dipisah titik)
 *   "ssh_user"       → grup ""  (JSON datar)
 * Grup dengan user+host (opsional pass/port) → `user:pass@host:port`.
 */
export function summarizeAccounts(summary) {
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
    const field = fieldOf(base);
    if (field === null) continue;
    const gk = group.toLowerCase();
    const g = groups.get(gk) || { user: null, pass: null, host: null, port: null };
    if (g[field] === null) g[field] = value.slice(0, 400);
    groups.set(gk, g);
  }

  const out = [];
  for (const g of groups.values()) {
    const user = g.user;
    if (!user || !g.host) continue;
    let host = g.host;
    let port = g.port;
    if (!port) {
      const m = HOST_PORT_LINE.exec(host);
      if (m) {
        host = m[1];
        port = m[2];
      }
    }
    host = host.replace(/^\[/, "").replace(/\]$/, "");
    if (!host) continue;
    const cred = g.pass ? `${user}:${g.pass}` : user;
    out.push(`${cred}@${host}${port ? `:${port}` : ""}`);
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
