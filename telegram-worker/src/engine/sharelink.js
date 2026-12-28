/**
 * Port of ShareLinkParser.kt — parses plain-text tunnel share links
 * (vmess, vless, trojan, ss, ssr, ssh, hysteria2, tuic, ...). Every parser
 * is defensive: any link that does not fully parse still shows its raw form.
 */
import { decodeBase64Flexible, utf8OrNull, utf8Encode } from "./bytes.js";
import { after, afterLast, before, beforeLast } from "./bytes.js";
import { interestingRows } from "./gson.js";
import { appForLink } from "./formats.js";

const LINK_REGEX =
  /\b(vmess|vless|trojan|ss|ssr|ssh|sftp|socks|socks5|hysteria|hysteria2|hy2|tuic|juicity|naive|snell|mieru|v2box|nad|xveontunnel|xveon|xvn|npvt-ssh|1ftunnel|zivpn|tls|darktunnel|dark|dtunnel|dt|nxvpn|nv|klmpk):\/\/[^\s"'<>]+|\b(nm-[a-z0-9_-]+):\/\/[^\s"'<>]+|\b(nadia_sec_v2|nadia_sec_pw2|xvn1|svpn4|surya[a-z0-9_-]*):[^\s"'<>]+/gi;

const BOOLISH = /^(1|true|yes)$/;

/** Skema dari sebuah link: "://" atau titik dua (NADIA_SEC_V2:, svpn4:). */
function schemeOf(link) {
  if (link.includes("://")) return before(link, "://");
  return before(link, ":");
}

/** All raw share links found in text, in order, deduplicated. */
export function findLinks(text) {
  const out = [];
  for (const match of text.matchAll(LINK_REGEX)) {
    if (!out.includes(match[0])) out.push(match[0]);
  }
  return out;
}

/** Human label for the whole file, e.g. "Link vmess (3 link)". */
export function fileLabel(links) {
  const schemes = [];
  for (const link of links) {
    const scheme = schemeOf(link).toLowerCase();
    if (!schemes.includes(scheme)) schemes.push(scheme);
  }
  const schemePart = schemes.length === 0
    ? "tunnel"
    : schemes.length === 1
      ? schemes[0]
      : schemes.join("/").slice(0, 24);
  const count = links.length === 1 ? "" : ` (${links.length} link)`;
  return `Link ${schemePart}${count}`;
}

/** Parsed fields of one link, ordered; never empty. */
export function parseLink(rawLink) {
  const link = rawLink.trim();
  const scheme = schemeOf(link).toLowerCase();
  let rows = [];
  try {
    switch (scheme) {
      case "vmess":
        rows = parseVmess(link);
        break;
      case "vless":
        rows = parseVlessFamily(link, "uuid");
        break;
      case "trojan":
      case "naive":
        rows = parseVlessFamily(link, "password");
        break;
      case "hysteria2":
      case "hy2":
      case "tuic":
      case "juicity":
        rows = parseVlessFamily(link, "password");
        break;
      case "ss":
        rows = parseSs(link);
        break;
      case "ssr":
        rows = parseSsr(link);
        break;
      case "ssh":
      case "sftp":
        rows = parseSsh(link);
        break;
      case "v2box":
      case "nad":
      case "nadia_sec_v2":
      case "nadia_sec_pw2":
      case "xveontunnel":
      case "xveon":
      case "xvn":
      case "xvn1":
      case "npvt-ssh":
      case "1ftunnel":
      case "zivpn":
      case "tls":
      case "darktunnel":
      case "dark":
      case "dtunnel":
      case "dt":
      case "svpn4":
      case "nxvpn":
      case "nv":
      case "klmpk":
        rows = parseCustomScheme(link);
        break;
      default:
        if (/^nm-[a-z0-9_-]+$/.test(scheme) || /^surya[a-z0-9_-]*$/.test(scheme)) {
          rows = parseCustomScheme(link);
        } else {
          rows = parseGenericUri(link);
        }
        break;
    }
  } catch {
    rows = [];
  }
  if (rows.length > 0) return rows;
  return [["raw", link.slice(0, 300)]];
}

// ---------------------------------------------------------------------------
// vmess:// base64 JSON
// ---------------------------------------------------------------------------

function parseVmess(link) {
  const body = after(link, "://").trim();
  const decoded = utf8OrNull(decodeBase64Flexible(body));
  if (decoded === null) return [];
  let root;
  try {
    root = JSON.parse(decoded);
  } catch {
    return [];
  }
  if (root === null || typeof root !== "object" || Array.isArray(root)) return [];
  const rows = {};
  const put = (label, value) => {
    if (value !== null && value !== undefined && value !== "" && value !== "null") {
      rows[label] = String(value).slice(0, 400);
    }
  };
  const str = (...keys) => {
    for (const key of keys) {
      const el = root[key];
      if (el !== undefined && el !== null && (typeof el === "string" || typeof el === "number" || typeof el === "boolean")) {
        return primitiveText(el);
      }
    }
    return null;
  };
  put("name", str("ps", "name", "remarks"));
  put("address", str("add", "address", "server"));
  put("port", str("port"));
  put("uuid", str("id", "uuid"));
  put("alterId", str("aid", "alterId"));
  put("security", str("scy", "security"));
  put("network", str("net", "network"));
  put("tls", str("tls"));
  put("sni", str("sni", "peer"));
  put("hostHeader", str("host"));
  put("path", str("path"));
  put("type", str("type"));
  put("flow", str("flow"));
  put("fingerprint", str("fp", "fingerprint"));
  return Object.entries(rows);
}

function primitiveText(value) {
  if (typeof value === "boolean") return value ? "true" : "false";
  return String(value);
}

function isPrimitive(value) {
  return typeof value === "string" || typeof value === "number" || typeof value === "boolean";
}

// ---------------------------------------------------------------------------
// vless:// / trojan:// / hysteria2:// / tuic:// — URI style
// ---------------------------------------------------------------------------

function parseVlessFamily(link, passwordKey) {
  const scheme = before(link, "://").toLowerCase();
  const body = after(link, "://");
  const fragment = after(body, "#", "").trim();
  const noFragment = before(body, "#");
  const query = after(noFragment, "?", "");
  const authority = before(noFragment, "?");

  const userInfo = authority.includes("@") ? before(authority, "@") : "";
  const hostPort = authority.includes("@") ? afterLast(authority, "@") : authority;
  if (hostPort === "") return [];

  const host = stripBrackets(beforeLast(hostPort, ":"));
  const portText = afterLast(hostPort, ":", "");
  if (host === "") return [];

  const params = {};
  for (const pair of query.split("&")) {
    if (pair === "") continue;
    const key = before(pair, "=", "").trim().toLowerCase();
    const value = urlDecode(after(pair, "=", ""));
    if (key !== "" && value !== "") params[key] = value;
  }

  const rows = {};
  const put = (label, value) => {
    if (value !== null && value !== undefined && value !== "") rows[label] = String(value).slice(0, 400);
  };
  if (fragment !== "") put("name", fragment);
  if (userInfo !== "") put(passwordKey, urlDecode(userInfo).slice(0, 400));
  put("address", host);
  put("port", portText);

  const security = params["security"] ?? params["encryption"] ?? "";
  if (security !== "" && security !== "none") put("security", security);
  if (params["sni"] !== undefined) put("sni", params["sni"]);
  if (params["host"] !== undefined) put("hostHeader", params["host"]);
  if (params["type"] !== undefined) put("network", params["type"]);
  if (params["path"] !== undefined) put("path", params["path"]);
  if (params["serviceName"] !== undefined) put("serviceName", params["serviceName"]);
  if (params["flow"] !== undefined) put("flow", params["flow"]);
  if (params["fp"] !== undefined) put("fingerprint", params["fp"]);
  if (params["pbk"] !== undefined) put("publicKey", params["pbk"]);
  if (params["sid"] !== undefined) put("shortId", params["sid"]);
  if (params["alpn"] !== undefined) put("alpn", params["alpn"]);
  if (BOOLISH.test(params["insecure"] ?? params["allowInsecure"] ?? "")) {
    put("allowInsecure", params["insecure"] ?? params["allowInsecure"]);
  }
  if (scheme === "tuic" && params["congestion_control"] !== undefined) {
    put("congestion", params["congestion_control"]);
  }
  return Object.entries(rows);
}

// ---------------------------------------------------------------------------
// ss:// (SIP002 + legacy)
// ---------------------------------------------------------------------------

function parseSs(link) {
  const body = after(link, "://");
  const tag = after(body, "#", "").trim();
  const main = before(before(body, "#"), "?");

  const rows = {};
  const put = (label, value) => {
    if (value !== null && value !== undefined && value !== "") rows[label] = String(value).slice(0, 400);
  };
  if (tag !== "") put("name", urlDecode(tag));

  let userInfo;
  let hostPort;
  if (main.includes("@")) {
    userInfo = beforeLast(main, "@");
    hostPort = afterLast(main, "@");
  } else {
    // legacy: whole body is base64 of method:password@host:port
    const decoded = utf8OrNull(decodeBase64Flexible(main));
    if (decoded === null) return [];
    if (!decoded.includes("@")) return [];
    userInfo = beforeLast(decoded, "@");
    hostPort = afterLast(decoded, "@");
  }

  const cred = looksBase64(userInfo)
    ? utf8OrNull(decodeBase64Flexible(userInfo)) ?? userInfo
    : urlDecode(userInfo);
  put("cipher", before(cred, ":").slice(0, 60));
  put("password", after(cred, ":", "").slice(0, 400));

  const host = stripBrackets(beforeLast(hostPort, ":"));
  const port = afterLast(hostPort, ":", "");
  put("address", host);
  put("port", port);
  return Object.keys(rows).length >= 3 ? Object.entries(rows) : [];
}

function looksBase64(text) {
  return text.length > 0 && !text.includes(":") && /^[A-Za-z0-9+/_\-]+=*$/.test(text);
}

// ---------------------------------------------------------------------------
// ssr:// base64 body
// ---------------------------------------------------------------------------

function parseSsr(link) {
  const body = before(after(link, "://"), "#");
  const decoded = utf8OrNull(decodeBase64Flexible(body));
  if (decoded === null) return [];
  const main = before(decoded, "/");
  const params = after(decoded, "/", "");

  const parts = main.split(":");
  if (parts.length < 6) return [];
  // host may itself contain ':' (IPv6) — treat the last 5 as fixed fields.
  const fixed = parts.slice(0, parts.length - 5);
  const host = stripBrackets(fixed.join(":"));
  const port = parts[parts.length - 5];
  const protocol = parts[parts.length - 4];
  const method = parts[parts.length - 3];
  const obfs = parts[parts.length - 2];
  const passB64 = parts[parts.length - 1];

  const rows = {};
  const put = (label, value) => {
    if (value !== null && value !== undefined && value !== "") rows[label] = String(value).slice(0, 400);
  };
  put("address", host);
  put("port", port);
  put("protocol", protocol);
  put("method", method);
  put("obfs", obfs);
  let passText = passB64;
  try {
    passText = utf8OrNull(decodeBase64Flexible(passB64)) ?? passB64;
  } catch {
    passText = passB64;
  }
  put("password", passText);
  for (const pair of params.split("&")) {
    const key = before(pair, "=", "");
    const value = after(pair, "=", "");
    if (key === "") continue;
    let decodedValue = value;
    try {
      decodedValue = utf8OrNull(decodeBase64Flexible(value)) ?? value;
    } catch {
      decodedValue = value;
    }
    put(key, decodedValue);
  }
  return Object.entries(rows);
}

// ---------------------------------------------------------------------------
// ssh:// / sftp:// and a generic URI fallback
// ---------------------------------------------------------------------------

function parseSsh(link) {
  const scheme = before(link, "://").toLowerCase();
  const body = before(after(link, "://"), "#");
  const userInfo = body.includes("@") ? before(body, "@") : "";
  const hostPort = body.includes("@") ? afterLast(body, "@") : body;
  const host = stripBrackets(beforeLast(hostPort, ":"));
  const port = afterLast(hostPort, ":", "");
  if (host === "") return [];
  const rows = {};
  if (userInfo !== "") {
    rows["user"] = urlDecode(before(userInfo, ":")).slice(0, 200);
    const pass = after(userInfo, ":", "");
    if (pass !== "") rows["password"] = urlDecode(pass).slice(0, 400);
  }
  rows["address"] = host;
  if (port !== "") rows["port"] = port;
  rows["protocol"] = scheme;
  return Object.entries(rows);
}

function parseGenericUri(link) {
  const scheme = schemeOf(link).toLowerCase();
  const body = link.includes("://") ? after(link, "://") : after(link, ":");
  const fragment = after(body, "#", "").trim();
  const authority = before(before(body, "?"), "#");
  const userInfo = authority.includes("@") ? before(authority, "@") : "";
  const hostPort = authority.includes("@") ? afterLast(authority, "@") : authority;
  const host = stripBrackets(beforeLast(hostPort, ":"));
  if (host === "") return [];
  const rows = {};
  if (fragment !== "") rows["name"] = urlDecode(fragment);
  if (userInfo !== "" && userInfo !== hostPort) {
    rows["user"] = urlDecode(before(userInfo, ":")).slice(0, 200);
    const pass = after(userInfo, ":", "");
    if (pass !== "") rows["password"] = urlDecode(pass).slice(0, 400);
  }
  rows["address"] = host;
  const port = afterLast(hostPort, ":", "");
  if (port !== "") rows["port"] = port;
  rows["protocol"] = scheme;
  return Object.entries(rows);
}

// ---------------------------------------------------------------------------
// Skema kustom aplikasi tunnel: v2box://, nad://, NADIA_SEC_V2:, xveon://,
// xvn1:, npvt-ssh://, 1ftunnel://, zivpn://, tls://, dark://, dtunnel://, dt://,
// nm-*, svpn4:, surya://, nxvpn://, nv://, klmpk://. Isinya biasanya JSON,
// base64 dari JSON/teks, atau parameter — dibuka berlapis-lapis sampai dapat.
// ---------------------------------------------------------------------------

function parseCustomScheme(link) {
  const scheme = schemeOf(link).toLowerCase();
  const body = link.includes("://") ? after(link, "://") : after(link, ":");
  const rows = [];
  const put = (label, value) => {
    if (value !== null && value !== undefined && String(value).trim() !== "") {
      rows.push([label, String(value).slice(0, 600)]);
    }
  };

  const app = appForLink(scheme);
  put("app", app ?? scheme);
  put("protocol", scheme);

  const main = before(body, "#").trim();
  const rawCandidates = [main];
  const urlDecoded = urlDecode(main);
  if (urlDecoded !== main) rawCandidates.push(urlDecoded.trim());
  // Bentuk "param=BASE64" (mis. dark://initconfig=...) — coba juga bagian
  // setelah "=" pertama.
  if (main.includes("=") && !main.includes("&") && !main.includes("?")) {
    rawCandidates.push(urlDecode(after(main, "=", "")).trim());
  }
  // Query-string ?config=... → setiap nilai param jadi kandidat juga.
  if (main.includes("?")) {
    for (const pair of after(main, "?", "").split("&")) {
      const value = urlDecode(after(pair, "=", ""));
      if (value !== "") rawCandidates.push(value.trim());
    }
  }
  // Perluas satu tingkat: kandidat yang berbentuk base64 → teks aslinya.
  const candidates = [];
  for (const candidate of rawCandidates) {
    if (candidate === "") continue;
    candidates.push(candidate);
    if (candidate.length > 8 && /^[A-Za-z0-9+/_\-=]+$/.test(candidate)) {
      try {
        const inner = utf8OrNull(decodeBase64Flexible(candidate));
        if (inner !== null && inner.trim() !== "" && !candidates.includes(inner.trim())) {
          candidates.push(inner.trim());
        }
      } catch {
        // not base64
      }
    }
  }

  for (const candidate of candidates) {
    if (candidate === "") continue;
    // 1. JSON langsung
    if (candidate.startsWith("{") || candidate.startsWith("[")) {
      try {
        JSON.parse(candidate);
        const fields = interestingRows(candidate, 60);
        if (fields.length > 0) {
          for (const [key, value] of fields) {
            if (key.toLowerCase() !== "app" && key.toLowerCase() !== "protocol") put(key, value);
          }
          return rows;
        }
      } catch {
        // bukan JSON — lanjut
      }
    }
    // 2. Baris key: value / key = value
    const kv = [...candidate.matchAll(/^([\w .\-]{2,40})\s*[:=]\s*(\S.*)$/gm)];
    if (kv.length >= 2) {
      const seen = new Set();
      for (const match of kv.slice(0, 60)) {
        const key = match[1].trim().toLowerCase().split(" ").join("_");
        if (key === "app" || key === "protocol" || seen.has(key)) continue;
        seen.add(key);
        put(key, match[2].trim().slice(0, 600));
      }
      return rows;
    }
    // 3. Kandidat berbentuk link tunnel (hasil param config=...)
    if (/^[a-z][a-z0-9_-]{1,30}:\/\//i.test(candidate)) {
      put("config", candidate.slice(0, 600));
      return rows;
    }
    // 4. Teks payload mentah ([crlf], snippet HTTP, dsb.)
    const lower = candidate.toLowerCase();
    if (lower.includes("[crlf]") || lower.includes("[lf]") || lower.includes("http")) {
      put("payload", candidate.slice(0, 600));
      return rows;
    }
  }

  // 4. Query-string k=v&k=v
  if (main.includes("=") && main.includes("&")) {
    const seen = new Set();
    for (const pair of main.split("&")) {
      const key = before(pair, "=", "").trim().toLowerCase();
      const value = urlDecode(after(pair, "=", ""));
      if (key === "" || value === "" || key === "app" || key === "protocol" || seen.has(key)) continue;
      seen.add(key);
      put(key, value.slice(0, 600));
    }
    if (rows.length > 2) return rows;
  }

  // 5. host:port@user:pass — bentuk NPVT-SSH (host:port di depan @)
  if (scheme === "npvt-ssh" && main.includes("@")) {
    const hostPort = before(main, "@");
    const userInfo = after(main, "@");
    put("address", stripBrackets(beforeLast(hostPort, ":")));
    const port = afterLast(hostPort, ":", "");
    if (port !== "") put("port", port);
    put("user", before(userInfo, ":").slice(0, 200));
    const pass = after(userInfo, ":", "");
    if (pass !== "") put("password", pass.slice(0, 400));
    return rows;
  }
  // 5b. user:pass@host:port
  const sshLike = main.includes("@") && /:\d+/.test(main);
  if (sshLike) {
    const userInfo = before(main, "@");
    const hostPort = afterLast(main, "@");
    put("user", before(userInfo, ":").slice(0, 200));
    const pass = after(userInfo, ":", "");
    if (pass !== "") put("password", pass.slice(0, 400));
    put("address", stripBrackets(beforeLast(hostPort, ":")));
    const port = afterLast(hostPort, ":", "");
    if (port !== "") put("port", port);
    return rows;
  }

  if (main !== "") {
    // Tampilkan kandidat paling terbuka (hasil dekode) kalau ada.
    const shown = candidates.length > 0 ? candidates[candidates.length - 1] : main;
    put("raw", shown.slice(0, 400));
  }
  return rows.length > 0 ? rows : [["raw", link.slice(0, 300)]];
}

function stripBrackets(host) {
  let out = host.trim();
  if (out.startsWith("[")) out = out.slice(1);
  if (out.endsWith("]")) out = out.slice(0, out.length - 1);
  return out.trim();
}

/** java.net.URLDecoder: '+' becomes a space, %XX sequences are decoded. */
export function urlDecode(value) {
  try {
    return decodeURIComponent(value.replace(/\+/g, "%20"));
  } catch {
    return value;
  }
}

export { utf8Encode };
