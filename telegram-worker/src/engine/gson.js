/**
 * Gson-compatible JSON handling: the Kotlin code serializes every result
 * through GsonBuilder().setPrettyPrinting().disableHtmlEscaping(), which
 * (a) pretty-prints with 2-space indent, (b) OMITS null object members,
 * (c) keeps unicode characters raw. JsonUtils.normalize converts scalars
 * (numbers/booleans) to strings exactly like Kotlin's value.toString().
 */
import { hexEncode, isMostlyPrintableUtf8, utf8Lossy } from "./bytes.js";

export class DecryptionException extends Error {
  constructor(message, cause) {
    super(message);
    this.name = "DecryptionException";
    this.cause = cause;
  }
}

/** Numbers the way Java toString() would print them. */
function numberToString(value) {
  if (Number.isInteger(value) && Math.abs(value) < 1e21) return String(value);
  return String(value);
}

export function primitiveAsString(value) {
  if (typeof value === "string") return value;
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "bigint") return value.toString();
  if (typeof value === "number") return numberToString(value);
  return String(value);
}

function escapeString(value) {
  // JSON.stringify escapes control chars + quotes exactly like Gson
  return JSON.stringify(value);
}

/** Gson compact serialization (serializeNulls disabled, like the app). */
export function gsonCompact(value) {
  return serializeValue(value, false, "");
}

/** Gson pretty serialization (2-space indent, serializeNulls disabled). */
export function gsonPretty(value) {
  return serializeValue(value, true, "");
}

function serializeValue(value, pretty, indent) {
  if (value === null || value === undefined) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "bigint") return value.toString();
  if (typeof value === "number") return numberToString(value);
  if (typeof value === "string") return escapeString(value);
  if (Array.isArray(value)) {
    if (value.length === 0) return "[]";
    const items = value.map((v) => {
      const text = serializeValue(v, pretty, indent + "  ");
      return pretty ? indent + "  " + text : text;
    });
    return pretty ? "[\n" + items.join(",\n") + "\n" + indent + "]" : "[" + items.join(",") + "]";
  }
  if (typeof value === "object") {
    const entries = [];
    for (const [key, v] of Object.entries(value)) {
      if (v === null || v === undefined) continue; // Gson omits null members
      const text = serializeValue(v, pretty, indent + "  ");
      entries.push((pretty ? indent + "  " : "") + escapeString(String(key)) + ":" + (pretty ? " " : "") + text);
    }
    return pretty ? "{\n" + entries.join(",\n") + "\n" + indent + "}" : "{" + entries.join(",") + "}";
  }
  return escapeString(String(value));
}

/**
 * Port of JsonUtils.sanitizeTemplateVars: quotes bare $VARS placeholders in
 * Dark Tunnel V2Ray templates so the JSON still parses.
 */
export function sanitizeTemplateVars(text) {
  return text.replace(/(?<=[:\[,])(\$[A-Z_0-9]+)(?=[,\]}])/g, '"$1"');
}

/** Port of JsonUtils.parseJsonString (private helper of normalize). */
export function parseJsonString(value) {
  const trimmed = value.trim();
  if (!((trimmed.startsWith("{") && trimmed.endsWith("}")) ||
        (trimmed.startsWith("[") && trimmed.endsWith("]")))) {
    return value;
  }
  try {
    const parsed = JSON.parse(trimmed);
    return parsed === null || parsed === undefined ? value : parsed;
  } catch {
    try {
      const parsed = JSON.parse(sanitizeTemplateVars(trimmed));
      return parsed === null || parsed === undefined ? value : parsed;
    } catch {
      return value;
    }
  }
}

function normalizeBytes(bytes) {
  if (isMostlyPrintableUtf8(bytes)) return parseJsonString(utf8Lossy(bytes));
  return hexEncode(bytes);
}

/**
 * Port of JsonUtils.normalize: strings that look like JSON are parsed,
 * byte arrays become text/hex, maps recurse, scalars become strings
 * (Kotlin value.toString()).
 */
export function normalize(value) {
  if (value === null || value === undefined) return null;
  if (typeof value === "string") return parseJsonString(value);
  if (value instanceof Uint8Array) return normalizeBytes(value);
  if (Array.isArray(value)) return value.map((v) => normalize(v));
  if (value instanceof Map) {
    const out = {};
    for (const [k, v] of value.entries()) out[String(k)] = normalize(v);
    return out;
  }
  if (typeof value === "object") {
    const out = {};
    for (const [k, v] of Object.entries(value)) out[String(k)] = normalize(v);
    return out;
  }
  return primitiveAsString(value);
}

/** Regex from SniffEngine.INTERESTING. */
const INTERESTING = /payload|proxy|sni|host|address|server|port|user|pass|uuid|expire|expired|note|banned|auth|type|protocol/i;

/** Port of SniffEngine.flattenJson — ordered [path, value] rows. */
export function flattenJsonElements(element, prefix, out) {
  if (element === null || element === undefined) return;
  if (Array.isArray(element)) {
    element.forEach((child, index) => flattenJsonElements(child, `${prefix}[${index}]`, out));
    return;
  }
  if (typeof element === "object") {
    for (const [key, child] of Object.entries(element)) {
      flattenJsonElements(child, prefix === "" ? key : `${prefix}.${key}`, out);
    }
    return;
  }
  out.push([prefix, primitiveAsString(element)]);
}

function flattenJsonString(json) {
  try {
    const rows = [];
    flattenJsonElements(JSON.parse(json), "", rows);
    return rows;
  } catch {
    return [];
  }
}

/**
 * Port of SniffEngine.interestingRows(json, limit = 200).
 * LENGKAP: baris menarik (payload/host/user/proxy/...) didahulukan, lalu SEMUA
 * field lain menyusul — tidak ada lagi yang dibuang dari kartu hasil.
 */
export function interestingRows(json, limit = 200) {
  const rows = flattenJsonString(json);
  const nonEmpty = rows.filter(([key, value]) => value.trim().length > 0);
  const interesting = nonEmpty.filter(([key]) => INTERESTING.test(key));
  const rest = nonEmpty.filter(([key]) => !INTERESTING.test(key));
  return interesting.concat(rest).slice(0, limit);
}

/** Port of DarkSummary.build — every non-empty leaf with bare key names. */
export function darkSummaryBuild(json, limit = 200) {
  const rows = [];
  try {
    flattenDark(JSON.parse(json), "", rows);
  } catch {
    return interestingRows(json);
  }
  return rows.slice(0, limit);
}

function flattenDark(element, prefix, rows) {
  if (element === null || element === undefined) return;
  if (Array.isArray(element)) {
    element.forEach((child, index) => flattenDark(child, `${prefix}[${index}]`, rows));
    return;
  }
  if (typeof element === "object") {
    for (const [key, child] of Object.entries(element)) {
      flattenDark(child, prefix === "" ? key : `${prefix}.${key}`, rows);
    }
    return;
  }
  const text = primitiveAsString(element);
  if (text.trim().length > 0) {
    const bare = afterLastDot(prefix);
    const duplicate = rows.some((r) => r[0] === bare);
    const unique = duplicate
      ? `${bare} (${rows.filter((r) => r[0] === bare || r[0].startsWith(`${bare} (`)).length + 1})`
      : bare;
    rows.push([unique, text.slice(0, 2000)]);
  }
}

function afterLastDot(prefix) {
  const i = prefix.lastIndexOf(".");
  return i === -1 ? prefix : prefix.slice(i + 1);
}
