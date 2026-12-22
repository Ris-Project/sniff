/**
 * Port of NetModSniffer.kt — NetMod (.nm): Base64 of AES-128-ECB blocks with
 * known ASCII app keys; plaintext is JSON or an nm-*:// link payload.
 */
import { aesEcbDecryptNoPad, stripPkcs7 } from "../aes.js";
import { decodeBase64Flexible, latin1Encode, utf8Lossy } from "../bytes.js";
import { DecryptionException, gsonPretty, interestingRows } from "../gson.js";

const NETMOD_KEYS = ["<n3t5yn4^n3tm0d>", "_netsyna_netmod_", "nicetrybuddygoon"];

export async function sniff(bytes, fileName) {
  let text = utf8Lossy(bytes).trim();
  let linkScheme = "";
  if (text.toLowerCase().startsWith("nm-") && text.includes("://")) {
    // Payload links look like nm-xxxx://<base64> — take the part after ://
    linkScheme = text.split("://")[0].split("nm-").slice(1).join("nm-").toLowerCase();
    text = text.slice(text.indexOf("://") + 3);
  }

  let ct;
  try {
    ct = decodeBase64Flexible(text);
  } catch {
    throw new DecryptionException("Isi file NetMod bukan base64 yang valid");
  }
  if (ct.length === 0 || ct.length % 16 !== 0) {
    throw new DecryptionException("Panjang payload NetMod tidak kelipatan 16 byte");
  }

  for (const keyStr of NETMOD_KEYS) {
    let plain;
    try {
      plain = aesEcbDecryptNoPad(latin1Encode(keyStr), ct);
    } catch {
      continue;
    }
    const unpadded = stripPkcs7(plain);
    if (unpadded === null) continue;
    const result = utf8Lossy(unpadded);
    if (result.includes("\uFFFD")) continue;

    const fullUri =
      linkScheme !== "" && !result.includes("://") ? `${linkScheme}://${result}` : result;

    let prettyJson;
    let summary;
    let parsedElement = null;
    try {
      parsedElement = JSON.parse(result);
    } catch {
      parsedElement = null;
    }
    const asJson = parsedElement !== null && typeof parsedElement === "object";
    if (asJson) {
      prettyJson = gsonPretty(parsedElement);
      summary = interestingRows(prettyJson);
      if (summary.length === 0) summary = [["content", result.slice(0, 220)]];
    } else if (fullUri.includes("://")) {
      summary = uriRows(fullUri);
      prettyJson = gsonPretty({ format: "NetMod VPN", link: fullUri });
    } else {
      summary = [["content", result.slice(0, 220)]];
      prettyJson = gsonPretty({ format: "NetMod VPN", content: result });
    }

    return {
      ok: true,
      formatName: "NetMod VPN (.nm)",
      fileName,
      sizeBytes: bytes.length,
      keyInfo: `AES-128-ECB (kunci: ${keyStr})`,
      summary,
      prettyJson,
      message: null,
      rawPreview: null,
    };
  }
  throw new DecryptionException(
    "Tidak ada kunci NetMod yang cocok (padding PKCS7 tidak valid)."
  );
}

function uriRows(uri) {
  const rows = [];
  const scheme = uri.split("://")[0];
  rows.push(["protocol", scheme]);
  let rest = uri.slice(uri.indexOf("://") + 3);
  const query = rest.includes("?") ? rest.slice(rest.indexOf("?") + 1) : "";
  if (query !== "") rest = rest.split("?")[0];
  if (rest.includes("#")) rest = rest.split("#")[0];

  if (rest.includes("@")) {
    const userinfo = rest.split("@")[0];
    rest = rest.slice(rest.indexOf("@") + 1);
    const user = userinfo.split(":")[0];
    const pass = userinfo.includes(":") ? userinfo.slice(userinfo.indexOf(":") + 1) : "";
    if (user !== "") rows.push(["username", safeUrlDecode(user)]);
    if (pass !== "") rows.push(["password", safeUrlDecode(pass)]);
  }

  const host = rest.split(":")[0].split("/")[0];
  const port = rest.includes(":")
    ? rest.slice(rest.indexOf(":") + 1).split("/")[0].trim()
    : "";
  if (host !== "") rows.push(["host", host]);
  if (port !== "" && /^\d+$/.test(port)) rows.push(["port", port]);

  if (query !== "") {
    for (const param of query.split("&")) {
      if (param === "") continue;
      const key = param.includes("=") ? param.split("=")[0] : param;
      const value = param.includes("=") ? param.slice(param.indexOf("=") + 1) : "";
      if (key !== "" && value !== "") rows.push([key, safeUrlDecode(value)]);
    }
  }
  return rows;
}

function safeUrlDecode(value) {
  try {
    return decodeURIComponent(value.replace(/\+/g, "%20"));
  } catch {
    return value;
  }
}
