/**
 * Port of BpfSniffer.kt — sing-box profile export (.bpf): byte 0 = message
 * type (0x03 profile), byte 1 = container version, rest is gzip with
 * length-prefixed profile name, type, and the sing-box JSON.
 */
import { gunzip, utf8Lossy } from "../bytes.js";
import { DecryptionException, gsonPretty, interestingRows } from "../gson.js";

const MAX_INFLATED = 4 * 1024 * 1024;
const MAX_FIELD_LEN = 1 * 1024 * 1024;
const MAX_UVARINT_BYTES = 10;

export async function sniff(bytes, fileName) {
  if (bytes.length < 3) throw new DecryptionException("File .bpf terlalu pendek");
  if ((bytes[0] & 0xff) !== 0x03) {
    throw new DecryptionException("File .bpf bukan tipe profile content (0x03)");
  }
  const version = bytes[1] & 0xff;

  let inflated;
  try {
    inflated = await gunzip(bytes.slice(2, bytes.length), MAX_INFLATED);
  } catch (e) {
    if (e.message === "Hasil dekompresi terlalu besar") throw e;
    throw new DecryptionException("Isi .bpf bukan stream gzip yang valid", e);
  }

  let pos = 0;
  const uvarint = () => {
    let shift = 0;
    let value = 0n;
    let count = 0;
    for (;;) {
      if (pos >= inflated.length) throw new DecryptionException("Uvarint .bpf terpotong");
      if (count++ >= MAX_UVARINT_BYTES) throw new DecryptionException("Uvarint .bpf tidak valid");
      const b = inflated[pos++];
      value = value | (BigInt(b & 0x7f) << BigInt(shift));
      if ((b & 0x80) === 0) break;
      shift += 7;
    }
    if (value < 0n || value > BigInt(MAX_FIELD_LEN)) {
      throw new DecryptionException("Panjang field .bpf tidak wajar");
    }
    return Number(value);
  };

  const take = (n) => {
    if (n < 0 || pos + n > inflated.length) throw new DecryptionException("Field .bpf terpotong");
    const out = inflated.slice(pos, pos + n);
    pos += n;
    return out;
  };

  const int32be = () => {
    const b = take(4);
    return (
      (((b[0] & 0xff) << 24) | ((b[1] & 0xff) << 16) | ((b[2] & 0xff) << 8) | (b[3] & 0xff)) | 0
    );
  };

  const name = utf8Lossy(take(uvarint()));
  const type = int32be();
  const configLength = uvarint();
  const config = utf8Lossy(take(configLength));

  const typeLabel = type === 0 ? "local" : type === 1 ? "iCloud" : type === 2 ? "remote" : String(type);

  const pretty = {
    format: "sing-box profile export (.bpf)",
    containerVersion: version,
    name,
    profileType: typeLabel,
  };

  if (type === 2) {
    const sourceLength = uvarint();
    const source = utf8Lossy(take(sourceLength));
    pretty["subscriptionUrl"] = source;
    let autoUpdate = false;
    if (pos < inflated.length) {
      autoUpdate = inflated[pos++] !== 0;
    }
    if (version >= 1 && pos + 4 <= inflated.length) {
      pretty["autoUpdateIntervalMinutes"] = int32be();
    }
    if (pos + 8 <= inflated.length) {
      let ts = 0n;
      for (let i = 0; i < 8; i++) {
        ts = (ts << 8n) | BigInt(inflated[pos + i] & 0xff);
      }
      pos += 8;
      pretty["lastUpdatedEpoch"] = ts <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(ts) : ts;
    }
    pretty["autoUpdate"] = autoUpdate;
  }

  let configValue = config;
  try {
    configValue = JSON.parse(config);
  } catch {
    configValue = config;
  }
  pretty["config"] = configValue;

  const json = gsonPretty(pretty);

  const summary = [];
  summary.push(["name", name]);
  summary.push(["type", typeLabel]);
  for (const row of interestingRows(config).slice(0, 40)) summary.push(row);

  return {
    ok: true,
    formatName: "sing-box profile (.bpf)",
    fileName,
    sizeBytes: bytes.length,
    keyInfo: "Container gzip + varint (tanpa enkripsi)",
    summary,
    prettyJson: json,
    message: null,
    rawPreview: null,
  };
}
