/**
 * Strict MessagePack decoder — 1:1 port of MessagePackCodec.unpack from
 * DarkTunnelSniffer.kt / org.msgpack semantics:
 *  - exactly ONE document must be decoded and EVERY byte consumed
 *    (otherwise random CFB garbage whose first byte looks like msgpack
 *    would "successfully unpack"),
 *  - binary fields stay Uint8Array (Kotlin ByteArray),
 *  - extension values return their raw data bytes (org.msgpack EXTENSION),
 *  - map keys: bytes -> UTF-8 string, everything else -> String(value),
 *  - maps keep insertion order (Kotlin LinkedHashMap).
 */
import { DecryptionException } from "./gson.js";
import { utf8Lossy } from "./bytes.js";

class Reader {
  constructor(bytes) {
    this.bytes = bytes;
    this.pos = 0;
  }

  take(n) {
    if (this.pos + n > this.bytes.length) throw new DecryptionException("Payload terdekripsi bukan MessagePack yang valid");
    const out = this.bytes.subarray(this.pos, this.pos + n);
    this.pos += n;
    return out;
  }

  byte() {
    if (this.pos >= this.bytes.length) throw new DecryptionException("Payload terdekripsi bukan MessagePack yang valid");
    return this.bytes[this.pos++];
  }

  u8() {
    return this.byte();
  }
  u16() {
    return (this.byte() << 8) | this.byte();
  }
  u32() {
    return (((this.byte() << 24) | (this.byte() << 16) | (this.byte() << 8) | this.byte()) >>> 0);
  }
  f32() {
    const view = new DataView(this.bytes.buffer, this.bytes.byteOffset, this.bytes.byteLength);
    const v = view.getFloat32(this.pos);
    this.pos += 4;
    return v;
  }
  f64() {
    const view = new DataView(this.bytes.buffer, this.bytes.byteOffset, this.bytes.byteLength);
    const v = view.getFloat64(this.pos);
    this.pos += 8;
    return v;
  }
  u64() {
    const hi = this.u32();
    const lo = this.u32();
    const value = hi * 0x100000000 + lo;
    return value <= Number.MAX_SAFE_INTEGER ? value : BigInt(hi) * 0x100000000n + BigInt(lo);
  }
  i64() {
    const hi = this.u32() | 0; // signed high word
    const lo = this.u32();
    if (hi >= -0x200000 && hi <= 0x200000) {
      const value = hi * 0x100000000 + lo;
      return value >= Number.MIN_SAFE_INTEGER && value <= Number.MAX_SAFE_INTEGER ? value : BigInt(hi) * 0x100000000n + BigInt(lo);
    }
    return BigInt(hi) * 0x100000000n + BigInt(lo);
  }
}

function readValue(r) {
  const marker = r.byte();
  // positive fixint
  if (marker <= 0x7f) return marker;
  // negative fixint
  if (marker >= 0xe0) return marker - 0x100;
  if (marker >= 0x80 && marker <= 0x8f) return readMap(r, marker & 0x0f);
  if (marker >= 0x90 && marker <= 0x99) return readArray(r, marker & 0x0f);
  if (marker >= 0xa0 && marker <= 0xbf) return readStr(r, marker & 0x1f);
  switch (marker) {
    case 0xc0:
      return null;
    case 0xc1:
      throw new DecryptionException("Payload terdekripsi bukan MessagePack yang valid");
    case 0xc2:
      return false;
    case 0xc3:
      return true;
    case 0xc4:
      return r.take(r.u8()); // bin8
    case 0xc5:
      return r.take(r.u16()); // bin16
    case 0xc6:
      return r.take(r.u32()); // bin32
    case 0xc7:
      return readExt(r, r.u8()); // ext8
    case 0xc8:
      return readExt(r, r.u16()); // ext16
    case 0xc9:
      return readExt(r, r.u32()); // ext32
    case 0xca:
      return r.f32();
    case 0xcb:
      return r.f64();
    case 0xcc:
      return r.u8();
    case 0xcd:
      return r.u16();
    case 0xce:
      return r.u32();
    case 0xcf:
      return r.u64();
    case 0xd0:
      return sign8(r.byte());
    case 0xd1:
      return sign16(r.u16());
    case 0xd2:
      return sign32(r.u32());
    case 0xd3:
      return r.i64();
    case 0xd4:
      return readExt(r, 1);
    case 0xd5:
      return readExt(r, 2);
    case 0xd6:
      return readExt(r, 4);
    case 0xd7:
      return readExt(r, 8);
    case 0xd8:
      return readExt(r, 16);
    case 0xd9:
      return readStr(r, r.u8()); // str8
    case 0xda:
      return readStr(r, r.u16());
    case 0xdb:
      return readStr(r, r.u32());
    case 0xdc:
      return readArray(r, r.u16());
    case 0xdd:
      return readArray(r, r.u32());
    case 0xde:
      return readMap(r, r.u16());
    case 0xdf:
      return readMap(r, r.u32());
    default:
      throw new DecryptionException("Payload terdekripsi bukan MessagePack yang valid");
  }
}

function sign8(v) {
  return v >= 0x80 ? v - 0x100 : v;
}
function sign16(v) {
  return v >= 0x8000 ? v - 0x10000 : v;
}
function sign32(v) {
  return v | 0;
}

function readStr(r, n) {
  const bytes = r.take(n);
  return utf8Lossy(bytes); // Kotlin asString(): lossy UTF-8
}

function readArray(r, n) {
  const out = new Array(n);
  for (let i = 0; i < n; i++) out[i] = readValue(r);
  return out;
}

function readMap(r, n) {
  const out = {};
  for (let i = 0; i < n; i++) {
    const key = readValue(r);
    const value = readValue(r);
    const normalized = key instanceof Uint8Array ? utf8Lossy(key) : keyToString(key);
    out[normalized] = value;
  }
  return out;
}

function keyToString(key) {
  if (key === null) return "null";
  if (typeof key === "string") return key;
  if (typeof key === "boolean") return key ? "true" : "false";
  if (typeof key === "bigint") return key.toString();
  return String(key);
}

/** ext values return their raw data bytes, like org.msgpack EXTENSION. */
function readExt(r, length) {
  r.byte(); // ext type byte — ignored, data returned raw
  return r.take(length);
}

/**
 * Port of MessagePackCodec.unpack: decode ONE value and require the
 * unpacker to have consumed every byte.
 */
export function unpackMsgpack(bytes) {
  try {
    const reader = new Reader(bytes);
    const value = readValue(reader);
    if (reader.pos !== bytes.length) {
      throw new DecryptionException("Sisa byte setelah nilai msgpack");
    }
    return value;
  } catch (e) {
    if (e instanceof DecryptionException) throw e;
    throw new DecryptionException("Payload terdekripsi bukan MessagePack yang valid", e);
  }
}
