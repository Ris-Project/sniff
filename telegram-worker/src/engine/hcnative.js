/**
 * Port of HCNative.kt — HTTP Custom "native" key derivation (build 899/934/
 * 942 + HCX4 envelope) with SHA-256 MIDSTATE continuation. The precomputed
 * 8×Int32 states are the hash state AFTER consuming the first 64-byte block;
 * data is appended and the length field counts 64 + data.length bytes.
 * Standard HMAC-SHA256 with the visible password does NOT match — this was
 * proven by test_midstate.py, so the Kotlin logic is ported 1:1.
 */
import { sha256 } from "@noble/hashes/sha2";
import { hmac } from "@noble/hashes/hmac";
import { concatBytes, hexDecode, utf8Encode } from "./bytes.js";

/** 32-byte signing-certificate digest embedded in the app. */
export const CERTIFICATE_DIGEST = hexDecode(
  "95dd433d7e4a0be02d55cc62553edcfc8f077fe780be5a7da7f861c2558dc181"
);

// SHA-256 states after the native HMAC's 64-byte ipad/opad blocks
// (unsigned hex words from the multi-vpn-decryptor-rs reference, |0 keeps
// the exact same bit pattern as the Kotlin Int values).
const V4_IPAD_STATE = [
  0x82515a9a, 0xf6ec05fc, 0xf650b6cd, 0x523f8ce6,
  0xedf419ec, 0x1d6d6573, 0x66ff1b89, 0xf40a0181,
].map((v) => v | 0);
const V4_OPAD_STATE = [
  0x82185b01, 0x35cb48be, 0xdb6c3846, 0xbd714ec5,
  0x627728af, 0xdbaae4db, 0x463fbf8d, 0x88a24381,
].map((v) => v | 0);
const V5_IPAD_STATE = [
  0xaabd3a1e, 0x3d63a211, 0xe615b378, 0x46a07517,
  0x11f5cab4, 0xa7aef829, 0x83c7543b, 0x2d971ab7,
].map((v) => v | 0);
const V5_OPAD_STATE = [
  0x423fcb79, 0xc4dd3dc8, 0x57d814ac, 0x1660ed59,
  0xdbb328b7, 0xcc389261, 0x06f1803e, 0xe3130c6b,
].map((v) => v | 0);
const N19_IPAD_STATE = [
  0xbe68d8a0, 0x4972cc8b, 0xfb623f3a, 0x71b28162,
  0xfefae202, 0xb892b6d7, 0x61211cb5, 0x47b148ae,
].map((v) => v | 0);
const N19_OPAD_STATE = [
  0x29ec5b88, 0xe7aacc30, 0xe7f995a0, 0xfe072dfb,
  0x1d8962b0, 0x035437db, 0xbba98361, 0x4b991e23,
].map((v) => v | 0);

const K = [
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
].map((v) => v | 0);

function rotr(x, n) {
  return ((x >>> n) | (x << (32 - n))) | 0;
}

/** One SHA-256 compression step over block (16 words, big-endian). */
function compress(state, block) {
  const w = new Array(64).fill(0);
  for (let i = 0; i < 16; i++) {
    w[i] =
      (((block[i * 4] & 0xff) << 24) |
        ((block[i * 4 + 1] & 0xff) << 16) |
        ((block[i * 4 + 2] & 0xff) << 8) |
        (block[i * 4 + 3] & 0xff)) |
      0;
  }
  for (let i = 16; i < 64; i++) {
    const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
    const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
    w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
  }
  let a = state[0], b = state[1], c = state[2], d = state[3];
  let e = state[4], f = state[5], g = state[6], h = state[7];
  for (let i = 0; i < 64; i++) {
    const s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
    const ch = (e & f) ^ (~e & g);
    const t1 = (h + s1 + ch + K[i] + w[i]) | 0;
    const s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
    const maj = (a & b) ^ (a & c) ^ (b & c);
    const t2 = (s0 + maj) | 0;
    h = g; g = f; f = e; e = (d + t1) | 0;
    d = c; c = b; b = a; a = (t1 + t2) | 0;
  }
  state[0] = (state[0] + a) | 0;
  state[1] = (state[1] + b) | 0;
  state[2] = (state[2] + c) | 0;
  state[3] = (state[3] + d) | 0;
  state[4] = (state[4] + e) | 0;
  state[5] = (state[5] + f) | 0;
  state[6] = (state[6] + g) | 0;
  state[7] = (state[7] + h) | 0;
}

/**
 * Finishes a SHA-256 that already processed exactly one 64-byte block (the
 * midstate) over data. The length field covers both blocks (HCNative
 * finishHmacState, ported 1:1).
 */
export function finishHmacState(midstate, data) {
  const padded = [];
  for (let i = 0; i < data.length; i++) padded.push(data[i]);
  padded.push(0x80);
  while (padded.length % 64 !== 56) padded.push(0);
  const totalBits = (64 + data.length) * 8;
  for (let shift = 56; shift >= 0; shift -= 8) {
    padded.push(Math.floor(totalBits / 2 ** shift) & 0xff);
  }
  const bytes = new Uint8Array(padded);
  const state = midstate.slice();
  let off = 0;
  while (off < bytes.length) {
    compress(state, bytes.subarray(off, off + 64));
    off += 64;
  }
  const out = new Uint8Array(32);
  for (let i = 0; i < 8; i++) {
    out[i * 4] = (state[i] >>> 24) & 0xff;
    out[i * 4 + 1] = (state[i] >>> 16) & 0xff;
    out[i * 4 + 2] = (state[i] >>> 8) & 0xff;
    out[i * 4 + 3] = state[i] & 0xff;
  }
  return out;
}

export function hmacSha256(key, data) {
  return hmac(sha256, key, data);
}

export function sha256Bytes(data) {
  return sha256(data);
}

/** HKDF-SHA256 extract-and-expand (RFC 5869) — Crypto.hkdfSha256. */
export function hkdfSha256(ikm, salt, info, length) {
  const prk = hmacSha256(salt.length === 0 ? new Uint8Array(32) : salt, ikm);
  const out = new Uint8Array(length);
  let t = new Uint8Array(0);
  let filled = 0;
  let counter = 1;
  while (filled < length) {
    t = hmacSha256(prk, concatBytes(t, info, new Uint8Array([counter])));
    const n = Math.min(t.length, length - filled);
    out.set(t.subarray(0, n), filled);
    filled += n;
    counter++;
  }
  return out;
}

/** HKDF-SHA256 expand, single output block (counter byte 1 appended). */
export function hkdfExpandOne(salt, ikm, info) {
  const prk = hmacSha256(salt, ikm);
  return hmacSha256(prk, concatBytes(info, new Uint8Array([1])));
}

/**
 * The native two-round HMAC: the fixed key blocks are represented by their
 * precomputed SHA-256 midstates.
 */
function deriveNative(domain, ipadState, opadState, prefix, salt, info) {
  const material = concatBytes(
    new Uint8Array([domain]),
    CERTIFICATE_DIGEST,
    prefix
  );
  const inner = finishHmacState(ipadState, material);
  const ikm = finishHmacState(opadState, inner);
  return hkdfExpandOne(salt, ikm, info);
}

/** HCX4 envelope key + n11 (container 10) key derivation. */
export function deriveKey(prefix, salt, info) {
  return deriveNative(0xe9, V4_IPAD_STATE, V4_OPAD_STATE, prefix, salt, info);
}

/** n15 (container 12) session key. */
export function deriveV5Key(aad, salt) {
  return deriveNative(0xf1, V5_IPAD_STATE, V5_OPAD_STATE, aad, salt, utf8Encode("hc-config-content-v12"));
}

/** n19 (container 14) session key. */
export function deriveN19Key(aad, salt) {
  return deriveNative(0xf1, N19_IPAD_STATE, N19_OPAD_STATE, aad, salt, utf8Encode("hc-config-content-v14"));
}

/** Per-section key for n15/n19 sessions. */
export function deriveV5PartKey(sessionKey, sectionAad) {
  return hkdfExpandOne(utf8Encode("hc-config-part-v12"), sessionKey, sectionAad);
}
