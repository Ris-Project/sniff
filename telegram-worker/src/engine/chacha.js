/**
 * Pure-JS port of ChaCha.kt (the Kotlin sniffer's own ChaCha20 primitives).
 * Includes the RFC 8439 layout, the ORIGINAL 64-bit-counter layout used by
 * HTTP Custom legacy containers (blockLegacy / legacyXor), HChaCha20 and the
 * unauthenticated XChaCha20 keystream.
 */
import { concatBytes } from "./bytes.js";

function rotl(v, n) {
  return ((v << n) | (v >>> (32 - n))) | 0;
}

function quarterRound(s, a, b, c, d) {
  s[a] = (s[a] + s[b]) | 0;
  s[d] = rotl(s[d] ^ s[a], 16);
  s[c] = (s[c] + s[d]) | 0;
  s[b] = rotl(s[b] ^ s[c], 12);
  s[a] = (s[a] + s[b]) | 0;
  s[d] = rotl(s[d] ^ s[a], 8);
  s[c] = (s[c] + s[d]) | 0;
  s[b] = rotl(s[b] ^ s[c], 7);
}

function littleEndian(b, o) {
  return (
    ((b[o] & 0xff) |
      ((b[o + 1] & 0xff) << 8) |
      ((b[o + 2] & 0xff) << 16) |
      ((b[o + 3] & 0xff) << 24)) |
    0
  );
}

function storeLe(out, off, word) {
  out[off] = word & 0xff;
  out[off + 1] = (word >>> 8) & 0xff;
  out[off + 2] = (word >>> 16) & 0xff;
  out[off + 3] = (word >>> 24) & 0xff;
}

const CONSTANTS = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574];

/** One RFC 8439 block: 32-bit counter in state[12], 12-byte nonce. */
function block(key, nonce, counter, out, outOff) {
  const state = new Array(16).fill(0);
  state[0] = CONSTANTS[0];
  state[1] = CONSTANTS[1];
  state[2] = CONSTANTS[2];
  state[3] = CONSTANTS[3];
  for (let i = 0; i < 8; i++) state[4 + i] = littleEndian(key, i * 4);
  state[12] = counter | 0;
  for (let i = 0; i < 3; i++) state[13 + i] = littleEndian(nonce, i * 4);
  chachaBlocks(state, out, outOff);
}

/** One ORIGINAL ChaCha20 block: 64-bit counter over state[12..13], 8-byte nonce. */
function blockLegacy(key, nonce8, counter, out, outOff) {
  const state = new Array(16).fill(0);
  state[0] = CONSTANTS[0];
  state[1] = CONSTANTS[1];
  state[2] = CONSTANTS[2];
  state[3] = CONSTANTS[3];
  for (let i = 0; i < 8; i++) state[4 + i] = littleEndian(key, i * 4);
  state[12] = Number(counter & 0xffffffffn) | 0;
  state[13] = Number((counter >> 32n) & 0xffffffffn) | 0;
  state[14] = littleEndian(nonce8, 0);
  state[15] = littleEndian(nonce8, 4);
  chachaBlocks(state, out, outOff);
}

/** The common 20-round core shared by both layouts. */
function chachaBlocks(state, out, outOff) {
  const working = state.slice();
  for (let round = 0; round < 10; round++) {
    quarterRound(working, 0, 4, 8, 12);
    quarterRound(working, 1, 5, 9, 13);
    quarterRound(working, 2, 6, 10, 14);
    quarterRound(working, 3, 7, 11, 15);
    quarterRound(working, 0, 5, 10, 15);
    quarterRound(working, 1, 6, 11, 12);
    quarterRound(working, 2, 7, 8, 13);
    quarterRound(working, 3, 4, 9, 14);
  }
  for (let i = 0; i < 16; i++) {
    storeLe(out, outOff + i * 4, (working[i] + state[i]) | 0);
  }
}

/**
 * ChaCha20 keystream XOR (RFC 8439 layout): nonce must be 12 bytes,
 * initialCounter is usually 1.
 */
export function chachaXor(key, nonce, initialCounter, data) {
  if (key.length !== 32) throw new Error("ChaCha20 key must be 32 bytes");
  if (nonce.length !== 12) throw new Error("ChaCha20 nonce must be 12 bytes");
  const out = new Uint8Array(data.length);
  let counter = initialCounter | 0;
  let off = 0;
  const ks = new Uint8Array(64);
  while (off < data.length) {
    block(key, nonce, counter, ks, 0);
    const n = Math.min(64, data.length - off);
    for (let i = 0; i < n; i++) out[off + i] = data[off + i] ^ ks[i];
    off += n;
    counter = (counter + 1) | 0; // Int overflow wraps like the Kotlin code
  }
  return out;
}

/** HChaCha20 (draft-irtf-cfrg-xchacha section 2.2). */
export function hChaCha20(key, nonce16) {
  if (key.length !== 32) throw new Error("HChaCha20 key must be 32 bytes");
  if (nonce16.length !== 16) throw new Error("HChaCha20 nonce must be 16 bytes");
  const state = new Array(16).fill(0);
  state[0] = CONSTANTS[0];
  state[1] = CONSTANTS[1];
  state[2] = CONSTANTS[2];
  state[3] = CONSTANTS[3];
  for (let i = 0; i < 8; i++) state[4 + i] = littleEndian(key, i * 4);
  for (let i = 0; i < 4; i++) state[12 + i] = littleEndian(nonce16, i * 4);
  for (let round = 0; round < 10; round++) {
    quarterRound(state, 0, 4, 8, 12);
    quarterRound(state, 1, 5, 9, 13);
    quarterRound(state, 2, 6, 10, 14);
    quarterRound(state, 3, 7, 11, 15);
    quarterRound(state, 0, 5, 10, 15);
    quarterRound(state, 1, 6, 11, 12);
    quarterRound(state, 2, 7, 8, 13);
    quarterRound(state, 3, 4, 9, 14);
  }
  const words = [state[0], state[1], state[2], state[3], state[12], state[13], state[14], state[15]];
  const out = new Uint8Array(32);
  for (let i = 0; i < words.length; i++) storeLe(out, i * 4, words[i]);
  return out;
}

function xSubkeyAndNonce(key, nonce24) {
  const subkey = hChaCha20(key, nonce24.subarray(0, 16));
  const nonce12 = new Uint8Array(12);
  nonce12.set(nonce24.subarray(16, 24), 4);
  return [subkey, nonce12];
}

/**
 * XChaCha20 keystream XOR with a 24-byte nonce, RFC 8439 counter starting
 * at 1 (ChaCha.xChaCha20Xor).
 */
export function xChaCha20Xor(key, nonce24, data) {
  if (nonce24.length !== 24) throw new Error("XChaCha20 nonce must be 24 bytes");
  const [subkey, nonce12] = xSubkeyAndNonce(key, nonce24);
  return chachaXor(subkey, nonce12, 1, data);
}

/**
 * ORIGINAL (pre-RFC8439) ChaCha20 keystream with an 8-byte nonce and a
 * 64-bit counter — the HTTP Custom legacy layout. byteOffset seeks into the
 * keystream (64 skips the first block, like PyCryptodome .seek(64)).
 */
export function legacyXor(key, nonce8, byteOffset, data) {
  if (key.length !== 32) throw new Error("ChaCha20 key must be 32 bytes");
  if (nonce8.length !== 8) throw new Error("legacy ChaCha20 nonce must be 8 bytes");
  const out = new Uint8Array(data.length);
  let blockIndex = BigInt(Math.floor(byteOffset / 64));
  let skip = byteOffset % 64;
  let off = 0;
  const ks = new Uint8Array(64);
  while (off < data.length) {
    blockLegacy(key, nonce8, blockIndex, ks, 0);
    let i = skip;
    while (i < 64 && off < data.length) {
      out[off] = data[off] ^ ks[i];
      off++;
      i++;
    }
    skip = 0;
    blockIndex += 1n;
  }
  return out;
}

export { concatBytes };
