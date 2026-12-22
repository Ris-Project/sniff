/**
 * AES primitives on top of the aes-js raw block cipher (pure JS, works in
 * Node and Cloudflare Workers). Every mode used by the Kotlin sniffers is
 * implemented here:
 *  - AES/ECB/NoPadding (128/192/256-bit keys)
 *  - AES/CFB8/NoPadding  (Java "AES/CFB8", Crypto.aesCfbDecrypt)
 *  - AES/CFB128/NoPadding (full 16-byte feedback — Crypto.aesCfb128Decrypt)
 *  - AES/CBC/NoPadding (+ strict PKCS7 strip)
 *  - AES/GCM (arbitrary nonce length, 128-bit tag, empty AAD)
 *
 * NOTE: aes-js's ModeOfOperation.cfb is CFB8 (byte feedback) — we never use
 * it; CFB128 is built manually on the raw ECB block operation.
 */
import aesjs from "aes-js";
import { DecryptionException } from "./gson.js";

function ecb(key) {
  if (![16, 24, 32].includes(key.length)) {
    throw new DecryptionException("Invalid AES key length: " + key.length);
  }
  return new aesjs.ModeOfOperation.ecb(key);
}

function checkBlockData(data) {
  if (data.length === 0 || data.length % 16 !== 0) {
    throw new DecryptionException("data length must be a multiple of 16");
  }
}

/** Crypto.aesEcbDecryptNoPad */
export function aesEcbDecryptNoPad(key, data) {
  checkBlockData(data);
  return ecb(key).decrypt(data);
}

/** AES-ECB encrypt without padding (used by tests + GCM internals). */
export function aesEcbEncryptNoPad(key, data) {
  checkBlockData(data);
  return ecb(key).encrypt(data);
}

/** Crypto.aesCfb8Decrypt (Java AES/CFB8/NoPadding, decrypt side). */
export function aesCfb8Decrypt(key, iv, data) {
  if (iv.length !== 16) throw new DecryptionException("CFB IV must be 16 bytes");
  const block = ecb(key);
  let feedback = new Uint8Array(iv);
  const out = new Uint8Array(data.length);
  for (let i = 0; i < data.length; i++) {
    // CFB8: fresh keystream block per byte, only ks[0] is used, and the
    // register shifts left by one byte, shifting in the CIPHERTEXT byte
    // (also on the decrypt side).
    const keystream = block.encrypt(feedback);
    out[i] = data[i] ^ keystream[0];
    feedback = concatInto(feedback.subarray(1), data[i] & 0xff);
  }
  return out;
}

/** Crypto.aesCfb128Decrypt: CFB with 128-bit (full block) segments. */
export function aesCfb128Decrypt(key, iv, data) {
  if (iv.length !== 16) throw new DecryptionException("CFB IV must be 16 bytes");
  const block = ecb(key);
  let feedback = new Uint8Array(iv);
  const out = new Uint8Array(data.length);
  for (let off = 0; off < data.length; off += 16) {
    const keystream = block.encrypt(feedback);
    const n = Math.min(16, data.length - off);
    for (let i = 0; i < n; i++) out[off + i] = data[off + i] ^ keystream[i];
    // full-block feedback: iv = ciphertext block (not plaintext!)
    feedback = new Uint8Array(16);
    feedback.set(data.subarray(off, off + n));
    if (n < 16) feedback.set(keystream.subarray(n));
  }
  return out;
}

/** Crypto.aesCbcDecryptNoPad */
export function aesCbcDecryptNoPad(key, iv, data) {
  if (iv.length !== 16) throw new DecryptionException("CBC IV must be 16 bytes");
  checkBlockData(data);
  const block = ecb(key);
  const out = new Uint8Array(data.length);
  let feedback = new Uint8Array(iv);
  for (let off = 0; off < data.length; off += 16) {
    const cipherBlock = data.subarray(off, off + 16);
    const decrypted = block.decrypt(cipherBlock);
    for (let i = 0; i < 16; i++) out[off + i] = decrypted[i] ^ feedback[i];
    feedback = cipherBlock;
  }
  return out;
}

/** Crypto.aesCbcDecrypt: CBC decrypt with strict PKCS7 unpadding. */
export function aesCbcDecrypt(key, iv, data) {
  const plain = aesCbcDecryptNoPad(key, iv, data);
  const unpadded = stripPkcs7(plain);
  if (unpadded === null) throw new DecryptionException("Padding PKCS7 tidak valid");
  return unpadded;
}

/** Crypto.stripPkcs7: validates padding, null when invalid. */
export function stripPkcs7(data) {
  if (data.length === 0) return null;
  const padLen = data[data.length - 1] & 0xff;
  if (padLen < 1 || padLen > 16 || padLen > data.length) return null;
  for (let i = data.length - padLen; i < data.length; i++) {
    if ((data[i] & 0xff) !== padLen) return null;
  }
  return data.slice(0, data.length - padLen);
}

/** Crypto.stripPkcs7Soft: strict strip or trim trailing control/space bytes. */
export function stripPkcs7Soft(data) {
  const strict = stripPkcs7(data);
  if (strict !== null) return strict;
  let end = data.length;
  while (end > 0) {
    const last = data[end - 1] & 0xff;
    if (last < 32) end--;
    else break;
  }
  return data.slice(0, end);
}

// ---------------------------------------------------------------------------
// AES-GCM decrypt (NIST SP 800-38D), arbitrary nonce length, 128-bit tag.
// ---------------------------------------------------------------------------

function bytesToBigInt(data) {
  let v = 0n;
  for (let i = 0; i < data.length; i++) v = (v << 8n) | BigInt(data[i]);
  return v;
}

const R = 0xe1n << 120n;

/** GF(2^128) multiplication per NIST SP 800-38D. */
function gfMult(x, y) {
  let z = 0n;
  let v = y;
  for (let i = 0n; i < 128n; i++) {
    if ((x >> (127n - i)) & 1n) z ^= v;
    if (v & 1n) v = (v >> 1n) ^ R;
    else v >>= 1n;
  }
  return z;
}

function bigIntToBytes(value) {
  const out = new Uint8Array(16);
  let v = value;
  for (let i = 15; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

function xorInto(target, keystream) {
  for (let i = 0; i < target.length; i++) target[i] ^= keystream[i];
}

/** GHASH over the sequence of blocks (each block is a 16-byte Uint8Array). */
function ghash(hBig, blocks) {
  let y = 0n;
  for (const block of blocks) {
    const x = bytesToBigInt(block);
    y = gfMult(x ^ y, hBig);
  }
  return bigIntToBytes(y);
}

function padBlocks(data) {
  const blocks = [];
  for (let off = 0; off < data.length; off += 16) {
    const block = new Uint8Array(16);
    block.set(data.subarray(off, Math.min(off + 16, data.length)));
    blocks.push(block);
  }
  return blocks;
}

function inc32(counter) {
  const out = new Uint8Array(counter);
  let c = ((out[12] << 24) | (out[13] << 16) | (out[14] << 8) | out[15]) >>> 0;
  c = (c + 1) >>> 0;
  out[12] = (c >>> 24) & 0xff;
  out[13] = (c >>> 16) & 0xff;
  out[14] = (c >>> 8) & 0xff;
  out[15] = c & 0xff;
  return out;
}

function gctr(block, icb, data) {
  const out = new Uint8Array(data.length);
  let counter = new Uint8Array(icb);
  for (let off = 0; off < data.length; off += 16) {
    const keystream = block.encrypt(counter);
    const n = Math.min(16, data.length - off);
    for (let i = 0; i < n; i++) out[off + i] = data[off + i] ^ keystream[i];
    counter = inc32(counter);
  }
  return out;
}

/**
 * Crypto.aesGcmDecrypt(key, nonce, ciphertextWithTag) — decrypt-and-verify.
 * Throws when the tag does not match. Kotlin Crypto.aesGcmDecrypt raises
 * plain JCE exceptions (never the app-level DecryptionException), so callers
 * that retry over candidate passwords (e.g. the ZIVPN list) keep working.
 */
export function aesGcmDecrypt(key, nonce, ciphertextWithTag) {
  if (ciphertextWithTag.length < 16) throw new Error("GCM payload shorter than the tag");
  const block = ecb(key);
  const hBig = bytesToBigInt(block.encrypt(new Uint8Array(16)));
  const ciphertext = ciphertextWithTag.subarray(0, ciphertextWithTag.length - 16);
  const tag = ciphertextWithTag.subarray(ciphertextWithTag.length - 16);

  // J0
  let j0;
  if (nonce.length === 12) {
    j0 = new Uint8Array(16);
    j0.set(nonce);
    j0[15] = 1;
  } else {
    const padded = padBlocks(nonce);
    const lenBlock = new Uint8Array(16);
    const bits = nonce.length * 8;
    for (let i = 0; i < 8; i++) lenBlock[8 + i] = Math.floor(bits / 2 ** (8 * (7 - i))) & 0xff;
    padded.push(lenBlock);
    j0 = ghash(hBig, padded);
  }

  const plaintext = gctr(block, inc32(j0), ciphertext);

  // GHASH over empty AAD + ciphertext + length block
  const ctBlocks = padBlocks(ciphertext);
  const lenBlock = new Uint8Array(16);
  const aadBits = 0;
  const ctBits = ciphertext.length * 8;
  for (let i = 0; i < 8; i++) lenBlock[i] = Math.floor(aadBits / 2 ** (8 * (7 - i))) & 0xff;
  for (let i = 0; i < 8; i++) lenBlock[8 + i] = Math.floor(ctBits / 2 ** (8 * (7 - i))) & 0xff;
  ctBlocks.push(lenBlock);
  const s = ghash(hBig, ctBlocks);
  const expectedTag = block.encrypt(j0);
  xorInto(expectedTag, s);

  let diff = 0;
  for (let i = 0; i < 16; i++) diff |= expectedTag[i] ^ tag[i];
  if (diff !== 0) throw new Error("GCM tag verification failed");
  return plaintext;
}

function concatInto(tail, byte) {
  const out = new Uint8Array(16);
  out.set(tail.subarray(0, 15), 0);
  out[15] = byte;
  return out;
}
