// Regresi: hasil sniff yang mengandung byte biner (lone surrogate UTF-16 dari
// dekode Latin-1) pernah membuat Telegram menolak pesan dengan
// "text must be encoded in UTF-8". Semua string keluaran engine kini wajib
// bebas lone surrogate — pasangan emoji valid tetap utuh.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { sanitizeText } from '../src/engine/bytes.js';
import { sniff } from '../src/engine/index.js';

function hasLoneSurrogate(text) {
  for (const ch of String(text)) {
    const c = ch.codePointAt(0);
    if (c >= 0xd800 && c <= 0xdfff) return true;
  }
  return false;
}

/** Fixture di-commit di repo (test/fixtures/); /tmp/samples hanya fallback. */
function loadFixture(name, encoding) {
  try {
    return readFileSync(new URL(`./fixtures/${name}`, import.meta.url), encoding);
  } catch {
    return readFileSync(`/tmp/samples/${name}`, encoding);
  }
}

test('sanitizeText: lone surrogate -> U+FFFD, emoji valid utuh, kontrol char dibuang', () => {
  const bad = 'a\uD800b\u0000c\u0007d\ud83d\ude00e\uFFFEf';
  const out = sanitizeText(bad);
  assert.equal(out, 'a\uFFFDbcd\ud83d\ude00e\uFFFDf');
  assert.ok(!hasLoneSurrogate(out));
});

test('sanitizeText: string valid tidak berubah', () => {
  const ok = 'payload GET /HTTP/1.1[crlf]Host: x3.satella.biz.id \ud83c\udf1f\\n"quoted"';
  assert.equal(sanitizeText(ok), ok);
});

test('sanitizeText: biner Latin-1 (sumber asli bug) dibersihkan', () => {
  // simulasi latin1Decode: byte 0xD8 'A' 0xDF 0x00 0x09 -> lone surrogate + teks
  const fromLatin1 = '\uD800A\uDFFF\u0000\tok';
  const out = sanitizeText(fromLatin1);
  assert.ok(!hasLoneSurrogate(out));
  const fffd = (out.match(/\uFFFD/g) || []).length;
  assert.equal(fffd, 2); // dua lone surrogate jadi U+FFFD
  assert.equal(out, '\uFFFDA\uFFFD\tok');
});

const SAMPLES = [
  'original.dark',
  'original.ziv',
  'synth_n19.hc',
  'synth_legacy810.hc',
  'synth_legacy_content.hc',
  'synth_hccfg_b7.hc',
];

test('semua sample nyata: outcome bebas lone surrogate (regresi UTF-8 Telegram)', async () => {
  for (const name of SAMPLES) {
    const bytes = new Uint8Array(loadFixture(name));
    const r = await sniff(bytes, name);
    assert.equal(r.ok, true, `${name} harus tetap terbuka`);
    const strings = [
      r.formatName, r.keyInfo, r.message, r.prettyJson, r.rawPreview,
      ...(Array.isArray(r.summary) ? r.summary.flat() : []),
    ].filter((x) => typeof x === 'string');
    for (const s of strings) {
      assert.ok(!hasLoneSurrogate(s), `${name} masih mengandung lone surrogate: ${s.slice(0, 80)}`);
    }
  }
});
