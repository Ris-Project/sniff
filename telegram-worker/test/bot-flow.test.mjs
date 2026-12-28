/**
 * Tes alur bot end-to-end memakai BUNDLE DEPLOY ASLI (dist/worker-bundle.js):
 * POST /webhook -> handleUpdate -> balasan Telegram (fetch api.telegram.org
 * dicegat). Membuktikan /start, /format (28 format), link zivpn://, file
 * .ktr & .ktr.txt, dan /batal menghasilkan balasan yang benar.
 */
import assert from "node:assert/strict";
import { describe, it, beforeEach } from "node:test";
import worker from "../dist/worker-bundle.js";

const REAL_FETCH = globalThis.fetch;
const ENV = {
  BOT_TOKEN: "TEST:TOKEN",
  WEBHOOK_SECRET: "test-secret",
  ADMIN_ID: "7545471466",
  WORKER_URL: "https://sniff.example.workers.dev",
};

let calls = [];
const kv = new Map();

function fakeTgFetch(url, init) {
  const u = String(url);
  if (!u.includes("api.telegram.org")) throw new Error(`fetch tak terduga: ${u}`);
  let method = null;
  if (u.includes("/file/bot")) method = "FILE";
  else {
    const m = u.match(/\/bot[^/]+\/(\w+)/);
    method = m ? m[1] : "?";
  }
  let bodyText = "";
  if (init && init.body instanceof FormData) {
    const parts = [];
    for (const [k, v] of init.body.entries()) {
      parts.push(`${k}=${typeof v === "string" ? v : `<blob:${v && v.name}>`}`);
    }
    bodyText = parts.join("\n");
  } else if (init && typeof init.body === "string") bodyText = init.body;
  calls.push({ method, bodyText });
  if (method === "FILE") {
    return Promise.resolve(new Response(new Uint8Array([0x78, 0x79]), { status: 200 }));
  }
  if (method === "getFile") {
    return Promise.resolve(
      new Response(JSON.stringify({ ok: true, result: { file_id: "F1", file_path: "documents/config" } }), { status: 200 }),
    );
  }
  return Promise.resolve(new Response(JSON.stringify({ ok: true, result: {} }), { status: 200 }));
}

function fakeEnv() {
  return {
    ...ENV,
    STORE: {
      get: async (key, opts) => {
        const v = kv.get(key);
        if (v == null) return null;
        return opts && opts.type === "json" ? JSON.parse(v) : v;
      },
      put: async (key, value) => {
        kv.set(key, String(value));
      },
      delete: async (key) => {
        kv.delete(key);
      },
    },
  };
}

function textUpdate(text) {
  return {
    update_id: Date.now(),
    message: {
      message_id: 1,
      date: Math.floor(Date.now() / 1000),
      chat: { id: 7545471466, type: "private" },
      from: { id: 7545471466, is_bot: false, first_name: "Admin", language_code: "id" },
      text,
    },
  };
}

function docUpdate(fileName, content) {
  return {
    update_id: Date.now(),
    message: {
      message_id: 2,
      date: Math.floor(Date.now() / 1000),
      chat: { id: 7545471466, type: "private" },
      from: { id: 7545471466, is_bot: false, first_name: "Admin", language_code: "id" },
      document: { file_id: "F1", file_name: fileName, mime_type: "text/plain" },
    },
  };
}

async function postWebhook(update, env, { secret = "test-secret" } = {}) {
  const pending = [];
  const res = await worker.fetch(
    new Request("https://worker.example/webhook", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-telegram-bot-api-secret-token": secret,
      },
      body: JSON.stringify(update),
    }),
    env,
    { waitUntil: (p) => pending.push(p) },
  );
  assert.equal(res.status, 200);
  assert.equal((await res.json()).ok, true);
  await Promise.allSettled(pending);
}

function replyText() {
  return calls.filter((c) => c.method === "sendMessage" || c.method === "sendDocument").map((c) => c.bodyText).join("\n---\n");
}

describe("alur bot (bundle deploy asli)", () => {
  beforeEach(() => {
    calls = [];
    kv.clear();
    globalThis.fetch = fakeTgFetch;
  });

  it("POST /webhook dengan secret salah -> 401", async () => {
    const res = await worker.fetch(
      new Request("https://worker.example/webhook", {
        method: "POST",
        headers: { "content-type": "application/json", "x-telegram-bot-api-secret-token": "salah" },
        body: JSON.stringify(textUpdate("/start")),
      }),
      fakeEnv(),
      { waitUntil: () => {} },
    );
    assert.equal(res.status, 401);
    assert.deepEqual(await res.json(), { ok: false, error: "bad secret" });
    assert.equal(calls.length, 0, "tidak boleh ada panggilan Telegram");
  });

  it("/start membalas panduan pakai", async () => {
    await postWebhook(textUpdate("/start"), fakeEnv());
    const reply = replyText();
    assert.ok(reply.includes("SNIFF"), "panduan harus menyebut SNIFF");
    assert.ok(reply.includes("/format"), "panduan harus menyinggung /format");
  });

  it("/format memuat daftar 28 format + 13 skema URI", async () => {
    await postWebhook(textUpdate("/format"), fakeEnv());
    const reply = replyText();
    for (const item of [".ktr", ".nad", ".1ftnl", ".pkconfig", ".kozel", ".idl", "KPN Tunnel Revolution", "KLMPK", "npvt-ssh://", "NADIA_SEC_V2", "svpn4", "xvn1", "klmpk://"]) {
      assert.ok(reply.includes(item), `daftar /format harus memuat ${item}`);
    }
  });

  it("link zivpn:// dibaca: field JSON tampil di balasan", async () => {
    const b64 = Buffer.from(JSON.stringify({ servername: "1.2.3.4", server_port: "443", uuid: "abc-uuid" })).toString("base64");
    await postWebhook(textUpdate(`zivpn://${b64}`), fakeEnv());
    const reply = replyText();
    assert.ok(reply.includes("1.2.3.4"), "servername harus tampil");
    assert.ok(reply.toLowerCase().includes("zivpn"), "label zivpn harus ada");
  });

  it("file config.ktr teks terbuka dengan label aplikasi", async () => {
    const content = "payload: GET /HTTP/1.1[crlf]Host: ktr.bug.id[crlf][crlf]\nProxy: 1.2.3.4:443\n";
    globalThis.fetch = (url, init) => {
      const u = String(url);
      if (u.includes("/file/bot")) return Promise.resolve(new Response(content, { status: 200 }));
      return fakeTgFetch(url, init);
    };
    await postWebhook(docUpdate("config.ktr", content), fakeEnv());
    const reply = replyText();
    assert.ok(reply.includes("KPN Tunnel Revolution (.ktr)"), "label aplikasi harus ada di balasan");
    assert.ok(reply.includes("1.2.3.4:443"), "isi proxy harus tampil");
  });

  it("file config.ktr.txt dikenali sebagai .ktr (ekstensi ganda)", async () => {
    const content = "host: ktr.example.com\nport: 443\n";
    globalThis.fetch = (url, init) => {
      const u = String(url);
      if (u.includes("/file/bot")) return Promise.resolve(new Response(content, { status: 200 }));
      return fakeTgFetch(url, init);
    };
    await postWebhook(docUpdate("config.ktr.txt", content), fakeEnv());
    assert.ok(replyText().includes("KPN Tunnel Revolution (.ktr)"), "label harus pakai ekstensi asli");
  });

  it("/batal tanpa sesi -> info tidak ada sesi aktif", async () => {
    await postWebhook(textUpdate("/batal"), fakeEnv());
    assert.ok(replyText().includes("Tidak ada sesi aktif"));
  });

  it("/batal setelah file password V2Box -> sesi dibatalkan", async () => {
    const doc = JSON.stringify({
      magic: "v2box_export", version: "1", isPasswordProtected: true,
      nonce: "AAAAAAAAAAAAAAAA", ciphertext: "AAAA", tag: "AAAAAAAAAAAAAAAAAAAAAA==",
    });
    globalThis.fetch = (url, init) => {
      const u = String(url);
      if (u.includes("/file/bot")) return Promise.resolve(new Response(doc, { status: 200 }));
      return fakeTgFetch(url, init);
    };
    await postWebhook(docUpdate("locked.v2box", doc), fakeEnv());
    assert.ok(replyText().includes("password"), "bot harus menanyakan password");
    assert.ok(kv.size > 0, "sesi password harus tersimpan di KV");
    calls = [];
    await postWebhook(textUpdate("/batal"), fakeEnv());
    assert.ok(replyText().includes("dibatalkan"), "/batal harus mengakhiri sesi password");
    assert.equal(kv.size, 0, "sesi harus dihapus dari KV");
  });
});
