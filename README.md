# Sniff Config

APK Android untuk membuka paksa file config tunnel terkunci, langsung dari HP, tanpa membuka aplikasi tunnel-nya. v2.9.0: **APK & bot sama-sama mengikuti daftar referensi @fzdecrypter_bot — 28 format file + 13 kelompok skema URI**, hasil sniff lengkap 100% (semua field tampil), format akun gaya aplikasi tunnel, tombol SALIN AKUN.

## Cakupan format ala bot referensi (v2.8.0 bot, v2.9.0 APK)

Daftar format file & link/URI yang didukung kini mengikuti daftar referensi
grup @fzstoresniffconfig (28 format file: .hc, .ktr, .nad, .xveon/.xvn, .v2box,
.npvs, .npvt, .1ftnl, .tls, .hat, .ssc, .sip, .dark/.dt, .ehi, .tnl, .v2, .nm,
.ziv, .sa/.st, .rr, .nx, .nv, .pkconfig, .cld, .kozel, .lwk, .ct, .idl — plus
skema URI v2box://, nad://, NADIA_SEC_V2:/NADIA_SEC_PW2:, xveon://, xvn1:,
tls://, 1ftunnel://, zivpn://, dark://, npvt-ssh://, nm-*, svpn4:/surya://,
nxvpn://, nv://, klmpk://). Ketik `/format` di bot untuk daftar lengkap.

- File teks/base64 dari format yang enkripsinya belum dipecahkan tetap
  **terbuka lewat jalur teks** (semua field tampil) dengan nama aplikasi
  sesuai daftar — mis. `config.ktr` → "KPN Tunnel Revolution (.ktr)".
- Ekstensi ganda `.ktr.txt` dikenali sebagai `.ktr`.
- File yang diproteksi password user (mis. export V2Box) memicu **sesi input
  password** di chat pribadi; `/batal` membatalkan. Di APK, file semacam ini
  tidak pernah bocor sebagai "JSON biasa" — ditampilkan sebagai pesan password.
- Sesi password & daftar grup broadcast disimpan di KV Cloudflare (binding
  `STORE`, dibuat otomatis oleh deploy workflow); tanpa KV bot tetap berjalan
  dengan memori isolate.

## Hasil lengkap, tidak ada yang kelewat (v2.7.0)

Dulu kartu hasil hanya menampilkan field yang "menarik" (payload/host/user/...),
field teknis seperti `path`, `network`, `tls`, `id`, `nameserver` (slowdns),
`v2rayConfig` dibuang. Sekarang **semua field non-kosong tampil**: field menarik
didahulukan, sisanya menyusun setelahnya (maks 200 baris, nilai panjang dipangkas
saat ditampilkan). Berlaku di semua jalur: JSON (`.dark`/`.ehi`/`.v2box`/dll),
HC legacy (semua 32 slot HTTP Custom), HCX/HCCFG buka paksa, dan teks config polos.

Semua format yang didukung kini diuji end-to-end oleh **81 test** dengan fixture
resmi yang di-commit di `telegram-worker/test/fixtures/` (dibuat ulang oleh
`scripts/gen_fixtures.mjs`): Dark Tunnel & ZIVPN sampel asli + referensi golden,
HCX4 n19, HCCFG n7, HC legacy 810, HC legacy content (rst AES), file terpotong
(harus gagal anggun), plus jalur link/JSON/base64/teks dan kelengkapan field.

## Akun menyatu siap salin (v2.6.0)

Setiap hasil sniff kini dibekali daftar **AKUN** yang sudah digabung dari semua sumber
di dalam config, dengan format persis seperti yang dipakai aplikasi tunnel:

```
vless://ab3ecb9c-c23f-4b47-8bc7-51493f42b6d9@support.zoom.us:443?encryption=none&type=ws&host=support.zoom.us.testing.priasawit.web.id&headerType=none&path=%2Fvless&security=tls&sni=support.zoom.us.testing.priasawit.web.id#XL CONFRINCE
freeserver.nevpn.my.id:80@newbie:Store26
Bug SNI: freeserver.nevpn.my.id
Payload: HEAD / HTTP/1.1[crlf]Host: io.ruangguru.com[crlf][crlf]PATCH / HTTP/1.1[crlf]Host: [host][crlf]Upgrade: websocket[crlf][crlf][split]HTTP/ 1[crlf][crlf]
Proxy: 104.18.17.214:443
```

- **Link tunnel utuh** dari mana pun: `vmess://`, `vless://`, `trojan://`, `ss://`,
  `ssr://`, `ssh://`, `hysteria2://`, `tuic://`, dst. — query, SNI, dan nama
  (`#Nama`) tidak diubah sedikit pun.
- **Akun SSH gaya `host:port@user:pass`** — langsung bisa ditempel ke field akun
  HTTP Custom / HTTP Injector.
- **Baris detail menyatu di bawah akunnya**: `Bug SNI:` (bug/sni), `Payload:`,
  `Proxy:`, dan `NS:` (nameserver slowdns) — masing-masing hanya muncul jika ada.
- **Pasangan field akun** digabung otomatis: `Username [a1]` + `Password [a1]` +
  `Host [a1]` + `Port [a1]` (HTTP Custom), `ssh.user`/`ssh_user` (EHI, Dark Tunnel).
- **vmess JSON dibangun ulang** jadi link `vmess://base64` yang bisa langsung diimport
  (config .dark/.bpf/.v2box yang menyimpan v2ray sebagai JSON).

Di **APK**: panel `AKUN SIAP SALIN` di kartu hasil — tombol **SALIN** di setiap baris
akun (ikut menyimpan Bug SNI/Payload/Proxy), tombol **SALIN SEMUA AKUN** untuk
menyalin semuanya sekaligus, tombol **BAGIKAN AKUN** untuk share teks akun polos.
Di **bot Telegram**: pesan terpisah `🔗 AKUN SIAP SALIN (N)` berisi semua akun dalam
satu blok `<pre>` + **tombol 📋 SALIN VLESS/SSH/... per akun** (copy_text — sekali
ketuk langsung masuk clipboard); kalau terlalu panjang, dikirim sebagai file `.txt`.
Logo aplikasi juga sudah diganti.

**Format yang didukung:**

| Ekstensi | Aplikasi | Algoritma |
| --- | --- | --- |
| `.hc` | HTTP Custom | Legacy XOR + AES-128-ECB; baru: HCX1 ChaCha20 + HCCFG envelope (XChaCha20 + HMAC + HKDF) |
| `.ehi` | HTTP Injector | AES-CBC (matrix IV) + XXTEA + Argon2id + XChaCha20-Poly1305 |
| `.dark` | Dark Tunnel | base64 JSON → AES-CFB 256 → msgpack → AES-CFB 192 → msgpack (InjectConfig/SshConfig/V2RayConfig) → dekripsi per field → teks |
| `.ziv` | ZIVPN Tunnel | `salt.nonce.ct` → PBKDF2-HMAC-SHA256 → AES-128-GCM → XML entry |
| `.nm` | NetMod VPN | base64 → AES-128-ECB kunci ASCII + PKCS7 → JSON / URI |
| `.hat` | HA Tunnel Plus | base64 → AES-128-ECB (SHA-1 key statis) → JSON |
| `.tls` | TLS Tunnel | payload terbalik → AES-256-GCM nonce 36 byte (5 kunci app) |
| `.v2box` | V2Box | JSON export → AES-256-GCM kunci statis (atau password) |
| `.slip` | SlipNet | base64 → AES-256-GCM kunci statis → profil pipe-delimited |
| `.bpf` | sing-box | container gzip + varint (tanpa enkripsi) |

Config **tidak terenkripsi** (JSON, base64-JSON, teks `key: value`, payload `[crlf]`,
link tunnel `vmess://`, `vless://`, `trojan://`, `ss://`, `ssr://`, `ssh://`,
`hysteria2://`, `tuic://`, ...) juga otomatis ditampilkan sebagai hasil sniff —
link di-parse per field (address, port, uuid/password, SNI, network, path, name).
File biner terenkripsi yang tidak dikenal **tidak lagi ditampilkan sebagai
"Teks config" berisi mojibake**; sekarang muncul pesan error yang jelas plus
pratinjau hex.

## Buka paksa (unlock)

File yang ditandai **terkunci** tidak lagi langsung ditolak — app mencoba membukanya
paksa karena kunci turunan (HMAC + HKDF) **tidak bergantung pada password/HWID**:

- HTTP Custom **HCCFG diproteksi password** (`h=1/true`) → dibuka paksa
- HTTP Custom **HCCFG terkunci HWID** (schedule `n2`/`n8`) → dibuka paksa
- HTTP Custom **HCCFG schema 1** → dicoba, bukan ditolak
- V2Box export ber-flag `isPasswordProtected` yang sebenarnya memakai kunci statis → tetap dibuka
- Bagian yang benar-benar gagal didekripsi dilaporkan per section, sisanya tetap tampil

Hasil yang terbuka paksa ditandai badge `⚠ TERKUNCI → TERBUKA` di kartu hasil.

## Hasil lengkap

- Semua field ringkasan tampil (tidak lagi dibatasi 14 baris)
- Nilai field hingga 4000 karakter per baris, konten teks hingga 20000 karakter
- JSON hasil dekripsi tampil **penuh** (scrollable), tanpa pemotongan 6000 karakter
- Ringkasan HCCFG kini dirakit langsung dari section yang didekripsi (JSON + HPC1)
- **Dark Tunnel bongkar tuntas 3 lapis** mengikuti referensi dekripsi terbaru:
  layer 1 (AES-256-CFB) → `LockedAppConfig` + `EncryptedLockedConfig`,
  layer 2 (AES-192-CFB) → `InjectConfig` + `SshConfig` + `V2RayConfig`,
  layer 3 → setiap field `Encrypted*` didekripsi **per field (IV reset)** dan tampil
  sebagai teks utuh (Payload, Host, Port, User, Pass, UUID) — nama field juga berubah
  dari `EncryptedPayload` menjadi `Payload`. Field teks **tidak pernah lagi korup
  jadi angka acak** (bug msgpack lama), section biner tetap dibuka sebagai msgpack,
  JSON V2Ray dengan template `$VARS` tetap ter-parse.

## Perbaikan v2.3.0

- **Error tidak salah tunjuk engine lagi**: file `.hc` yang gagal kini melaporkan
  pesan HTTP Custom (semua 28 kunci dicoba), bukan pesan `.bpf (0x03)` yang membingungkan.
- **Perbaikan mojibake otomatis**: file yang rusak saat dikirim sebagai teks
  (pola `C2/C3 …` Latin-1→UTF-8, persis seperti laporan user) diperbaiki otomatis,
  lalu semua mesin dekripsi dicoba ulang pada hasil perbaikannya.
- `.hc` kini mencoba semua bentuk data: deobfuscated ketat (persis decrypt.py,
  per code point), lenien, mentah, dan hasil perbaikan encoding.
- Unpack msgpack kini ketat (konsumsi penuh) — sampah CFB tidak bisa lagi
  "berhasil" membajak mode dekripsi yang benar.
- Ringkasan Dark Tunnel menampilkan **semua** field (bukan hanya yang cocok regex),
  lengkap seperti `.nm`.

## Fitur

- Pilih file dari penyimpanan, atau kirim/buka file dari file manager (share/VIEW intent)
- Ringkasan otomatis lengkap: payload, host, port, user, password, SNI, masa aktif, dll.
- **Tampilan premium**: header gradient + badge logo, kartu border gradient, badge status
  `TERBUKA` / `TERKUNCI → TERBUKA`, panel kode monospace, tombol gradient Telegram/WA
- Bagikan langsung ke **Telegram** / **WhatsApp** (tombol khusus) — hasil dibungkus blok
  kode ` ``` ` sehingga tampil rapi monospace dan bisa **disalin sekali tap** di Telegram/WA
- Tombol salin: SALIN HASIL (format siap tempel) dan SALIN JSON (raw)
- JSON hasil dekripsi lengkap + tombol salin & bagikan
- Berjalan 100% offline; tidak ada byte config yang dikirim ke mana pun
- Tema gelap premium, semua teks tebal

## Keterbatasan (jujur)

- Kunci di atas adalah kunci app yang **dikenal saat ini**. Kalau pembuat config memakai versi app dengan kunci baru, file gagal dibuka — app menampilkan pesan + pratinjau hex untuk investigasi manual.
- File yang benar-benar dienkripsi dengan password pembuat (SlipNet `bundle-enc`, V2Box dengan kunci password asli) tetap tidak bisa dibuka tanpa passwordnya — dilaporkan dengan pesan yang jelas.
- `.dark` yang **tidak dikunci** (json terbuka) tetap ditampilkan apa adanya.
- Format `.nm` berbasis link `nm-*://` juga didukung.

## Build otomatis

Push ke `main` memicu GitHub Actions: unit test sniffer dijalankan dulu, lalu APK release
ditandatangani dan diterbitkan di halaman **Releases** (`v2.7.0-build.N`). Perubahan di
`telegram-worker/` otomatis di-deploy ke Cloudflare Workers + setWebhook ulang
(`deploy-worker.yml`).

## Kredit algoritma

- `.hc`: [HCTools/hcdecryptor](https://github.com/HCTools/hcdecryptor) (GPL-3.0) dan port Kotlin [rroot4546-a11y/ConfigDecryptor](https://github.com/rroot4546-a11y/ConfigDecryptor)
- `.dark`: rantai 3 lapis mengikuti [YumeeKunn/darktunnel-decrypt](https://github.com/YumeeKunn/darktunnel-decrypt) (referensi DarkTunnel 1.0.26) + port Kotlin rroot4546-a11y/ConfigDecryptor
- `.ziv`: skema H1 (PBKDF2 + AES-GCM) dari implementasi terbuka InjectX
- `.nm`: kunci NetMod dari [MahdiAbedi2000/NPV-to-V2ray](https://github.com/MahdiAbedi2000/NPV-to-V2ray)

Gunakan hanya untuk config milik sendiri / yang diberikan secara sah.
