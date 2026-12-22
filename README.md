# Sniff Config

APK Android untuk mengintip isi file config tunnel terkunci, langsung dari HP, tanpa membuka aplikasi tunnel-nya.

**Format yang didukung:**

| Ekstensi | Aplikasi | Algoritma |
| --- | --- | --- |
| `.hc` | HTTP Custom | Legacy XOR + AES-128-ECB; baru: HCX1 ChaCha20 + HCCFG envelope (XChaCha20 + HMAC + HKDF) |
| `.ehi` | HTTP Injector | AES-CBC (matrix IV) + XXTEA + Argon2id + XChaCha20-Poly1305 |
| `.dark` | Dark Tunnel | base64 JSON → AES-CFB (CFB8/CFB128) → MessagePack (+ nested) |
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
pratinjau hex. File yang diproteksi **password/HWID** dilaporkan dengan pesan jelas.

## Fitur

- Pilih file dari penyimpanan, atau kirim/buka file dari file manager (share/VIEW intent)
- Ringkasan otomatis: payload, host, port, user, password, SNI, masa aktif, dll.
- Tampilan hasil premium: badge status, tabel field monospace, blok JSON, teks bisa di-select
- Bagikan langsung ke **Telegram** / **WhatsApp** (tombol khusus) — hasil dibungkus blok
  kode ` ``` ` sehingga tampil rapi monospace dan bisa **disalin sekali tap** di Telegram/WA
- Tombol salin: SALIN HASIL (format siap tempel) dan SALIN JSON (raw)
- JSON hasil dekripsi lengkap + tombol salin & bagikan
- Berjalan 100% offline; tidak ada byte config yang dikirim ke mana pun
- Tema gelap, semua teks tebal

## Keterbatasan (jujur)

- Kunci di atas adalah kunci app yang **dikenal saat ini**. Kalau pembuat config memakai versi app dengan kunci baru, file gagal dibuka — app menampilkan pesan + pratinjau hex untuk investigasi manual.
- `.dark` yang **tidak dikunci** (json terbuka) tetap ditampilkan apa adanya.
- Format `.nm` berbasis link `nm-*://` juga didukung.

## Build otomatis

Push ke `main` memicu GitHub Actions: APK release ditandatangani dan diterbitkan di halaman **Releases** (`v1.0.0-build.N`).

## Kredit algoritma

- `.hc`: [HCTools/hcdecryptor](https://github.com/HCTools/hcdecryptor) (GPL-3.0) dan port Kotlin [rroot4546-a11y/ConfigDecryptor](https://github.com/rroot4546-a11y/ConfigDecryptor)
- `.dark`: port Kotlin rroot4546-a11y/ConfigDecryptor + referensi dekripsi AES-CFB + msgpack
- `.ziv`: skema H1 (PBKDF2 + AES-GCM) dari implementasi terbuka InjectX
- `.nm`: kunci NetMod dari [MahdiAbedi2000/NPV-to-V2ray](https://github.com/MahdiAbedi2000/NPV-to-V2ray)

Gunakan hanya untuk config milik sendiri / yang diberikan secara sah.
