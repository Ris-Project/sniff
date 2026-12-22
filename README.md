# Sniff Config

APK Android untuk mengintip isi file config tunnel terkunci, langsung dari HP, tanpa membuka aplikasi tunnel-nya.

**Format yang didukung:**

| Ekstensi | Aplikasi | Algoritma |
| --- | --- | --- |
| `.hc` | HTTP Custom | XOR-obfuscation + AES-128-ECB (SHA-1 key), field `splitConfig` |
| `.dark` | Dark Tunnel | base64 JSON → AES-CFB-256 + IV statis → MessagePack (+ nested AES-CFB-192) |
| `.ziv` | ZIVPN Tunnel | `salt.nonce.ct` → PBKDF2-HMAC-SHA256 (1000 iter) → AES-128-GCM → XML entry |
| `.nm` | NetMod VPN | base64 → AES-128-ECB kunci ASCII + PKCS7 → JSON |

## Fitur

- Pilih file dari penyimpanan, atau kirim/buka file dari file manager (share/VIEW intent)
- Ringkasan otomatis: payload, host, port, user, password, SNI, masa aktif, dll.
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
