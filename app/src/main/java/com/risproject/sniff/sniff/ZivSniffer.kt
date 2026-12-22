package com.risproject.sniff.sniff

import java.util.Base64

/**
 * ZIVPN Tunnel (.ziv) sniffer — scheme H1.
 *
 * File format: base64(salt) . base64(nonce) . base64(ciphertext+tag)
 * Key = PBKDF2-HMAC-SHA256(password, salt, 1000 iterations, 16 bytes); the
 * payload is AES-128-GCM. The password is a hardcoded app constant tried from
 * a known list. On success the plaintext is XML with <entry key="k">v</entry>.
 */
class ZivSniffer {

    companion object {
        private val PASSWORDS = listOf(
            "SecurePart1SecurePart2SecurePart3SecurePart4SecurePart5",
            "fubvx788b46v",
            "fubvx788B4mev",
            "zivpn",
            "ZIVPN",
            "com.zi.zivpn",
            "zi.zivpn"
        )

        private val ENTRY = Regex("""<entry key="([^"]*)">([^<]*)</entry>""")
    }

    fun sniff(bytes: ByteArray, fileName: String): SniffOutcome {
        val content = bytes.toString(Charsets.UTF_8).trim()
        val parts = content.split(".")
        if (parts.size != 3) {
            throw DecryptionException("Struktur file ZIVPN tidak dikenali (butuh salt.nonce.ciphertext)")
        }

        val dec = Base64.getDecoder()
        val salt: ByteArray
        val nonce: ByteArray
        val ctMac: ByteArray
        try {
            salt = dec.decode(parts[0])
            nonce = dec.decode(parts[1])
            ctMac = dec.decode(parts[2])
        } catch (e: IllegalArgumentException) {
            throw DecryptionException("Bagian base64 file ZIVPN tidak valid", e)
        }

        for (pw in PASSWORDS) {
            try {
                val key = Crypto.pbkdf2HmacSha256(pw.toByteArray(Charsets.UTF_8), salt)
                val plain = Crypto.aesGcmDecrypt(key, nonce, ctMac)
                val text = String(plain, Charsets.UTF_8)
                val fields = LinkedHashMap<String, String>()
                for (m in ENTRY.findAll(text)) {
                    fields[m.groupValues[1]] = m.groupValues[2]
                }
                val prettyJson = com.google.gson.GsonBuilder()
                    .setPrettyPrinting().disableHtmlEscaping().create().toJson(fields)
                return SniffOutcome(
                    ok = true,
                    formatName = "ZIVPN Tunnel (.ziv)",
                    fileName = fileName,
                    sizeBytes = bytes.size,
                    keyInfo = "PBKDF2 + AES-128-GCM (password: $pw)",
                    summary = fields.entries.map { it.key to it.value },
                    prettyJson = prettyJson
                )
            } catch (_: Exception) {
                // Wrong password -> GCM tag mismatch; try the next one.
            }
        }
        throw DecryptionException(
            "Semua password ZIVPN yang dikenal gagal (verifikasi GCM). File ini mungkin " +
                "dibuat oleh versi ZIVPN dengan password baru."
        )
    }
}
