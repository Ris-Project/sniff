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

                // The plaintext is normally a JSON object; some exports use a
                // Java properties XML. Both are fully extracted.
                val rows = mutableListOf<Pair<String, String>>()
                var prettyJson: String
                val gson = com.google.gson.GsonBuilder().setPrettyPrinting()
                    .disableHtmlEscaping().create()
                val trimmed = text.trim()
                if (trimmed.startsWith("{")) {
                    val element = com.google.gson.JsonParser.parseString(trimmed)
                    prettyJson = gson.toJson(element)
                    flattenJson(element, "", rows)
                } else {
                    val fields = LinkedHashMap<String, String>()
                    for (m in ENTRY.findAll(text)) {
                        fields[m.groupValues[1]] = m.groupValues[2]
                    }
                    if (fields.isEmpty()) {
                        throw DecryptionException(
                            "Isi file ZIVPN terbuka tapi formatnya tidak dikenali (bukan JSON/XML config)"
                        )
                    }
                    prettyJson = gson.toJson(fields)
                    fields.forEach { (k, v) -> rows.add(k to v) }
                }

                return SniffOutcome(
                    ok = true,
                    formatName = "ZIVPN Tunnel (.ziv)",
                    fileName = fileName,
                    sizeBytes = bytes.size,
                    keyInfo = "PBKDF2 + AES-128-GCM (password: $pw)",
                    summary = rows.take(200),
                    prettyJson = prettyJson
                )
            } catch (e: DecryptionException) {
                throw e
            } catch (_: Exception) {
                // Wrong password -> GCM tag mismatch; try the next one.
            }
        }
        throw DecryptionException(
            "Semua password ZIVPN yang dikenal gagal (verifikasi GCM). File ini mungkin " +
                "dibuat oleh versi ZIVPN dengan password baru."
        )
    }

    /** Flattens the decrypted JSON config into ordered summary rows. */
    private fun flattenJson(
        element: com.google.gson.JsonElement,
        prefix: String,
        rows: MutableList<Pair<String, String>>
    ) {
        when {
            element.isJsonObject -> element.asJsonObject.entrySet().forEach { (key, child) ->
                flattenJson(child, if (prefix.isEmpty()) key else "$prefix.$key", rows)
            }
            element.isJsonArray -> element.asJsonArray.forEachIndexed { index, child ->
                flattenJson(child, "$prefix[$index]", rows)
            }
            element.isJsonNull -> {}
            else -> {
                val value = element.asJsonPrimitive.asString
                if (value.isNotBlank()) rows.add(prefix to value.take(2000))
            }
        }
    }
}
