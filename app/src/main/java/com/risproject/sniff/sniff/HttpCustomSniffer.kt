package com.risproject.sniff.sniff

import com.google.gson.GsonBuilder

/**
 * HTTP Custom (.hc) sniffer.
 *
 * Format (reverse engineered by the HCTools group, GPL decrypt.py reference):
 * 1. The text file is obfuscated: every code point is XOR-ed with a rotating
 *    list of CJK characters; the result is a Base64 blob. The reference
 *    implementation aborts the whole deobfuscation when ANY character falls
 *    outside one byte after the XOR — that exact behaviour is mirrored here.
 * 2. The blob is AES-128-ECB encrypted, key = SHA-1(keyString)[0..15].
 * 3. The plaintext is a list of values joined by the literal [splitConfig].
 *
 * Every candidate view of the file is tried against every known embedded key:
 * strict CJK deobfuscation (the reference path), the lenient variant, the raw
 * bytes, and the mojibake repair (binary saved as Latin-1 text then UTF-8
 * encoded — configs that travelled through a text channel).
 */
class HttpCustomSniffer {

    companion object {
        val DEFAULT_KEYS = listOf(
            "hc_reborn___7", "hc_reborn_tester", "hc_reborn_tester_5",
            "hc_reborn_7", "hc_reborn_6", "hc_reborn_5", "hc_reborn_4",
            "hc_reborn_3", "hc_reborn_2", "hc_reborn_1", "hc_reborn10",
            "hc_reborn9", "hc_reborn8", "hc_reborn7", "keY_secReaT_hc",
            "keY_secReaT_hc1", "keY_secReaT_hc2", "keY_secReaT_hc_reborn",
            "keY_secReaT_hc_reborn1", "keY_secReaT_hc_2",
            "keY_secReaT_hc_reborn3", "keY_secReaT_hc_reborn4",
            "keY_secReaT_hc_reborn5", "keY_secReaT_hc_reborn6",
            "keY_secReaT_te4Z9", "keY_secReaT_te4Z10", "keY_secReaT_te4Z11",
            "keY_secReaT_e"
        )

        val FIELD_NAMES = listOf(
            "payload", "payloadProxyURL", "shouldNotWorkWithRoot", "lockPayloadAndServers",
            "expiryDate", "hasNotes", "noteField2", "sshAddress", "onlyAllowOnMobileData",
            "unlockRemoteProxy", "unknown", "vpnAddress", "sslSni", "shouldConnectUsingSSH",
            "udpgwPort", "lockPayload", "hasHWID", "hwid", "noteField1",
            "unlockUserAndPassword", "sslAndPayloadMode", "enablePassword", "password"
        )

        private val XOR_CHARS = charArrayOf(
            '。', '〃', '〄', '々', '〆', '〇', '〈', '〉', '《', '》',
            '「', '」', '『', '』', '【', '】', '〒', '〓', '〔', '〕'
        )

        private val gson = GsonBuilder().setPrettyPrinting().disableHtmlEscaping().create()
    }

    fun sniff(bytes: ByteArray, fileName: String): SniffOutcome {
        // Candidate views in reference order: strict CJK deobfuscation first
        // (exactly what decrypt.py does), then lenient, then raw, then the
        // mojibake repair path for re-encoded files.
        val candidates = linkedMapOf<String, ByteArray>()
        strictDeobfuscate(bytes)?.let { candidates["deobfuscated"] = it }
        lenientDeobfuscate(bytes)?.let { candidates["deobfuscated-lenient"] = it }
        candidates["raw"] = bytes
        SniffEngine.repairMojibake(bytes)?.let { repaired ->
            candidates["repaired"] = repaired
            strictDeobfuscate(repaired)?.let { candidates["repaired-deobfuscated"] = it }
        }

        var lastError: String? = null
        for ((viewName, encrypted) in candidates) {
            if (encrypted.size < 16) continue
            for (key in DEFAULT_KEYS) {
                val plain = try {
                    Crypto.aesEcbDecryptNoPad(Crypto.sha116(key), encrypted)
                } catch (e: Exception) {
                    lastError = e.message
                    continue
                }
                val text = decodePlaintext(plain) ?: continue
                if ("[splitConfig]" !in text) continue

                val fields = text.trimEnd('\u0000').split("[splitConfig]")
                val mapped = linkedMapOf<String, Any?>(
                    "format" to "HTTP Custom legacy",
                    "decryptionKey" to key,
                    "dataPath" to viewName
                )
                FIELD_NAMES.forEachIndexed { index, name ->
                    if (index < fields.size) mapped[name] = fields[index]
                }
                if (fields.size > FIELD_NAMES.size) {
                    mapped["extraFields"] = fields.drop(FIELD_NAMES.size)
                }

                val summary = FIELD_NAMES.mapNotNull { name ->
                    val value = (mapped[name] as? String)?.trim()
                    if (value.isNullOrEmpty()) null else name to value
                }
                return SniffOutcome(
                    ok = true,
                    formatName = "HTTP Custom (.hc)",
                    fileName = fileName,
                    sizeBytes = bytes.size,
                    keyInfo = "Kunci AES: $key",
                    summary = summary,
                    prettyJson = gson.toJson(mapped)
                )
            }
        }
        throw DecryptionException(
            "Semua kunci HTTP Custom (${DEFAULT_KEYS.size}) sudah dicoba pada semua bentuk " +
                "data file (obfuscated, base64, mentah, hasil perbaikan encoding) dan tidak ada " +
                "yang cocok. Kemungkinan: file dibuat versi HTTP Custom yang lebih baru dengan " +
                "kunci/algoritma berbeda, diproteksi HWID/password ekstra, atau file rusak saat " +
                "dikirim (misalnya dikirim sebagai teks, bukan sebagai file). Coba kirim ulang " +
                "file .hc aslinya sebagai attachment, bukan teks."
        )
    }

    /**
     * Reference-exact deobfuscation: decode UTF-8, XOR every CODE POINT with
     * the rotating CJK char, and refuse the whole path when any result leaves
     * one byte (Python bytes() would raise, decrypt.py falls back to raw).
     */
    internal fun strictDeobfuscate(contents: ByteArray): ByteArray? {
        val text = Crypto.utf8OrNull(contents) ?: return null
        if (text.isEmpty()) return null
        val out = java.io.ByteArrayOutputStream()
        var index = 0
        val iterator = text.codePoints().iterator()
        while (iterator.hasNext()) {
            val code = iterator.nextInt()
            val value = code xor XOR_CHARS[index % XOR_CHARS.size].code
            if (value > 0xFF) return null
            out.write(value)
            index++
        }
        return try {
            java.util.Base64.getDecoder().decode(out.toByteArray())
        } catch (_: Exception) {
            null
        }
    }

    /** Lenient variant: mask the XOR to 8 bits per UTF-16 unit and use a MIME decoder. */
    internal fun lenientDeobfuscate(contents: ByteArray): ByteArray? {
        val decodedText = Crypto.utf8OrNull(contents) ?: return null
        if (decodedText.isEmpty()) return null
        return try {
            val lowBytes = ByteArray(decodedText.length) { index ->
                (decodedText[index].code xor XOR_CHARS[index % XOR_CHARS.size].code).toByte()
            }
            java.util.Base64.getMimeDecoder().decode(lowBytes)
        } catch (_: Exception) {
            null
        }
    }

    private fun decodePlaintext(plain: ByteArray): String? {
        val end = plain.indexOfLast { it != 0.toByte() }.let { if (it < 0) 0 else it + 1 }
        return try {
            val result = plain.copyOfRange(0, end).toString(Charsets.UTF_8)
            if ('\uFFFD' in result) null else result
        } catch (_: Exception) {
            null
        }
    }
}
