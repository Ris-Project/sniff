package com.risproject.sniff.sniff

import com.google.gson.GsonBuilder

/**
 * HTTP Custom (.hc) sniffer.
 *
 * Format (reverse engineered by the HCTools group, GPL decrypt.py reference):
 * 1. The text file is obfuscated: every UTF-16 char is XOR-ed with a rotating
 *    list of CJK characters; the result is a Base64 blob.
 * 2. The blob is AES-128-ECB encrypted, key = SHA-1(keyString)[0..15].
 * 3. The plaintext is a list of values joined by the literal [splitConfig].
 *
 * Known embedded app keys are tried automatically.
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
        val encrypted = deobfuscateOrRaw(bytes)
        for (key in DEFAULT_KEYS) {
            val plain = try {
                Crypto.aesEcbDecryptNoPad(Crypto.sha116(key), encrypted)
            } catch (_: Exception) {
                continue
            }
            val text = decodePlaintext(plain) ?: continue
            if ("[splitConfig]" !in text) continue

            val fields = text.trimEnd('\u0000').split("[splitConfig]")
            val mapped = linkedMapOf<String, Any?>("format" to "HTTP Custom legacy", "decryptionKey" to key)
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
        throw DecryptionException(
            "Tidak ada kunci HTTP Custom yang cocok. File ini mungkin dibuat dengan " +
                "versi app terbaru yang memakai algoritma/kunci berbeda."
        )
    }

    internal fun deobfuscateOrRaw(contents: ByteArray): ByteArray {
        val decodedText = try {
            contents.toString(Charsets.UTF_8).also {
                if (it.toByteArray(Charsets.UTF_8).size != contents.size) return contents
            }
        } catch (_: Exception) {
            return contents
        }
        if (decodedText.isEmpty()) return contents

        return try {
            val lowBytes = ByteArray(decodedText.length) { index ->
                (decodedText[index].code xor XOR_CHARS[index % XOR_CHARS.size].code).toByte()
            }
            java.util.Base64.getMimeDecoder().decode(lowBytes)
        } catch (_: Exception) {
            contents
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
