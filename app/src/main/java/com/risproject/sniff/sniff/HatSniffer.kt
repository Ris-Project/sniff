package com.risproject.sniff.sniff

import com.google.gson.GsonBuilder
import com.google.gson.JsonParser
import java.util.Base64

/**
 * HA Tunnel Plus (.hat) sniffer.
 *
 * The export is plain base64 of AES-128-ECB blocks whose key is
 * SHA-1("8515D40BD04D8C97")[0..16]. The plaintext is JSON; padding is
 * stripped with a soft trim because some exports pad with spaces.
 */
class HatSniffer {

    companion object {
        private const val HAT_IMPORT_KEY = "8515D40BD04D8C97"

        /** Direct AES-128 key shipped inside newer HA Tunnel builds. */
        private val HAT_AES_KEY: ByteArray = java.util.Base64.getDecoder()
            .decode("zbNkuNCGSLivpEuep3BcNA==")

        /** XOR password applied to base64 profilev5 fields. */
        private const val V5_XOR_PASSWORD = "**rVg7EkL~c2`D[aNn"
        private val V5_FIELDS = listOf(
            "connection_mode", "custom_payload", "custom_host", "custom_sni"
        )

        private val gson = GsonBuilder().setPrettyPrinting().disableHtmlEscaping().create()
    }

    fun sniff(bytes: ByteArray, fileName: String): SniffOutcome {
        val text = bytes.toString(Charsets.UTF_8).trim()
        val ciphertext = try {
            Base64.getMimeDecoder().decode(text)
        } catch (e: IllegalArgumentException) {
            throw DecryptionException("Isi file HA Tunnel bukan base64 yang valid", e)
        }
        if (ciphertext.isEmpty() || ciphertext.size % 16 != 0) {
            throw DecryptionException("Panjang payload HA Tunnel tidak kelipatan 16 byte")
        }

        var plain: ByteArray? = null
        var usedKey = ""
        // 1. Newer builds: direct AES key.
        try {
            val candidate = Crypto.aesEcbDecryptNoPad(HAT_AES_KEY, ciphertext)
            val unpadded = Crypto.stripPkcs7Soft(candidate)
            val result = String(unpadded, Charsets.UTF_8)
            if (result.isNotEmpty() && '\uFFFD' !in result) {
                plain = unpadded
                usedKey = "AES-128-ECB (kunci langsung app)"
            }
        } catch (_: Exception) {
        }
        // 2. Classic builds: SHA-1(import key)[0..16].
        if (plain == null) {
            val keyDigest = Crypto.sha1(HAT_IMPORT_KEY.toByteArray(Charsets.ISO_8859_1))
            try {
                val candidate = Crypto.aesEcbDecryptNoPad(keyDigest.copyOfRange(0, 16), ciphertext)
                val unpadded = Crypto.stripPkcs7Soft(candidate)
                val result = String(unpadded, Charsets.UTF_8)
                if (result.isNotEmpty() && '\uFFFD' !in result) {
                    plain = unpadded
                    usedKey = "AES-128-ECB (kunci turunan SHA-1, statis app)"
                }
            } catch (_: Exception) {
            }
        }
        val unpadded = plain ?: throw DecryptionException(
            "Dekripsi HA Tunnel gagal — kedua kunci (langsung + turunan SHA-1) tidak cocok " +
                "atau file korup."
        )
        val result = String(unpadded, Charsets.UTF_8)

        // profilev5 inner fields are XOR-obfuscated base64 — decode them.
        val pretty = try {
            val element = JsonParser.parseString(result)
            decodeProfileV5(element)
            gson.toJson(element)
        } catch (_: Exception) {
            gson.toJson(linkedMapOf("format" to "HA Tunnel Plus", "content" to result))
        }

        return SniffOutcome(
            ok = true,
            formatName = "HA Tunnel Plus (.hat)",
            fileName = fileName,
            sizeBytes = bytes.size,
            keyInfo = usedKey,
            summary = SniffEngine.interestingRows(pretty),
            prettyJson = pretty
        )
    }

    /** profilev5: connection_mode/custom_payload/custom_host/custom_sni XOR+base64. */
    private fun decodeProfileV5(element: com.google.gson.JsonElement) {
        if (!element.isJsonObject) return
        val obj = element.asJsonObject
        val v5 = obj.get("profilev5")?.takeIf { it.isJsonObject }?.asJsonObject ?: return
        for (key in V5_FIELDS) {
            val value = v5.get(key)?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isString }
                ?.asString ?: continue
            if (value.isEmpty()) continue
            try {
                val raw = Base64.getDecoder().decode(value + "=".repeat((4 - value.length % 4) % 4))
                val decoded = ByteArray(raw.size) { i ->
                    (raw[i].toInt() xor V5_XOR_PASSWORD[i % V5_XOR_PASSWORD.length].code).toByte()
                }
                val text = String(decoded, Charsets.UTF_8)
                if (text.isNotEmpty() && '\uFFFD' !in text) {
                    v5.addProperty(key, text)
                }
            } catch (_: Exception) {
            }
        }
    }
}
