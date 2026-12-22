package com.risproject.sniff.sniff

import com.google.gson.GsonBuilder
import com.google.gson.JsonParser

/**
 * NetMod (.nm) sniffer.
 *
 * The container is Base64 (standard or URL-safe) of AES-128-ECB blocks whose
 * raw ASCII app keys are known; plaintext uses PKCS7 padding. The result is
 * usually a JSON document (or nm-*:// link payloads).
 */
class NetModSniffer {

    companion object {
        private val NETMOD_KEYS = listOf(
            "<n3t5yn4^n3tm0d>",
            "_netsyna_netmod_",
            "nicetrybuddygoon"
        )

        private val gson = GsonBuilder().setPrettyPrinting().disableHtmlEscaping().create()
    }

    fun sniff(bytes: ByteArray, fileName: String): SniffOutcome {
        var text = bytes.toString(Charsets.UTF_8).trim()
        if (text.startsWith("nm-", ignoreCase = true) && "://" in text) {
            // Payload links look like nm-xxxx://<base64> — take the part after ://
            text = text.substringAfter("://")
        }

        val ct = try {
            Crypto.decodeBase64Flexible(text)
        } catch (_: Exception) {
            throw DecryptionException("Isi file NetMod bukan base64 yang valid")
        }
        if (ct.isEmpty() || ct.size % 16 != 0) {
            throw DecryptionException("Panjang payload NetMod tidak kelipatan 16 byte")
        }

        for (keyStr in NETMOD_KEYS) {
            val plain = try {
                Crypto.aesEcbDecryptNoPad(keyStr.toByteArray(Charsets.UTF_8), ct)
            } catch (_: Exception) {
                continue
            }
            val unpadded = Crypto.stripPkcs7(plain) ?: continue
            val result = unpadded.toString(Charsets.UTF_8)
            if ('\uFFFD' in result) continue

            val prettyJson = try {
                gson.toJson(JsonParser.parseString(result))
            } catch (_: Exception) {
                gson.toJson(linkedMapOf("format" to "NetMod VPN", "content" to result))
            }
            return SniffOutcome(
                ok = true,
                formatName = "NetMod VPN (.nm)",
                fileName = fileName,
                sizeBytes = bytes.size,
                keyInfo = "AES-128-ECB (kunci: $keyStr)",
                summary = SniffEngine.interestingRows(prettyJson),
                prettyJson = prettyJson
            )
        }
        throw DecryptionException(
            "Tidak ada kunci NetMod yang cocok (padding PKCS7 tidak valid)."
        )
    }
}
