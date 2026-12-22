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

        val keyDigest = Crypto.sha1(HAT_IMPORT_KEY.toByteArray(Charsets.ISO_8859_1))
        val plain = Crypto.aesEcbDecryptNoPad(keyDigest.copyOfRange(0, 16), ciphertext)
        val unpadded = Crypto.stripPkcs7Soft(plain)
        val result = String(unpadded, Charsets.UTF_8)
        if (result.isEmpty() || '\uFFFD' in result) {
            throw DecryptionException(
                "Dekripsi HA Tunnel gagal — hasil bukan teks valid (kunci tidak cocok atau file korup)."
            )
        }

        val pretty = try {
            gson.toJson(JsonParser.parseString(result))
        } catch (_: Exception) {
            gson.toJson(linkedMapOf("format" to "HA Tunnel Plus", "content" to result))
        }

        return SniffOutcome(
            ok = true,
            formatName = "HA Tunnel Plus (.hat)",
            fileName = fileName,
            sizeBytes = bytes.size,
            keyInfo = "AES-128-ECB (kunci turunan SHA-1, statis app)",
            summary = SniffEngine.interestingRows(pretty),
            prettyJson = pretty
        )
    }
}
