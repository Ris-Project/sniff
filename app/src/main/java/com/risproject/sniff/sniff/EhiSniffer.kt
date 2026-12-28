package com.risproject.sniff.sniff

import com.google.gson.GsonBuilder
import com.google.gson.JsonElement
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import com.google.gson.JsonPrimitive
import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.modes.ChaCha20Poly1305
import org.bouncycastle.crypto.params.AEADParameters
import org.bouncycastle.crypto.params.Argon2Parameters
import org.bouncycastle.crypto.params.KeyParameter
import java.util.Base64

/**
 * HTTP Injector (.ehi) sniffer.
 *
 * Container layout (Java DataOutputStream): UTF string, 8 skipped bytes,
 * UTF string, 8 skipped bytes, big-endian payload length, 8 skipped bytes,
 * then the encrypted payload.
 *
 * The payload is AES-256-CBC with a static key and one of six static IVs
 * (three "side" / bypass IVs first, then three standard IVs). Inside:
 * base64(iv2) : <garbage> : base64(l2blob) where l2blob is AES-128-CBC, then
 * XXTEA with the master key "null=V5kU5+FFrY\0". The resulting JSON either
 * IS the config (bypass path) or carries configData + salt + metadata for a
 * second layer: custom-base64 -> reverse -> hex -> Argon2id(master key
 * fields, salt) -> XChaCha20-Poly1305.
 */
class EhiSniffer {

    companion object {
        internal val L1_KEY = byteArrayOf(
            0x7e, 0x12, 0x10, -0x09, -0x56, -0x47, 0x56, -0x09,
            -0x5a, 0x68, -0x43, -0x5a, -0x1b, 0x7f, -0x13, -0x25,
            0x7f, -0x7c, -0x53, -0x7c, 0x0a, -0x11, -0x73, 0x27,
            -0x4f, -0x47, 0x69, -0x6b, -0x65, -0x1d, -0x55, 0x6c
        )
        internal val L2_KEY_STATIC = byteArrayOf(
            -0x4e, -0x44, 0x61, 0x7c, 0x32, -0x28, -0x47, -0x15,
            0x19, 0x43, -0x5b, 0x01, -0x58, 0x05, 0x1e, -0x16
        )
        internal val EOO_MASTER_KEY = "null=V5kU5+FFrY\u0000".toByteArray(Charsets.ISO_8859_1)

        internal val SIDE_IVS = listOf(
            byteArrayOf(
                0x22, 0x1d, 0x57, 0x23, 0x49, 0x55, 0x5f, 0x1d,
                0x11, 0x21, 0x33, 0x23, 0x6b, 0x1f, 0x4a, 0x3f
            ),
            byteArrayOf(
                0x55, 0x43, 0x49, 0x4c, 0x53, 0x44, 0x3e, 0x3f,
                0x4a, 0x6a, 0x45, 0x39, 0x38, 0x4e, 0x77, 0x6a
            ),
            byteArrayOf(
                0x37, 0x4c, 0x25, 0x41, 0x57, 0x5e, 0x4d, 0x53,
                0x1a, 0x3c, 0x32, 0x7b, 0x75, 0x43, 0x1e, 0x5f
            )
        )
        private val STANDARD_IVS = listOf(
            byteArrayOf(
                0x2c, 0x5d, 0x11, 0x47, -0x45, -0x53, 0x42, 0x2b,
                0x3b, 0x33, 0x4d, 0x4d, 0x23, 0x5f, 0x1a, 0x53
            ),
            byteArrayOf(
                0x52, 0x2b, 0x01, 0x43, 0x3a, 0x5e, -0x75, 0x2f,
                -0x39, 0x54, -0x62, 0x1a, -0x2d, 0x68, -0x1b, 0x41
            ),
            byteArrayOf(
                0x33, 0x7a, 0x10, 0x35, -0x56, -0x13, -0x0d, 0x45,
                -0x74, -0x5f, 0x67, -0x17, 0x2d, 0x74, -0x48, 0x39
            )
        )
        private val ALL_IVS = SIDE_IVS + STANDARD_IVS

        private const val CUSTOM_ALPHABET =
            "RkLC2QaVMPYgGJW/A4f7qzDb9e+t6Hr0Zp8OlNyjuxKcTw1o5EIimhBn3UvdSFXs"

        private val MASTER_KEY_FIELDS = listOf(
            Triple("configAesKey", false, null),
            Triple("configIdentifier", false, null),
            Triple("configSalt", false, null),
            Triple("configTimestamp", true, null),
            Triple("configExpiryTimestamp", true, null),
            Triple("lockModes", false, null),
            Triple("lockModesHash", false, null),
            Triple("configHwid", false, null),
            Triple("configLockMobileOperatorId", false, null)
        )

        private val gson = GsonBuilder().setPrettyPrinting().disableHtmlEscaping().create()
    }

    fun sniff(bytes: ByteArray, fileName: String): SniffOutcome {
        try {
            val json = decryptEhi(bytes)
            return SniffOutcome(
                ok = true,
                formatName = "HTTP Injector (.ehi)",
                fileName = fileName,
                sizeBytes = bytes.size,
                keyInfo = "AES-CBC (kunci statis) + XXTEA + Argon2id + XChaCha20-Poly1305",
                summary = SniffEngine.interestingRows(json),
                prettyJson = json
            )
        } catch (e: DecryptionException) {
            throw e
        } catch (e: Exception) {
            throw DecryptionException("Gagal membuka konfigurasi HTTP Injector: ${e.message}", e)
        }
    }

    // ------------------------------------------------------------------
    // Binary container
    // ------------------------------------------------------------------

    private fun parseEhiBytes(fileBytes: ByteArray): ByteArray? {
        var pos = 0

        fun readUtf(): Boolean {
            if (pos + 2 > fileBytes.size) return false
            val l = ((fileBytes[pos].toInt() and 0xff) shl 8) or
                (fileBytes[pos + 1].toInt() and 0xff)
            pos += 2
            if (pos + l > fileBytes.size) return false
            pos += l
            return true
        }

        fun skip(n: Int): Boolean {
            if (pos + n > fileBytes.size) return false
            pos += n
            return true
        }

        if (!readUtf()) return null
        if (!skip(8)) return null
        if (!readUtf()) return null
        if (!skip(8)) return null
        if (pos + 4 > fileBytes.size) return null
        val pLen = ((fileBytes[pos].toInt() and 0xff) shl 24) or
            ((fileBytes[pos + 1].toInt() and 0xff) shl 16) or
            ((fileBytes[pos + 2].toInt() and 0xff) shl 8) or
            (fileBytes[pos + 3].toInt() and 0xff)
        pos += 4
        if (pLen < 0) return null
        if (!skip(8)) return null
        if (pos + pLen > fileBytes.size) return null
        return fileBytes.copyOfRange(pos, pos + pLen)
    }

    // ------------------------------------------------------------------
    // Custom base64 + XOR layers
    // ------------------------------------------------------------------

    private fun customB64Decode(encoded: String): ByteArray? {
        var clean = encoded.replace("?", "")
        val rem = clean.length % 4
        if (rem != 0) clean += "=".repeat(4 - rem)
        val table = IntArray(256) { -1 }
        CUSTOM_ALPHABET.forEachIndexed { index, c -> table[c.code] = index }
        val padded = clean.dropLastWhile { it == '=' }
        var acc = 0
        var bits = 0
        val out = java.io.ByteArrayOutputStream()
        for (c in padded) {
            if (c.code > 255) return null
            val value = table[c.code]
            if (value < 0) return null
            acc = (acc shl 6) or value
            bits += 6
            if (bits >= 8) {
                bits -= 8
                out.write((acc ushr bits) and 0xff)
            }
        }
        return out.toByteArray()
    }

    private fun reverseBytesToString(s: String): String {
        val bytes = s.toByteArray(Charsets.UTF_8)
        val reversed = ByteArray(bytes.size) { i -> bytes[bytes.size - 1 - i] }
        return String(reversed, Charsets.ISO_8859_1)
    }

    private fun decryptXorLayer(ciphertextStr: String, key: String): String? {
        if (ciphertextStr.trim().isEmpty()) return ciphertextStr
        val reversed = reverseBytesToString(ciphertextStr)
        val hexBytesRaw = customB64Decode(reversed) ?: return null
        var hexStr = String(hexBytesRaw, Charsets.ISO_8859_1)
        if (hexStr.length % 2 != 0) hexStr = "0$hexStr"
        val rawBytes = try {
            Crypto.hexDecode(hexStr)
        } catch (_: Exception) {
            return null
        }
        val keyBytes = key.toByteArray(Charsets.ISO_8859_1)
        if (keyBytes.isEmpty()) return null
        val decrypted = java.io.ByteArrayOutputStream()
        for ((i, b) in rawBytes.withIndex()) {
            val xored = (b.toInt() xor keyBytes[i % keyBytes.size].toInt()) and 0xff
            if (xored != 0) decrypted.write(xored)
        }
        val plaintext = String(decrypted.toByteArray(), Charsets.ISO_8859_1)
        if (plaintext.isNotEmpty()) {
            var badChars = 0
            for (c in plaintext) {
                if (c.code < 32 && c.code != 9 && c.code != 10 && c.code != 13) badChars++
            }
            if (badChars.toDouble() / plaintext.length.toDouble() > 0.5) return null
        }
        return plaintext
    }

    private fun decodeConfigMessage(ciphertextStr: String): String {
        if (ciphertextStr.trim().isEmpty()) return ciphertextStr
        var padded = ciphertextStr
        val rem = padded.length % 4
        if (rem != 0) padded += "=".repeat(4 - rem)
        val rawBytes = try {
            Base64.getDecoder().decode(padded)
        } catch (_: Exception) {
            return ciphertextStr
        }
        val text = String(rawBytes, Charsets.UTF_8)
        val keyChars = charArrayOf('E', 'H', 'I', 'M', 'S', 'G')
        val out = CharArray(text.length) { i ->
            (text[i].code xor keyChars[i % keyChars.size].code).toChar()
        }
        return String(out)
    }

    // ------------------------------------------------------------------
    // XXTEA (port of the reference implementation)
    // ------------------------------------------------------------------

    private fun le32(b: ByteArray, off: Int): Int =
        (b[off].toInt() and 0xff) or
            ((b[off + 1].toInt() and 0xff) shl 8) or
            ((b[off + 2].toInt() and 0xff) shl 16) or
            ((b[off + 3].toInt() and 0xff) shl 24)

    private fun putLe32(out: ByteArray, off: Int, v: Int) {
        out[off] = (v and 0xff).toByte()
        out[off + 1] = ((v ushr 8) and 0xff).toByte()
        out[off + 2] = ((v ushr 16) and 0xff).toByte()
        out[off + 3] = ((v ushr 24) and 0xff).toByte()
    }

    internal fun xxteaDecrypt(data: ByteArray, key: ByteArray): ByteArray {
        if (data.isEmpty()) return ByteArray(0)
        var d = data
        val rem = d.size % 4
        if (rem != 0) {
            val padded = ByteArray(d.size + (4 - rem))
            System.arraycopy(d, 0, padded, 0, d.size)
            d = padded
        }
        val paddedKey = ByteArray(16)
        System.arraycopy(key, 0, paddedKey, 0, minOf(16, key.size))
        val k = IntArray(4) { i -> le32(paddedKey, i * 4) }
        val n = d.size / 4
        if (n == 0) return ByteArray(0)
        val v = IntArray(n) { i -> le32(d, i * 4) }

        val delta = 0x9e3779b9.toInt()
        val rounds = 6 + 52 / n
        var sum = rounds * delta
        var y = v[0]
        while (sum != 0) {
            val e = (sum ushr 2) and 3
            for (p in n - 1 downTo 1) {
                val z = v[p - 1]
                val mx = (((z ushr 5) xor (y shl 2)) + ((y ushr 3) xor (z shl 4))) xor
                    ((sum xor y) + (k[(p and 3) xor e] xor z))
                v[p] = v[p] - mx
                y = v[p]
            }
            val z = v[n - 1]
            val mx = (((z ushr 5) xor (y shl 2)) + ((y ushr 3) xor (z shl 4))) xor
                ((sum xor y) + (k[e] xor z))
            v[0] = v[0] - mx
            y = v[0]
            sum -= delta
        }
        val decrypted = ByteArray(n * 4)
        for (i in 0 until n) putLe32(decrypted, i * 4, v[i])
        val length = v[n - 1]
        return if (length > 0 && length <= n * 4) {
            decrypted.copyOfRange(0, length)
        } else {
            decrypted.dropLastWhile { it == 0.toByte() }.toByteArray()
        }
    }

    // ------------------------------------------------------------------
    // Master key + second layer
    // ------------------------------------------------------------------

    private fun pyStr(value: JsonElement?): String {
        if (value == null || value.isJsonNull) return "None"
        if (!value.isJsonPrimitive) return value.toString()
        val primitive = value.asJsonPrimitive
        return when {
            primitive.isString -> primitive.asString
            primitive.isBoolean -> if (primitive.asBoolean) "True" else "False"
            else -> {
                val d = primitive.asDouble
                if (d == kotlin.math.floor(d) && !d.isInfinite() && kotlin.math.abs(d) < 9.0e15) {
                    d.toLong().toString()
                } else {
                    d.toString()
                }
            }
        }
    }

    private fun pyTruthy(value: JsonElement?): Boolean {
        if (value == null || value.isJsonNull) return false
        if (!value.isJsonPrimitive) return true
        val primitive = value.asJsonPrimitive
        return when {
            primitive.isString -> primitive.asString.isNotEmpty()
            primitive.isBoolean -> primitive.asBoolean
            else -> primitive.asDouble != 0.0
        }
    }

    /**
     * Master key over ALL metadata fields, always present: missing timestamps
     * count as 0, every other missing field as the empty string, and existing
     * values are Python-str()-styled (True/False) — this matches the verified
     * reference exactly, which uses every field even when empty.
     */
    private fun generateMasterKey(config: JsonObject): ByteArray {
        val sb = StringBuilder()
        for ((key, _, _) in MASTER_KEY_FIELDS) {
            val value = config.get(key)
            val isTimestamp = key == "configTimestamp" || key == "configExpiryTimestamp"
            sb.append(
                pyStr(
                    when {
                        value == null || value.isJsonNull -> if (isTimestamp) JsonPrimitive(0) else JsonPrimitive("")
                        else -> value
                    }
                )
            )
        }
        return Crypto.sha256(sb.toString().toByteArray(Charsets.UTF_8))
    }

    private fun argon2idKey(
        secret: ByteArray,
        salt: ByteArray,
        timeCost: Int,
        memoryCostKiB: Int,
        parallelism: Int,
        hashLen: Int
    ): ByteArray {
        val params = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
            .withVersion(Argon2Parameters.ARGON2_VERSION_13)
            .withIterations(timeCost)
            .withMemoryAsKB(memoryCostKiB)
            .withParallelism(parallelism)
            .withSalt(salt)
            .build()
        val generator = Argon2BytesGenerator()
        generator.init(params)
        val out = ByteArray(hashLen)
        generator.generateBytes(secret, out)
        return out
    }

    private fun xChaCha20Poly1305Open(
        key: ByteArray,
        nonce24: ByteArray,
        aad: ByteArray,
        ciphertextWithTag: ByteArray
    ): ByteArray {
        val subkey = ChaCha.hChaCha20(key, nonce24.copyOfRange(0, 16))
        val nonce12 = ByteArray(12)
        System.arraycopy(nonce24, 16, nonce12, 4, 8)
        val aead = ChaCha20Poly1305()
        aead.init(false, AEADParameters(KeyParameter(subkey), 128, nonce12, aad))
        val out = ByteArray(aead.getOutputSize(ciphertextWithTag.size))
        var off = aead.processBytes(ciphertextWithTag, 0, ciphertextWithTag.size, out, 0)
        off += aead.doFinal(out, off)
        return out.copyOfRange(0, off)
    }

    // ------------------------------------------------------------------
    // Field cleanup
    // ------------------------------------------------------------------

    private fun tryNestedJsonParse(rawStr: String): JsonElement? {
        val startIdx = rawStr.indexOf('{')
        val endIdx = rawStr.lastIndexOf('}')
        if (startIdx == -1 || endIdx == -1 || endIdx <= startIdx) return null
        val parsed = try {
            JsonParser.parseString(rawStr.substring(startIdx, endIdx + 1))
        } catch (_: Exception) {
            return null
        }
        if (parsed.isJsonPrimitive && parsed.asJsonPrimitive.isString) {
            return try {
                JsonParser.parseString(parsed.asJsonPrimitive.asString)
            } catch (_: Exception) {
                parsed
            }
        }
        return parsed
    }

    private fun cleanInnerFields(config: JsonObject, saltKey: String): JsonObject {
        val cleaned = JsonObject()
        for ((key, value) in config.entrySet()) {
            val valStr = if (value.isJsonPrimitive && value.asJsonPrimitive.isString) {
                value.asJsonPrimitive.asString
            } else null
            if (valStr == null || valStr.trim().isEmpty()) {
                cleaned.add(key, value)
                continue
            }
            val decrypted = if (key == "configMessage") {
                decodeConfigMessage(valStr)
            } else {
                try {
                    decryptXorLayer(valStr, saltKey)
                } catch (_: Exception) {
                    null
                }
            }
            if (!decrypted.isNullOrEmpty()) {
                cleaned.add(key, JsonPrimitive(decrypted))
            } else if (key == "overwriteServerData") {
                cleaned.add(key, value)
            }
        }
        return cleaned
    }

    // ------------------------------------------------------------------
    // Main entry
    // ------------------------------------------------------------------

    private fun decryptEhi(fileBytes: ByteArray): String {
        val payload = parseEhiBytes(fileBytes)
        if (payload == null || payload.isEmpty()) {
            throw DecryptionException("Gagal memparsing struktur file EHI")
        }

        var config: JsonObject? = null
        var isBypass = false

        for ((idx, iv) in ALL_IVS.withIndex()) {
            val l1Dec = try {
                Crypto.aesCbcDecrypt(L1_KEY, iv, payload)
            } catch (_: Exception) {
                continue
            }
            val parts = String(l1Dec, Charsets.ISO_8859_1).split(":")
            if (parts.size < 3) continue

            val iv2 = try {
                Base64.getDecoder().decode(parts[0])
            } catch (_: Exception) {
                continue
            }
            val garbageRaw = try {
                Base64.getDecoder().decode(parts[2])
            } catch (_: Exception) {
                continue
            }
            val garbage = try {
                Crypto.aesCbcDecrypt(L2_KEY_STATIC, iv2, garbageRaw)
            } catch (_: Exception) {
                continue
            }
            val finalRaw = xxteaDecrypt(garbage, EOO_MASTER_KEY)
            val startIdx = finalRaw.indexOf('{'.code.toByte())
            if (startIdx < 0) continue
            val parsed = try {
                JsonParser.parseString(String(finalRaw, startIdx, finalRaw.size - startIdx, Charsets.UTF_8))
            } catch (_: Exception) {
                continue
            }
            if (parsed.isJsonObject) {
                config = parsed.asJsonObject
                isBypass = idx < SIDE_IVS.size
                break
            }
        }

        if (config == null) {
            throw DecryptionException(
                "Dekripsi layer pertama EHI gagal (signature IV tidak dikenal)."
            )
        }

        val configSalt = config.stringField("configSalt") ?: ""
        val targetSalt = configSalt.ifEmpty { "EVZJNI" }

        val parsedFinal: JsonObject = if (isBypass) {
            config
        } else {
            val targetData = config.stringField("configData")
                ?: throw DecryptionException("File EHI tidak punya configData")
            val aaaResult = decryptXorLayer(targetData, targetSalt)
                ?: throw DecryptionException("Dekripsi xor layer configData gagal")

            val rawPayload = try {
                Base64.getDecoder().decode(aaaResult)
            } catch (_: Exception) {
                throw DecryptionException("Payload kedua EHI bukan base64 yang valid")
            }
            if (rawPayload.size <= 50) {
                throw DecryptionException("Payload kedua EHI terlalu pendek")
            }

            val timeCost = (rawPayload[1].toInt() and 0xff) or
                ((rawPayload[2].toInt() and 0xff) shl 8) or
                ((rawPayload[3].toInt() and 0xff) shl 16) or
                ((rawPayload[4].toInt() and 0xff) shl 24)
            val memoryCost = (rawPayload[5].toInt() and 0xff) or
                ((rawPayload[6].toInt() and 0xff) shl 8) or
                ((rawPayload[7].toInt() and 0xff) shl 16) or
                ((rawPayload[8].toInt() and 0xff) shl 24)
            val parallelism = rawPayload[9].toInt() and 0xff

            val salt = rawPayload.copyOfRange(0x0a, 0x1a)
            val nonce = rawPayload.copyOfRange(0x1a, 0x32)
            val aad = rawPayload.copyOfRange(0, 0x1a)

            val masterKey = generateMasterKey(config)
            val argonKey = argon2idKey(masterKey, salt, timeCost, memoryCost, parallelism, 32)

            val decryptedJsonBytes = try {
                xChaCha20Poly1305Open(
                    argonKey,
                    nonce,
                    aad,
                    rawPayload.copyOfRange(0x32, rawPayload.size)
                )
            } catch (_: Exception) {
                throw DecryptionException(
                    "Dekripsi XChaCha20-Poly1305 gagal (metadata master key tidak cocok)."
                )
            }
            try {
                JsonParser.parseString(String(decryptedJsonBytes, Charsets.UTF_8)).asJsonObject
            } catch (_: Exception) {
                throw DecryptionException("Hasil dekripsi EHI bukan JSON yang valid")
            }
        }

        val cleanedFinalJson = cleanInnerFields(parsedFinal, targetSalt)

        for (jsonField in listOf("v2rRawJson", "overwriteServerData")) {
            val raw = cleanedFinalJson.get(jsonField)
            if (raw != null && raw.isJsonPrimitive && raw.asJsonPrimitive.isString) {
                val parsedObj = tryNestedJsonParse(raw.asJsonPrimitive.asString)
                if (parsedObj != null) cleanedFinalJson.add(jsonField, parsedObj)
            }
        }

        return gson.toJson(cleanedFinalJson)
    }

    private fun JsonObject.stringField(key: String): String? {
        val value = get(key) ?: return null
        if (value.isJsonPrimitive && value.asJsonPrimitive.isString) return value.asJsonPrimitive.asString
        return null
    }
}
