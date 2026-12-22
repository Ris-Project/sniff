package com.risproject.sniff.sniff

import com.google.gson.GsonBuilder
import com.google.gson.JsonElement
import com.google.gson.JsonParser

/**
 * Dark Tunnel (.dark) sniffer.
 *
 * Format: darktunnel://<base64-url-json> (or plain base64) whose JSON holds
 * `encryptedLockedConfig`. That value is AES-CFB encrypted with a static app
 * key + IV; the decrypted bytes are MessagePack. Nested values whose key
 * starts with "Encrypted" are themselves AES-CFB blobs with a second key.
 */
class DarkTunnelSniffer {

    companion object {
        internal val KEY_256 = "\$B&E)H@McQfThWmZq4t7w!z%C*F-JaNd".toByteArray()
        internal val KEY_192 = "F)J@NcRfUjXn2r4u7x!A%D*G".toByteArray()
        internal val IV = "232e39185523184a5723586242200e05"
            .chunked(2).map { it.toInt(16).toByte() }.toByteArray()

        /** Tries CFB8 first (PyCryptodome default), then CFB128 (Go default). */
        internal fun decryptCfbBothModes(data: ByteArray, key: ByteArray, iv: ByteArray): ByteArray {
            try {
                return Crypto.aesCfbDecrypt(key, iv, data)
            } catch (_: Exception) {
                // fall through
            }
            return Crypto.aesCfb128Decrypt(key, iv, data)
        }

        private val pretty = GsonBuilder().setPrettyPrinting().disableHtmlEscaping().create()
    }

    fun sniff(bytes: ByteArray, fileName: String): SniffOutcome {
        try {
            var raw = bytes.toString(Charsets.UTF_8).trim().removePrefix("\uFEFF")
            if (raw.startsWith("darktunnel://", ignoreCase = true)) raw = raw.substringAfter("://")
            val outerText = Crypto.decodeBase64Flexible(raw).toString(Charsets.UTF_8)
            val outer = JsonParser.parseString(outerText).asJsonObject
            val locked = outer.get("encryptedLockedConfig")?.takeIf { it.isJsonPrimitive }?.asString
                ?: throw DecryptionException("File Dark Tunnel tidak punya field encryptedLockedConfig")

            val lockedBytes = Crypto.decodeBase64Flexible(locked)
            // CFB8 matches the PyCryptodome-based tools; CFB128 matches the Go
            // implementations. The one whose output is valid MessagePack wins.
            var unpacked: Any? = null
            for (mode in listOf("cfb8", "cfb128")) {
                val decrypted = try {
                    if (mode == "cfb8") {
                        Crypto.aesCfbDecrypt(KEY_256, IV, lockedBytes)
                    } else {
                        Crypto.aesCfb128Decrypt(KEY_256, IV, lockedBytes)
                    }
                } catch (_: Exception) {
                    continue
                }
                try {
                    unpacked = MessagePackCodec.unpack(decrypted)
                    break
                } catch (_: Exception) {
                    // wrong feedback size; try the next mode
                }
            }
            if (unpacked == null) {
                throw DecryptionException(
                    "Payload Dark Tunnel tidak valid setelah dekripsi (CFB8/CFB128)."
                )
            }
            val mutable = decryptEncryptedFields(unpacked)

            val output = linkedMapOf<String, Any?>()
            outer.entrySet().forEach { (key, value) ->
                if (!key.equals("encryptedLockedConfig", true)) output[key] = JsonUtils.gsonValue(value)
            }
            output["config"] = JsonUtils.normalize(mutable)
            val json = pretty.toJson(output)

            return SniffOutcome(
                ok = true,
                formatName = "Dark Tunnel (.dark)",
                fileName = fileName,
                sizeBytes = bytes.size,
                keyInfo = "AES-CFB 256 + 192 (kunci statis app) + MessagePack",
                summary = SniffEngine.interestingRows(json),
                prettyJson = json
            )
        } catch (e: DecryptionException) {
            throw e
        } catch (e: Exception) {
            throw DecryptionException("Gagal membuka konfigurasi Dark Tunnel: ${e.message}", e)
        }
    }

    private fun decryptEncryptedFields(value: Any?): Any? = when (value) {
        is Map<*, *> -> value.entries.associate { (rawKey, rawValue) ->
            val key = rawKey.toString()
            val decrypted = if (key.startsWith("Encrypted") && rawValue is ByteArray) {
                try {
                    val plain = decryptCfbBothModes(rawValue, KEY_192, IV)
                    // The decrypted blob is usually another MessagePack
                    // document — unpack it; if not, keep the raw bytes.
                    try {
                        MessagePackCodec.unpack(plain)
                    } catch (_: Exception) {
                        plain
                    }
                } catch (_: Exception) {
                    rawValue
                }
            } else rawValue
            key to decryptEncryptedFields(decrypted)
        }
        is List<*> -> value.map { decryptEncryptedFields(it) }
        else -> value
    }
}

internal object MessagePackCodec {
    fun unpack(bytes: ByteArray): Any? {
        try {
            org.msgpack.core.MessagePack.newDefaultUnpacker(bytes).use { unpacker ->
                val value = unpacker.unpackValue()
                return toKotlin(value)
            }
        } catch (e: Exception) {
            throw DecryptionException("Payload terdekripsi bukan MessagePack yang valid", e)
        }
    }

    private fun toKotlin(value: org.msgpack.value.Value): Any? = when (value.valueType) {
        org.msgpack.value.ValueType.NIL -> null
        org.msgpack.value.ValueType.BOOLEAN -> value.asBooleanValue().boolean
        org.msgpack.value.ValueType.INTEGER -> {
            val integer = value.asIntegerValue()
            if (integer.isInLongRange) integer.toLong() else integer.toBigInteger()
        }
        org.msgpack.value.ValueType.FLOAT -> value.asFloatValue().toDouble()
        org.msgpack.value.ValueType.STRING -> value.asStringValue().asString()
        org.msgpack.value.ValueType.BINARY -> value.asBinaryValue().asByteArray()
        org.msgpack.value.ValueType.ARRAY -> value.asArrayValue().list().map { toKotlin(it) }
        org.msgpack.value.ValueType.MAP -> value.asMapValue().map().entries.associate { (key, child) ->
            val normalizedKey = when (val parsed = toKotlin(key)) {
                is ByteArray -> parsed.toString(Charsets.UTF_8)
                else -> parsed.toString()
            }
            normalizedKey to toKotlin(child)
        }
        org.msgpack.value.ValueType.EXTENSION -> value.asExtensionValue().data
        else -> null
    }
}

internal object JsonUtils {
    private val pretty = GsonBuilder().setPrettyPrinting().disableHtmlEscaping().create()

    /** Converts a parsed Gson element into plain Kotlin structures for pretty printing. */
    fun gsonValue(element: JsonElement): Any? = when {
        element.isJsonNull -> null
        element.isJsonObject -> element.asJsonObject.entrySet().associate { (key, child) ->
            key to gsonValue(child)
        }
        element.isJsonArray -> element.asJsonArray.map { gsonValue(it) }
        else -> {
            val primitive = element.asJsonPrimitive
            when {
                primitive.isBoolean -> primitive.asBoolean
                primitive.isNumber -> primitive.asNumber
                else -> primitive.asString
            }
        }
    }

    fun normalize(value: Any?): Any? = when (value) {
        null -> null
        is String -> parseJsonString(value)
        is ByteArray -> normalizeBytes(value)
        is Map<*, *> -> value.entries.associate { (key, child) -> key.toString() to normalize(child) }
        is Iterable<*> -> value.map { normalize(it) }
        is Array<*> -> value.map { normalize(it) }
        else -> value.toString()
    }

    private fun normalizeBytes(bytes: ByteArray): Any {
        if (Crypto.isMostlyPrintableUtf8(bytes)) {
            return parseJsonString(bytes.toString(Charsets.UTF_8))
        }
        return mapOf(
            "encoding" to "base64",
            "data" to java.util.Base64.getEncoder().encodeToString(bytes)
        )
    }

    private fun parseJsonString(value: String): Any {
        val trimmed = value.trim()
        if (!((trimmed.startsWith('{') && trimmed.endsWith('}')) ||
                    (trimmed.startsWith('[') && trimmed.endsWith(']')))
        ) return value
        return try {
            val element = JsonParser.parseString(trimmed)
            pretty.fromJson(element, Any::class.java) ?: value
        } catch (_: Exception) {
            value
        }
    }
}
