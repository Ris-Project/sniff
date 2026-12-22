package com.risproject.sniff.sniff

import com.google.gson.GsonBuilder
import com.google.gson.JsonElement
import com.google.gson.JsonParser

/**
 * Dark Tunnel (.dark) sniffer — complete unpack, matching the reference
 * decryptor (YumeeKunn/darktunnel-decrypt) exactly:
 *
 * 1. File text: `darktunnel://<base64url JSON>` (or plain base64 / inline JSON).
 * 2. JSON.encryptedLockedConfig (base64url)
 *      -> AES-CFB (256-bit app key, static IV) -> msgpack
 *         {LockedAppConfig, EncryptedLockedConfig}
 * 3. EncryptedLockedConfig (bytes)
 *      -> AES-CFB (192-bit app key, static IV) -> msgpack
 *         {InjectConfig, SshConfig, V2RayConfig}
 * 4. every "Encrypted*" byte field inside those sections
 *      -> AES-CFB 192-bit with the IV RESET per field -> PLAIN TEXT
 *        (Payload, Host, Port, User, Password, UUID, ...). Some variants pack
 *        a nested msgpack blob instead of text — both are handled, and text
 *        is checked FIRST so payloads are never corrupted into integers.
 *
 * CFB128 (full-segment, Go/PyCryptodome reference) is tried before CFB8 so
 * both the current app and older PyCryptodome-based exports open.
 */
class DarkTunnelSniffer {

    companion object {
        internal val KEY_256 = "\$B&E)H@McQfThWmZq4t7w!z%C*F-JaNd".toByteArray()
        internal val KEY_192 = "F)J@NcRfUjXn2r4u7x!A%D*G".toByteArray()
        internal val IV = "232e39185523184a5723586242200e05"
            .chunked(2).map { it.toInt(16).toByte() }.toByteArray()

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
            val unpacked = unpackCfb(lockedBytes, KEY_256)
                ?: throw DecryptionException(
                    "Payload Dark Tunnel tidak valid setelah dekripsi (CFB128/CFB8)."
                )
            val mutable = decryptEncryptedFields(unpacked)

            // Channel-style output: keep the original nested structure with the
            // decrypted locked config inline under "encryptedLockedConfig" and
            // preserve the app's own Encrypted* field names.
            val output = linkedMapOf<String, Any?>()
            outer.entrySet().forEach { (key, value) ->
                if (!key.equals("encryptedLockedConfig", true)) output[key] = JsonUtils.gsonValue(value)
            }
            if (mutable is Map<*, *>) {
                // LockedAppConfig.Password is device-derived binary noise — dropped
                // exactly like the reference result files.
                val cleaned = mutable.entries.associate { (key, value) ->
                    if (key == "LockedAppConfig" && value is Map<*, *>) {
                        key to value.entries.filterNot { it.key == "Password" }
                            .associate { (k, v) -> k.toString() to v }
                    } else {
                        key.toString() to value
                    }
                }
                output["encryptedLockedConfig"] = JsonUtils.normalize(cleaned)
            } else {
                output["encryptedLockedConfig"] = JsonUtils.normalize(mutable)
            }
            val json = pretty.toJson(output)

            return SniffOutcome(
                ok = true,
                formatName = "Dark Tunnel (.dark)",
                fileName = fileName,
                sizeBytes = bytes.size,
                keyInfo = "AES-CFB 256 + 192 (kunci statis app) + MessagePack — semua section terbuka",
                summary = DarkSummary.build(json),
                prettyJson = json
            )
        } catch (e: DecryptionException) {
            throw e
        } catch (e: Exception) {
            throw DecryptionException("Gagal membuka konfigurasi Dark Tunnel: ${e.message}", e)
        }
    }

    /** Decrypts with AES-CFB128 then CFB8, returning the first whose output unpacks as msgpack. */
    private fun unpackCfb(data: ByteArray, key: ByteArray): Any? {
        for (plain in cfbCandidates(data, key)) {
            try {
                return MessagePackCodec.unpack(plain)
            } catch (_: Exception) {
                // wrong mode or wrong feedback size; try the next
            }
        }
        return null
    }

    /** Both CFB variants in reference order: CFB128 (full segment) first, then CFB8. */
    internal fun cfbCandidates(data: ByteArray, key: ByteArray): List<ByteArray> {
        val out = mutableListOf<ByteArray>()
        try {
            out.add(Crypto.aesCfb128Decrypt(key, IV, data))
        } catch (_: Exception) {
        }
        try {
            val cfb8 = Crypto.aesCfbDecrypt(key, IV, data)
            if (out.isEmpty() || !out[0].contentEquals(cfb8)) out.add(cfb8)
        } catch (_: Exception) {
        }
        return out
    }

    /**
     * Walks the whole msgpack tree. Every key starting with "Encrypted" whose
     * value is bytes (or a base64 string) is decrypted with the 192-bit key
     * and the IV reset per field — the result is plain text (checked first),
     * possibly a nested msgpack document, else kept as hex. The ORIGINAL key
     * names are preserved (EncryptedHost stays EncryptedHost with the plain
     * value) exactly like the reference result files on the sniff channels.
     *
     * Byte values under normal keys (some app versions pack nested sections
     * as binary instead of maps) are unpacked as msgpack when valid, so no
     * section ever stays locked inside hex.
     */
    private fun decryptEncryptedFields(value: Any?): Any? = when (value) {
        is Map<*, *> -> value.entries.associate { (rawKey, rawValue) ->
            val key = rawKey.toString()
            val encryptedBytes = when (rawValue) {
                is ByteArray -> rawValue
                is String -> try {
                    Crypto.decodeBase64Flexible(rawValue)
                } catch (_: Exception) {
                    null
                }
                else -> null
            }
            val decrypted: Any? = when {
                key.startsWith("Encrypted") && encryptedBytes != null && encryptedBytes.isNotEmpty() ->
                    openEncryptedField(encryptedBytes)
                rawValue is ByteArray && rawValue.isNotEmpty() -> maybeUnpackMsgpack(rawValue)
                else -> rawValue
            }
            key to decryptEncryptedFields(decrypted)
        }
        is List<*> -> value.map { decryptEncryptedFields(it) }
        else -> value
    }

    /** Nested sections packed as binary instead of maps are still opened. */
    private fun maybeUnpackMsgpack(data: ByteArray): Any? = try {
        MessagePackCodec.unpack(data)
    } catch (_: Exception) {
        data
    }

    /** One layer-3 field: text first (never corrupted), then nested msgpack, then hex. */
    private fun openEncryptedField(data: ByteArray): Any? {
        var firstBinary: ByteArray? = null
        for (plain in cfbCandidates(data, KEY_192)) {
            if (plain.isEmpty()) continue
            if (firstBinary == null) firstBinary = plain
            // 1. Plain text is the normal case — checked FIRST.
            if (Crypto.isMostlyPrintableUtf8(plain)) {
                return plain.toString(Charsets.UTF_8).trim('\u0000', ' ', '\r', '\n')
            }
            // 2. Some variants nest another msgpack document.
            try {
                return MessagePackCodec.unpack(plain)
            } catch (_: Exception) {
                // try the next CFB mode
            }
        }
        // 3. Binary result: hex, readable and complete.
        return firstBinary?.let { Crypto.hexEncode(it) } ?: data
    }
}

/** Complete summary builder: every non-empty field, shown with bare key names. */
internal object DarkSummary {
    fun build(json: String, limit: Int = 200): List<Pair<String, String>> {
        val rows = mutableListOf<Pair<String, String>>()
        try {
            flatten(JsonParser.parseString(json), "", rows)
        } catch (_: Exception) {
            return SniffEngine.interestingRows(json)
        }
        return rows.take(limit)
    }

    private fun flatten(element: JsonElement, prefix: String, rows: MutableList<Pair<String, String>>) {
        when {
            element.isJsonObject -> element.asJsonObject.entrySet().forEach { (key, child) ->
                flatten(child, if (prefix.isEmpty()) key else "$prefix.$key", rows)
            }
            element.isJsonArray -> element.asJsonArray.forEachIndexed { index, child ->
                flatten(child, "$prefix[$index]", rows)
            }
            element.isJsonNull -> {}
            else -> {
                val text = element.asJsonPrimitive.asString
                if (text.isNotBlank()) {
                    // Bare field name (Payload, Host, Port, ...) like the
                    // reference output; duplicates get a counter suffix.
                    val bare = prefix.substringAfterLast('.')
                    val unique = if (rows.any { it.first == bare }) "$bare (${rows.count { it.first == bare || it.first.startsWith("$bare (") } + 1})" else bare
                    rows.add(unique to text.take(2000))
                }
            }
        }
    }
}

internal object MessagePackCodec {
    /**
     * Unpacks exactly ONE msgpack document and requires the unpacker to have
     * consumed every byte. Without the full-consumption check, random CFB
     * garbage whose first byte happens to be a valid msgpack marker (a short
     * fixint/fixstr) would "successfully unpack" and steal the win from the
     * correct CFB mode.
     */
    fun unpack(bytes: ByteArray): Any? {
        try {
            org.msgpack.core.MessagePack.newDefaultUnpacker(bytes).use { unpacker ->
                val value = unpacker.unpackValue()
                if (unpacker.hasNext()) {
                    throw DecryptionException("Sisa byte setelah nilai msgpack")
                }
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
        // Binary leftovers (e.g. LockedAppConfig.Password): hex like the
        // reference decryptor prints, never cut off.
        return Crypto.hexEncode(bytes)
    }

    /**
     * Parses a JSON-looking string. Dark Tunnel V2Ray templates contain bare
     * `$VARS` placeholders that break strict JSON — they are quoted before the
     * retry so the config still parses completely.
     */
    private fun parseJsonString(value: String): Any {
        val trimmed = value.trim()
        if (!((trimmed.startsWith('{') && trimmed.endsWith('}')) ||
                    (trimmed.startsWith('[') && trimmed.endsWith(']')))
        ) return value
        return try {
            val element = JsonParser.parseString(trimmed)
            pretty.fromJson(element, Any::class.java) ?: value
        } catch (_: Exception) {
            try {
                val element = JsonParser.parseString(sanitizeTemplateVars(trimmed))
                pretty.fromJson(element, Any::class.java) ?: value
            } catch (_: Exception) {
                value
            }
        }
    }

    private fun sanitizeTemplateVars(text: String): String =
        Regex("(?<=[:\\[,])(\\\$[A-Z_0-9]+)(?=[,\\]}])").replace(text, "\"$1\"")
}
