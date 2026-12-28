package com.risproject.sniff.sniff

import java.util.Base64

/**
 * TLS Tunnel (.tls) sniffer.
 *
 * The file is a base64 payload written reversed (and trailed with ":::::").
 * The decoded blob interleaves random garbage, a 36-byte GCM nonce (each
 * half stored reversed) and the ciphertext (halves stored reversed).
 * Encryption is AES-256-GCM with one of five unicode app key literals.
 * The plaintext is a ":"-separated field list; text fields are base64.
 */
class TlsSniffer {

    companion object {
        private const val BLOB_PREFIX = 12
        private const val IV_SIZE = 36
        private const val IV_PART = IV_SIZE / 2
        private const val BLOB_SUFFIX = 84
        private const val BLOB_OVERHEAD = BLOB_PREFIX + IV_SIZE + BLOB_SUFFIX
        private const val MIN_CIPHER = 2 * 16
        private const val TLS_TRAILER = ":::::"
        private const val BASE64_ALPHABET =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

        private val KEY_LITERALS = listOf(
            "0Vtx%\u0431\u043d\u043ea\u06363nh\u01b0nV5\u1ea1\u03c4\u03b7\u03c23",
            "%\u0431\u043d\u043ea\u063623nh\u01b0ng5\u1ea1\u03c4\u03b7\u03c2\u4f1a#",
            "4%\u0431\u043d\u043ea\u063623nh\u01b0ng5B\u1ea1F\u6162\u4f1a#",
            "\u00cbG(FG2e3df|@4%a\u063623\\5FB\u1ea1nHsF#",
            "VxF\u00b03DgKa$\u00a8%\u00b7\u00b0s$5!\u00b2\u00b9\u00ach00k"
        )

        /**
         * Extra AES key profiles (UTF-8 bytes, extracted from the app's
         * Kotlin crypto) — the current TLS Tunnel releases ship these.
         */
        private val HEX_PROFILES = listOf(
            "2474763534327665643235345671c38b72775742627236c2b324254856232433",
            "33cf82ceb7cf84e1baa135566ec6b0686e33d8b661d0bed0bdd0b12578745630",
            "23e4bc9acf82ceb7cf84e1baa135676ec6b0686e3332d8b661d0bed0bdd0b125",
            "23e4bc9ae685a246e1baa14235676ec6b0686e3332d8b661d0bed0bdd0b12534",
            "234673486ee1baa14246355c3332d8b6612534407c666433653247462847c38b",
            "6b303068c2acc2b9c2b221352473c2b0c2b725c2a824614b674433c2b0467856"
        )

        private val PORT_SELECTIONS = listOf("AUTO", "T 80", "T 443", "CUSTOM")

        private val FIELDS = listOf(
            Triple("tag", "Config tag", KIND_RAW),
            Triple("server", "Server index", KIND_RAW),
            Triple("port", "Port", KIND_PORT),
            Triple("sshServer", "Private Server", KIND_BOOL),
            Triple("sshUser", "SSH user", KIND_TEXT),
            Triple("sshPassword", "SSH password", KIND_TEXT),
            Triple("sshHost", "SSH host", KIND_TEXT),
            Triple("portSpec", "Port text", KIND_TEXT),
            Triple("customPort", "Custom port", KIND_TEXT),
            Triple("sshPort", "SSH port", KIND_TEXT),
            Triple("reserved10", "Field 10", KIND_RAW),
            Triple("usePayload", "Use Payload", KIND_BOOL),
            Triple("payload", "Payload", KIND_TEXT),
            Triple("useSni", "Use SNI Host", KIND_BOOL),
            Triple("sniHost", "SNI Host", KIND_TEXT),
            Triple("usePayloadAt", "Use Payload after TLS", KIND_BOOL),
            Triple("payloadAt", "Payload after TLS", KIND_TEXT),
            Triple("useProxy", "Use Proxy", KIND_BOOL),
            Triple("proxyHost", "Proxy Host", KIND_TEXT),
            Triple("proxyPort", "Proxy Port", KIND_TEXT),
            Triple("ipv6", "IPv6", KIND_BOOL),
            Triple("tcpFastOpen", "TCP Fast Open", KIND_BOOL),
            Triple("tlsChannelOff", "Obfuscated TLSCH", KIND_BOOL),
            Triple("tcpProto", "TCP Method", KIND_BOOL),
            Triple("reserved24", "Field 24", KIND_RAW),
            Triple("blockMethod", "Block Method", KIND_BOOL),
            Triple("blockTorrent", "Block Torrent", KIND_BOOL),
            Triple("message", "Message", KIND_TEXT),
            Triple("blockRootDevice", "Block Root and DevMode", KIND_BOOL)
        )

        private const val KIND_RAW = 0
        private const val KIND_TEXT = 1
        private const val KIND_BOOL = 2
        private const val KIND_PORT = 3
    }

    private fun reverse(data: ByteArray): ByteArray =
        ByteArray(data.size) { i -> data[data.size - 1 - i] }

    private fun configKeys(): List<ByteArray> =
        KEY_LITERALS.map { literal -> literal.reversed().toByteArray(Charsets.UTF_8) } +
            HEX_PROFILES.mapNotNull { profile ->
                try {
                    Crypto.hexDecode(profile)
                } catch (_: Exception) {
                    null
                }
            }

    private fun decodePayload(raw: ByteArray): ByteArray {
        val clean = StringBuilder()
        for (b in reverse(raw)) {
            val c = (b.toInt() and 0xff).toChar()
            if (BASE64_ALPHABET.indexOf(c) >= 0) clean.append(c)
        }
        if (clean.isEmpty()) throw DecryptionException("Payload base64 TLS Tunnel tidak ditemukan")
        val text = clean.toString()
        val padded = text + "=".repeat((4 - text.length % 4) % 4)
        return try {
            Base64.getDecoder().decode(padded)
        } catch (e: IllegalArgumentException) {
            throw DecryptionException("Base64 TLS Tunnel tidak valid", e)
        }
    }

    fun sniff(bytes: ByteArray, fileName: String): SniffOutcome {
        val blob = decodePayload(bytes)
        if (blob.size < BLOB_OVERHEAD + MIN_CIPHER) {
            throw DecryptionException(
                "Payload TLS Tunnel terlalu pendek (${blob.size} byte)"
            )
        }

        val half = (blob.size - BLOB_OVERHEAD) / 2
        val iv = reverse(blob.copyOfRange(half + BLOB_PREFIX, half + BLOB_PREFIX + IV_PART)) +
            reverse(blob.copyOfRange(blob.size - 102, blob.size - 84))
        val ciphertext =
            reverse(blob.copyOfRange(BLOB_PREFIX, half + BLOB_PREFIX)) +
                reverse(blob.copyOfRange(half + IV_PART + BLOB_PREFIX, blob.size - 102))

        var keyIndex = -1
        var plaintext: ByteArray? = null
        for ((index, key) in configKeys().withIndex()) {
            if (key.size != 32) continue
            plaintext = try {
                Crypto.aesGcmDecrypt(key, iv, ciphertext)
            } catch (_: Exception) {
                null
            }
            if (plaintext != null) {
                keyIndex = index
                break
            }
        }
        val plain = plaintext ?: throw DecryptionException(
            "Tidak ada kunci TLS Tunnel yang cocok (verifikasi GCM gagal)."
        )

        val text = String(plain, Charsets.UTF_8).trimEnd('\u0000').removePrefix("\uFEFF")
        val stored = text.split(":")
        if (stored.size < FIELDS.size) {
            throw DecryptionException(
                "Format plaintext TLS Tunnel tidak dikenali (${stored.size} field)"
            )
        }

        val tag = stored[0].trim().toIntOrNull()
        val documented = tag == 506 || tag == 507

        val summary = mutableListOf<Pair<String, String>>()
        for ((i, spec) in FIELDS.withIndex()) {
            val (name, label, kind) = spec
            val value = decodeField(stored[i].trim(), kind)
            if (documented) {
                if (name == "sshServer") continue
                if (value.isEmpty() || value == "false") continue
                summary.add(label to value)
            } else {
                if (value.isEmpty()) continue
                summary.add("Field $i" to value)
            }
        }

        val pretty = buildString {
            append("{\n  \"format\": \"TLS Tunnel (.tls)\",\n")
            append("  \"configTag\": ").append(tag ?: "null").append(",\n")
            append("  \"keyIndex\": ").append(keyIndex).append(",\n")
            append("  \"fields\": {\n")
            summary.forEachIndexed { i, (k, v) ->
                append("    \"").append(k.replace("\"", "\\\"")).append("\": \"")
                    .append(v.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n"))
                    .append('"')
                append(if (i == summary.size - 1) "\n" else ",\n")
            }
            append("  }\n}")
        }

        return SniffOutcome(
            ok = true,
            formatName = "TLS Tunnel (.tls)",
            fileName = fileName,
            sizeBytes = bytes.size,
            keyInfo = "AES-256-GCM nonce 36 byte (kunci app #$keyIndex)",
            summary = summary,
            prettyJson = pretty
        )
    }

    private fun decodeField(stored: String, kind: Int): String {
        if (stored.isEmpty() || kind != KIND_TEXT) return renderValue(stored, kind)
        val decoded = try {
            val padded = stored + "=".repeat((4 - stored.length % 4) % 4)
            String(Base64.getDecoder().decode(padded), Charsets.UTF_8)
        } catch (_: Exception) {
            stored
        }
        return renderValue(decoded, kind)
    }

    private fun renderValue(value: String, kind: Int): String = when (kind) {
        KIND_BOOL -> {
            if (value.equals("true", ignoreCase = true)) "true"
            else if (value.equals("false", ignoreCase = true)) "false" else value
        }
        KIND_PORT -> {
            val index = value.toIntOrNull()
            if (index == null || index < 0 || index >= PORT_SELECTIONS.size) value
            else "${PORT_SELECTIONS[index]} ($index)"
        }
        else -> value
    }
}
