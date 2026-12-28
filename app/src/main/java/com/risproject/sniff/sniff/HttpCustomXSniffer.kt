package com.risproject.sniff.sniff

import com.google.gson.GsonBuilder
import com.google.gson.JsonObject
import com.google.gson.JsonParser

/**
 * HTTP Custom (.hc) sniffer for the newer app releases.
 *
 * Three layouts are recognised, in the same order as the reference
 * implementation:
 *
 * 1. "Ordinary" HCX1: the file is XOR-ed with an outer key, hex encoded, and
 *    decrypted with ChaCha20 (nonce 0xdb*8, counter 1). The resulting JSON
 *    either carries an AES-ECB "content" blob protected by an RST key, or
 *    hex ChaCha fields (xy/uv) for the modern config layout.
 * 2. HCCFG envelope: first 24 bytes are the XChaCha20 nonce, last 16 bytes
 *    are unused; the middle decrypts to a JSON envelope. Any schema/schedule
 *    is attempted: the key is derived through HMAC-SHA256 + HKDF-SHA256 and
 *    does NOT depend on the password/HWID flag, so password-locked (h=1),
 *    HWID-locked (n2/n8) and schema 1 files are force-opened instead of
 *    refused. Only sections that genuinely fail to decrypt are reported.
 * 3. A file whose sections all fail to decrypt gets a clear error message.
 */
class HttpCustomXSniffer {

    companion object {
        internal const val HC_APP_ID = "xyz.easypro.httpcustom"
        internal val OUTER_XOR_KEY = Crypto.hexDecode("e382e4b8adc386f09f9293")
        internal val STATIC_KEY = Crypto.hexDecode(
            "88702df6ae8c089c9478b8cd2bd3f30961b3574a58063d024bdc50f6b779e26f"
        )
        internal val SEAL_KEY = Crypto.hexDecode(
            "9ba7ff3baf33db7aad807a86574b7ca55bef2f048ead51f3a1fe0cff389db3b3"
        )
        internal val SEAL_INFO = Crypto.hexDecode(
            "95dd433d7e4a0be02d55cc62553edcfc8f077fe780be5a7da7f861c2558dc18138cabb40b2f81a5a30b11a97cbcf0fed755aa8c2b5495e9bc0c1902077a4cd92"
        )
        internal val CHACHA_KEY_1 = Crypto.hexDecode(
            "3380aa278b744ba5b529a7f32fa803e48749280dae378345d9b526cf1dbce372"
        )
        private val CHACHA_KEY_5 = Crypto.hexDecode(
            "81342f558a6273bac4548d473f54c4ffc7c41747dee81369acab9c787d41ab9c"
        )
        private val CHACHA_KEY_7 = Crypto.hexDecode(
            "3d632a251c9820f2baf83e15498d27548fc67921cb437f8ce48505989378adea"
        )
        private val FIELD_MARKER = String(
            Crypto.hexDecode("88a05e8772eac3e5703e0cd26c6e6f23de72fb09f7ee5a43283d1681f19d"),
            Charsets.ISO_8859_1
        )

        private val RST_KEYS = listOf(
            "JN1k3YHc2.6_v235", "JN1k3YHc_2.7_v71", "JN1k3YHc2.7.ps69",
            "JN1k3YHc2.7.6950", "Jn1K3yHc2.8.ps08", "Jn1K3yHc2.9.ps6c",
            "Zk:L7>WKaiK*s9>D", "!<f!&WIlM**R.B0X", "b4a5opinx2uloec6"
        )

        private val CONFIG_FIELDS = listOf(
            "payload", "proxy", "lockAllConfig", "blockedByRoot", "expiryTime",
            "noteEnabled", "notes", "sshField", "mobileDataAndLockProvider",
            "unlockUserAndPass", "ovpnConfig", "ovpnUserAndPass", "sni",
            "unlockUserAndPass2", "unknown14", "blockedByHwid", "cloudconfig",
            "psiphon", "name", "blockArea", "connectionMode", "blockedByPassword",
            "unknown22", "extraSniffer", "psiphon2", "v2rayEnabled", "v2rayConfig",
            "version", "slowdnsEnabled", "slowdnsServer", "slowdnsPublickey", "dnsResolver"
        )

        private val gson = GsonBuilder().setPrettyPrinting().disableHtmlEscaping().create()
        private val DB_NONCE = ByteArray(8) { 0xdb.toByte() }
        private const val MARKER_LINE = "// "
    }

    fun sniff(bytes: ByteArray, fileName: String): SniffOutcome {
        val ordinary = decodeOrdinary(bytes)
        if (ordinary != null) return outcome(fileName, bytes, ordinary, "HCX1 (ChaCha20)")

        try {
            val hccfg = decodeHccfg(bytes)
            return outcome(
                fileName, bytes, hccfg.text,
                "HCCFG envelope (XChaCha20 + HKDF)",
                lockNote = hccfg.lockNote,
                prebuiltSummary = hccfg.summary
            )
        } catch (_: Exception) {
            // fall through to the generic failure below
        }
        throw DecryptionException(
            "File HTTP Custom versi baru tidak bisa dibuka (bukan HCX1/HCCFG yang dikenal, " +
                "atau file korup)."
        )
    }

    /** Full HCCFG result: formatted text, optional lock note, ready-made summary rows. */
    private data class HccfgResult(
        val text: String,
        val lockNote: String?,
        val summary: List<Pair<String, String>>
    )

    private fun outcome(
        fileName: String,
        bytes: ByteArray,
        text: String,
        formatLabel: String,
        lockNote: String? = null,
        prebuiltSummary: List<Pair<String, String>>? = null
    ): SniffOutcome {
        val trimmed = text.trim()
        // LENGKAP: baris section yang sudah jadi didahulukan, lalu baris lain
        // dari teks terformat (mis. profil HPC1 "host: 1.2.3.4") menyusul
        // tanpa duplikat — paritas dengan hcX.js outcome().
        val summary: List<Pair<String, String>> = prebuiltSummary?.takeIf { it.isNotEmpty() }
            ?.let { prebuilt ->
                val seen = prebuilt.mapTo(mutableSetOf()) { (key, _) -> key.lowercase() }
                val textRows = LINE_ONLY_REGEX.findAll(trimmed)
                    .map { it.groupValues[1] to it.groupValues[2] }
                    .filter { (key, _) -> seen.add(key.lowercase()) }
                    .toList()
                prebuilt + textRows
            } ?: if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
            SniffEngine.interestingRows(trimmed)
        } else {
            LINE_ONLY_REGEX.findAll(trimmed).map { it.groupValues[1] to it.groupValues[2] }.toList()
        }
        val lockSuffix = lockNote?.let { " • $it" } ?: ""
        return SniffOutcome(
            ok = true,
            formatName = "HTTP Custom baru ($formatLabel)$lockSuffix",
            fileName = fileName,
            sizeBytes = bytes.size,
            keyInfo = "HCX1/HCCFG: ChaCha20 + HMAC + HKDF (kunci statis app)$lockSuffix",
            summary = summary,
            prettyJson = trimmed
        )
    }

    // ------------------------------------------------------------------
    // Ordinary HCX1 layout
    // ------------------------------------------------------------------

    private fun latin1(data: ByteArray): ByteArray {
        val text = Crypto.utf8OrNull(data) ?: return data.copyOf()
        val out = ByteArray(text.length)
        for (i in text.indices) {
            val code = text[i].code
            out[i] = (if (code > 0xff) '?'.code else code).toByte()
        }
        return out
    }

    private fun xorRepeat(data: ByteArray, key: ByteArray): ByteArray {
        val out = ByteArray(data.size)
        for (i in data.indices) {
            out[i] = (data[i].toInt() xor key[i % key.size].toInt()).toByte()
        }
        return out
    }

    private fun onlyHex(s: String): String = s.filter {
        it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F'
    }

    private fun base64Loose(s: String): ByteArray {
        val t = s.filter {
            it in 'A'..'Z' || it in 'a'..'z' || it in '0'..'9' || it == '+' || it == '/' || it == '='
        }.trimEnd('=')
        val padded = t + "=".repeat((4 - t.length % 4) % 4)
        return java.util.Base64.getDecoder().decode(padded)
    }

    private fun chacha8(key: ByteArray, data: ByteArray): ByteArray =
        ChaCha.xor(key, DB_NONCE.asNonce12(), 1, data)

    private fun ByteArray.asNonce12(): ByteArray {
        val nonce = ByteArray(12)
        System.arraycopy(this, 0, nonce, 4, size)
        return nonce
    }

    private fun openField(value: String, key: ByteArray): ByteArray? {
        val raw = try {
            Crypto.hexDecode(onlyHex(value))
        } catch (_: Exception) {
            return null
        }
        if (raw.size <= 16) return null
        return chacha8(key, raw.copyOfRange(0, raw.size - 16))
    }

    private fun decodeOrdinary(data: ByteArray): String? {
        val b = xorRepeat(latin1(data), OUTER_XOR_KEY)
        val text = Crypto.utf8OrNull(b) ?: return null
        val hx = onlyHex(text)
        if (hx.length <= 32) return null
        val enc = try {
            Crypto.hexDecode(hx)
        } catch (_: Exception) {
            return null
        }
        if (enc.size <= 16) return null
        val pt = chacha8(CHACHA_KEY_5, enc.copyOfRange(0, enc.size - 16))
        val root = try {
            JsonParser.parseString(String(pt, Charsets.UTF_8)).asJsonObject
        } catch (_: Exception) {
            return null
        }
        return ordinaryText(root)
    }

    private fun looksHex(s: String): Boolean {
        if (s.length < 16) return false
        return s.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }
    }

    private fun formatSplitConfig(text: String): String? {
        if ("[splitConfig]" !in text) return null
        val sb = StringBuilder()
        var i = 0
        for (part in text.split("[splitConfig]")) {
            if (i >= LEGACY_FIELD_NAMES.size) break
            val value = part.trim()
            if (value.isNotEmpty()) sb.append(LEGACY_FIELD_NAMES[i]).append(": ").append(value).append('\n')
            i++
        }
        return sb.toString().trim()
    }

    private fun softUnpadPkcs7(data: ByteArray): ByteArray {
        if (data.isEmpty()) return data
        val n = data[data.size - 1].toInt() and 0xff
        if (n == 0 || n > 16 || n > data.size) return data
        for (i in data.size - n until data.size) {
            if ((data[i].toInt() and 0xff) != n) return data
        }
        return data.copyOfRange(0, data.size - n)
    }

    private fun ordinaryText(root: JsonObject): String? {
        var xy = ""
        var uv = ""
        val cfg = root.getAsJsonObject("cfg")
        if (cfg != null) {
            val content = cfg.stringOrNull("content")
            if (!content.isNullOrEmpty()) {
                // Go XORs the raw UTF-8 bytes of the content string.
                val rawContent = content.toByteArray(Charsets.UTF_8)
                val shifted = ByteArray(rawContent.size) { i ->
                    (rawContent[i].toInt() xor (i % 20 + 2)).toByte()
                }
                val decoded = try {
                    base64Loose(String(shifted, Charsets.ISO_8859_1))
                } catch (_: Exception) {
                    null
                }
                if (decoded != null) {
                    for (key in RST_KEYS) {
                        val plain = try {
                            Crypto.aesEcbDecryptNoPad(key.toByteArray(Charsets.ISO_8859_1), decoded)
                        } catch (_: Exception) {
                            continue
                        }
                        val text = formatSplitConfig(
                            String(softUnpadPkcs7(plain), Charsets.ISO_8859_1)
                        )
                        if (!text.isNullOrEmpty()) return text
                    }
                }
            }
            xy = cfg.stringOrNull("xy") ?: ""
            uv = cfg.stringOrNull("uv") ?: ""
        }

        val a = root.getAsJsonObject("a")
        if (a != null) {
            if (xy.isEmpty()) xy = a.stringOrNull("xy") ?: ""
            if (uv.isEmpty()) uv = a.stringOrNull("uv") ?: ""
            if (xy.isNotEmpty() && uv.isNotEmpty()) {
                val text = ordinaryConfig(xy, uv, a)
                if (text != null) return text
            }
        }
        if (xy.isEmpty()) xy = root.stringOrNull("xy") ?: ""
        if (uv.isEmpty()) uv = root.stringOrNull("uv") ?: ""
        if (xy.isNotEmpty() && uv.isNotEmpty()) {
            val text = ordinaryConfig(xy, uv, a)
            if (text != null) return text
        }
        if (a != null) {
            val sb = StringBuilder()
            for (pair in listOf("hwid" to "bb", "password" to "e", "area" to "fe", "provider" to "ed")) {
                val value = a.stringOrNull(pair.second) ?: ""
                if (value.isNotEmpty()) sb.append(pair.first).append(": ").append(value).append('\n')
            }
            if (sb.isNotEmpty()) return sb.toString().trim()
        }
        return null
    }

    private fun ordinaryConfig(xy: String, uv: String, a: JsonObject?): String? {
        val plain = openField(xy, CHACHA_KEY_1) ?: return null
        val plainText = String(plain, Charsets.ISO_8859_1)
        val parts = plainText.split(uv)
        if (parts.isEmpty()) return null

        val protections = linkedMapOf<String, String>()
        if (a != null) {
            for (pair in listOf("hwid" to "bb", "password" to "e", "area" to "fe", "provider" to "ed")) {
                val value = a.stringOrNull(pair.second) ?: ""
                if (value.isEmpty()) continue
                val out = openField(value, CHACHA_KEY_7)
                if (out != null && out.isNotEmpty()) {
                    protections[pair.first] = String(out, Charsets.UTF_8)
                }
            }
        }

        val config = linkedMapOf<String, String>()
        for ((index, rawPart) in parts.withIndex()) {
            if (index == 22 || index == 24 || index >= CONFIG_FIELDS.size) continue
            val value = rawPart.replace(FIELD_MARKER, "")
            if (value.isEmpty() || looksHex(value)) continue
            config[CONFIG_FIELDS[index]] = value
        }
        if (config.isEmpty()) return null

        val out = linkedMapOf<String, Any?>("Protections" to protections, "Config" to config)
        return gson.toJson(out)
    }

    private fun JsonObject.stringOrNull(key: String): String? {
        val element = get(key) ?: return null
        if (element.isJsonNull) return null
        if (element.isJsonPrimitive) return element.asJsonPrimitive.asString
        return null
    }

    // ------------------------------------------------------------------
    // HCCFG envelope layout
    // ------------------------------------------------------------------

    private fun decodeHccfg(data: ByteArray): HccfgResult {
        val candidates = mutableListOf(data)
        val latin = latin1(data)
        if (!latin.contentEquals(data)) candidates.add(latin)
        for (b in candidates) {
            if (b.size < 40) continue
            val pt = ChaCha.xChaCha20Xor(
                STATIC_KEY,
                b.copyOfRange(0, 24),
                b.copyOfRange(24, b.size - 16)
            )
            val env = try {
                JsonParser.parseString(String(pt, Charsets.UTF_8)).asJsonObject
            } catch (_: Exception) {
                continue
            }
            if (env.stringOrNull("a") == "HCCFG") return openHccfg(env)
        }
        val direct = try {
            JsonParser.parseString(Crypto.utf8OrNull(data) ?: "").asJsonObject
        } catch (_: Exception) {
            null
        }
        if (direct != null && direct.stringOrNull("a") == "HCCFG") return openHccfg(direct)
        throw DecryptionException("Tidak ada envelope HCCFG")
    }

    /**
     * Force-open path. The HCCFG key derivation (HMAC-SHA256 + HKDF-SHA256)
     * never involves the creator's password or the original device, so the
     * password/HWID flags do not change the keys: every locked file is still
     * attempted and only reported as locked when its sections truly fail.
     */
    private fun openHccfg(env: JsonObject): HccfgResult {
        val schema = env.get("b")?.takeIf { it.isJsonPrimitive }?.asJsonPrimitive?.asInt
            ?: throw DecryptionException("HCCFG tanpa schema")
        val schedule = env.stringOrNull("e") ?: ""

        // ---- lock detection (attempted, not refused) ----
        val lockReasons = mutableListOf<String>()
        val protectedValue = env.get("h")
        if (protectedValue != null && protectedValue.isJsonPrimitive) {
            val raw = try {
                protectedValue.asJsonPrimitive.asString.trim()
            } catch (_: Exception) {
                protectedValue.asJsonPrimitive.toString().trim()
            }
            if (raw == "1" || raw.equals("true", ignoreCase = true)) {
                lockReasons.add("password")
            }
        }
        if (schedule == "n2" || schedule == "n8") lockReasons.add("HWID")
        if (schema == 1) lockReasons.add("schema 1")
        val lockNote = if (lockReasons.isEmpty()) null
        else "terkunci ${lockReasons.joinToString("+")} — dibuka paksa"

        val gkey = try {
            Crypto.hexDecode(env.stringOrNull("g") ?: "")
        } catch (_: Exception) {
            throw DecryptionException("Kunci HCCFG tidak valid")
        }
        if (gkey.size != 32) throw DecryptionException("Kunci HCCFG tidak valid")

        val nElement = env.get("n")
        val version = when {
            nElement == null || nElement.isJsonNull -> ""
            nElement.isJsonPrimitive -> nElement.asJsonPrimitive.asString
            else -> nElement.toString()
        }
        val fields = mutableListOf<String>()
        env.getAsJsonArray("f")?.forEach { f ->
            if (f.isJsonPrimitive) fields.add(f.asJsonPrimitive.asString)
        }
        val fieldCsv = fields.joinToString(",")

        val header = listOf(
            "HCCFG".toByteArray(Charsets.UTF_8),
            byteArrayOf(0),
            HC_APP_ID.toByteArray(Charsets.UTF_8),
            byteArrayOf(0),
            "1".toByteArray(Charsets.UTF_8),
            byteArrayOf(0),
            fieldCsv.toByteArray(Charsets.UTF_8),
            byteArrayOf(0),
            version.toByteArray(Charsets.UTF_8),
            byteArrayOf(0),
            gkey
        ).reduce { acc, part -> acc + part }

        val headerKey = Crypto.hmacSha256(
            SEAL_KEY,
            byteArrayOf(0xd3.toByte()) + SEAL_INFO.copyOfRange(0, 32) + header
        )
        val appCfgBase = "app-config|$schedule|$HC_APP_ID|1|$fieldCsv"
        val appCfg = if (version.isNotEmpty()) "$appCfgBase|$version" else appCfgBase
        val g = Crypto.hkdfSha256(headerKey, gkey, appCfg.toByteArray(Charsets.UTF_8), 32)

        val parts = mutableListOf<String>()
        val summaryRows = mutableListOf<Pair<String, String>>()
        var opened = 0
        val main = env.getAsJsonObject("i")
        if (main != null) {
            val meta = try {
                openItem(main, g)
            } catch (e: Exception) {
                parts.add("$MARKER_LINE main config: ${e.message}")
                null
            }
            if (meta != null) {
                opened++
                parts.add(formatSection("main config", meta))
                collectSummary(meta, summaryRows)
            }
        }
        env.getAsJsonArray("j")?.forEach { element ->
            if (element.isJsonObject) {
                val item = element.asJsonObject
                val label = item.stringOrNull("a") ?: "?"
                val plain = try {
                    openItem(item, g)
                } catch (e: Exception) {
                    parts.add("$MARKER_LINE section $label: ${e.message}")
                    return@forEach
                }
                opened++
                parts.add(formatSection("section $label", plain))
                collectSummary(plain, summaryRows)
            }
        }
        if (opened == 0) {
            val why = if (lockReasons.isEmpty()) ""
            else " — file terkunci (${lockReasons.joinToString(", ")}) dan upaya " +
                "buka paksa gagal (kunci turunan tidak cocok)"
            throw DecryptionException("Semua section HCCFG gagal dibuka$why.")
        }
        return HccfgResult(parts.joinToString("\n\n"), lockNote, summaryRows)
    }

    /** Adds ready-made summary rows from one decrypted section (JSON or key:value text). */
    private fun collectSummary(plain: ByteArray, rows: MutableList<Pair<String, String>>) {
        val text = Crypto.utf8OrNull(plain) ?: return
        val trimmed = text.trim()
        if (trimmed.startsWith("{")) {
            try {
                JsonParser.parseString(trimmed)
                SniffEngine.interestingRows(trimmed).forEach { rows.add(it) }
                return
            } catch (_: Exception) {
                // not JSON after all — fall through to the line parser
            }
        }
        LINE_ONLY_REGEX.findAll(trimmed).forEach {
            rows.add(it.groupValues[1] to it.groupValues[2].take(2000))
        }
    }

    private fun openItem(item: JsonObject, key: ByteArray): ByteArray {
        val salt = try {
            Crypto.hexDecode(item.stringOrNull("b") ?: "")
        } catch (_: Exception) {
            throw DecryptionException("salt section tidak valid")
        }
        if (salt.size != 24) throw DecryptionException("salt section tidak valid")
        val ct = try {
            Crypto.hexDecode(item.stringOrNull("c") ?: "")
        } catch (_: Exception) {
            throw DecryptionException("ciphertext section tidak valid")
        }
        if (ct.size < 16) throw DecryptionException("ciphertext section tidak valid")
        val plain = ChaCha.xChaCha20Xor(key, salt, ct.copyOfRange(0, ct.size - 16))
        if (plain.size >= 44 &&
            plain[0] == 'H'.code.toByte() && plain[1] == 'P'.code.toByte() &&
            plain[2] == 'R'.code.toByte() && plain[3] == '1'.code.toByte()
        ) {
            val rest = plain.copyOfRange(4, plain.size)
            if (rest.size >= 40) {
                return ChaCha.xChaCha20Xor(
                    key,
                    rest.copyOfRange(0, 24),
                    rest.copyOfRange(24, rest.size - 16)
                )
            }
        }
        return plain
    }

    private fun formatSection(label: String, plain: ByteArray): String {
        val hpc1 = parseHpc1(label, plain)
        if (hpc1 != null) return hpc1
        val text = Crypto.utf8OrNull(plain)
        if (text != null) {
            val pretty = try {
                gson.toJson(JsonParser.parseString(text))
            } catch (_: Exception) {
                null
            }
            return "$MARKER_LINE$label\n${pretty ?: text}"
        }
        return "$MARKER_LINE$label\n" + Crypto.hexEncode(plain)
    }

    private fun parseHpc1(label: String, data: ByteArray): String? {
        if (data.size < 4) return null
        if (data[0] != 'H'.code.toByte() || data[1] != 'P'.code.toByte() ||
            data[2] != 'C'.code.toByte() || data[3] != '1'.code.toByte()
        ) return null
        var pos = 4
        fun take(n: Int): ByteArray? {
            if (pos + n > data.size) return null
            val out = data.copyOfRange(pos, pos + n)
            pos += n
            return out
        }
        fun readUint32(): Int? {
            val b = take(4) ?: return null
            return ((b[0].toInt() and 0xff) shl 24) or ((b[1].toInt() and 0xff) shl 16) or
                ((b[2].toInt() and 0xff) shl 8) or (b[3].toInt() and 0xff)
        }
        fun readString(): String? {
            val n = readUint32() ?: return null
            if (n < 0 || n > data.size - pos) return null
            val b = take(n) ?: return null
            return Crypto.utf8OrNull(b) ?: String(b, Charsets.ISO_8859_1)
        }

        if (readUint32() == null) return null
        val name = readString() ?: return null
        val protocol = readString() ?: return null
        val host = readString() ?: return null
        val port = readUint32() ?: return null
        val user = readString() ?: return null
        val pass = readString() ?: return null
        val payload = readString() ?: return null
        val options = readString() ?: return null

        val sb = StringBuilder()
        sb.append("$MARKER_LINE$label\n")
        sb.append("name: ").append(name).append('\n')
        sb.append("protocol: ").append(protocol).append('\n')
        sb.append("host: ").append(host).append('\n')
        sb.append("port: ").append(Integer.toUnsignedLong(port)).append('\n')
        sb.append("username: ").append(user).append('\n')
        sb.append("password: ").append(pass).append('\n')
        if (payload.isNotEmpty()) sb.append("payload: ").append(payload).append('\n')
        if (options.isNotEmpty() && options != "{}") sb.append("options: ").append(options).append('\n')
        return sb.toString().trim()
    }
}

internal val LEGACY_FIELD_NAMES = listOf(
    "payload", "payloadProxyURL", "shouldNotWorkWithRoot", "lockPayloadAndServers",
    "expiryDate", "hasNotes", "noteField2", "sshAddress", "onlyAllowOnMobileData",
    "unlockRemoteProxy", "unknown", "vpnAddress", "sslSni", "shouldConnectUsingSSH",
    "udpgwPort", "lockPayload", "hasHWID", "hwid", "noteField1",
    "unlockUserAndPassword", "sslAndPayloadMode", "enablePassword", "password"
)

private val LINE_ONLY_REGEX = Regex("^(\\w[\\w .\\-]*?):\\s?(.+)$", RegexOption.MULTILINE)
