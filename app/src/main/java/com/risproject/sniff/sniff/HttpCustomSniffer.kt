package com.risproject.sniff.sniff

import com.google.gson.GsonBuilder
import com.google.gson.JsonParser

/**
 * HTTP Custom legacy sniffer — complete coverage of every pre-HCX4 format.
 *
 * Three generations are supported, tried in order:
 *
 * 1. Build-810 container (`a` object with `xy`/`uv`): the file text maps
 *    one-to-one onto bytes, is XOR-ed with the 11-byte obfuscation key and
 *    MUST be hexadecimal; hex-decoded, then ChaCha20 (original 64-bit
 *    counter layout, seek 64) with table key #5 opens the outer JSON.
 *    Slot stream: key #1; metadata/protections: key #7 with a dynamic
 *    nonce built from password/HWID/provider/area.
 * 2. Newer legacy (`cfg` object with `content`): same outer envelope, but
 *    the slot stream is AES-128-ECB (rst key list) over an XOR-transformed
 *    base64 payload, or ChaCha with any table key; per-slot ChaCha uses
 *    the protection-material nonce.
 * 3. Ancient obfuscated files: rotating CJK-character XOR into base64,
 *    then AES-128-ECB with SHA-1(key)[0..15] (the original decrypt.py).
 *
 * Slot names follow the 32-slot APK layout. SSH credentials are Braille
 * pairs + numeric-tuple transforms; nested base64 slots carry the JKL
 * byte-table XOR.
 */
class HttpCustomSniffer {

    companion object {
        // Ancient AES-ECB generation key strings (kept for old exports).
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
            "payload", "proxy", "lockAllConfig", "blockedByRoot", "expiryTime",
            "noteEnabled", "notes", "sshField", "mobileDataAndLockProvider",
            "unlockUserAndPass", "ovpnConfig", "ovpnUserAndPass", "sni",
            "unlockUserAndPass2", "unknown14", "blockedByHwid", "cloudconfig",
            "psiphon", "name", "blockArea", "connectionMode", "blockedByPassword",
            "unknown22", "extraSniffer", "unknown24", "v2rayEnabled", "v2rayConfig",
            "version", "slowdnsEnabled", "slowdnsServer", "slowdnsPublickey",
            "dnsResolver"
        )

        /** 11-byte outer obfuscation key (the file's unicode obfuscation). */
        val OUTER_XOR_KEY: ByteArray = Crypto.hexDecode("e382e4b8adc386f09f9293")

        /** Static legacy ChaCha20 nonce (8 bytes of 0xdb). */
        val STATIC_NONCE: ByteArray = byteArrayOf(
            -37, -37, -37, -37, -37, -37, -37, -37
        )

        /** The HTTP Custom ChaCha20 key table: #5 container, #1 slots, #7 fields. */
        val CHACHA_KEYS: List<ByteArray> = listOf(
            "2be4342943c6f91ff58987f41a1aafd179eeb4e053f5cea55b11d6a7db58bd7d",
            "3380aa278b744ba5b529a7f32fa803e48749280dae378345d9b526cf1dbce372",
            "cea9305c95168b162a335b137c61983b8df54e6375da01136547890f14c5fac3",
            "4beeace0e42bae8f29470cf40cf2dfacd5f4e1f751912bf52e803c8c85792193",
            "f8e5f6ebea90558eb32229da24fd0fb7d813091dafe89bb2954fda33b4c60f63",
            "81342f558a6273bac4548d473f54c4ffc7c41747dee81369acab9c787d41ab9c",
            "45635e6fc70486e2fd10d3c2b4780f02d0b4c5f4aa929fc54f86bb8fa4417944",
            "3d632a251c9820f2baf83e15498d27548fc67921cb437f8ce48505989378adea"
        ).map { Crypto.hexDecode(it) }

        /** rst AES keys for the newer legacy cfg.content generation. */
        val RST_KEYS = listOf(
            "JN1k3YHc2.6_v235", "JN1k3YHc_2.7_v71", "JN1k3YHc2.7.ps69",
            "JN1k3YHc2.7.6950", "Jn1K3yHc2.8.ps08", "Jn1K3yHc2.9.ps6c",
            "Zk:L7>WKaiK*s9>D", "!<f!&WIlM**R.B0X", "b4a5opinx2uloec6"
        )

        /** JKL byte-table for nested base64 slots. */
        val JKL_OLD: ByteArray = Crypto.hexDecode("d5d4d3d2d1d0cfcecdccbdbcbbbab9b8b7b6b5b4")
        val JKL_NEW: ByteArray = Crypto.hexDecode("08090a0b0c0d0e0f1111050403020100fffefdfc")

        const val BRAILLE =
            "⠁⠃⠉⠙⠑⠋⠛⠓⠊⠚⠅⠇⠍⠝⠕⠏⠟⠗⠎⠞⠥⠧⠺⠭⠽⠵⠼⠁⠼⠃⠼⠉⠼⠙⠼⠑⠼⠋⠼⠛⠼⠓⠼⠊⠼⠚"

        private val XOR_CHARS = charArrayOf(
            '。', '〃', '〄', '々', '〆', '〇', '〈', '〉', '《', '》',
            '「', '」', '『', '』', '【', '】', '〒', '〓', '〔', '〕'
        )

        private val NUMERIC_PAIRS = Regex("""(-?\d+)\.(-?\d+)""")
        private val SSH_CRED = Regex("""^(.+):([\d-]+)@(.+):(.+)$""")
        private val CRED = Regex("""^([^:]+):(.+)$""")

        private val gson = GsonBuilder().setPrettyPrinting().disableHtmlEscaping().create()
    }

    fun sniff(bytes: ByteArray, fileName: String): SniffOutcome {
        val errors = mutableListOf<String>()

        // Generation 1 & 2 share the outer envelope; generation 3 is standalone.
        outerJson(bytes)?.let { outer ->
            if (outer.get("a")?.isJsonObject == true) {
                try {
                    return legacy810(outer, bytes, fileName)
                } catch (e: Exception) {
                    errors.add("kontainer 810: ${e.message}")
                }
            }
            if (outer.get("cfg")?.isJsonObject == true) {
                try {
                    return legacyContent(outer, bytes, fileName)
                } catch (e: Exception) {
                    errors.add("kontainer content: ${e.message}")
                }
            }
            errors.add("envelope luar terbuka tapi struktur dalam tidak dikenal")
        } ?: errors.add("bukan envelope ChaCha legacy (XOR luar gagal)")

        // Generation 3: CJK obfuscation + AES-ECB key list.
        try {
            return ancientCjk(bytes, fileName)
        } catch (e: Exception) {
            errors.add("generasi CJK/AES: ${e.message}")
        }

        throw DecryptionException(
            "Semua generasi lama HTTP Custom sudah dicoba tanpa hasil:\n" +
                errors.joinToString("\n") { "• $it" } +
                "\n\nFile kemungkinan format HCX1/HCCFG/HCX4 modern — mesin modern sudah " +
                "dicoba otomatis sebelumnya; coba kirim file .hc asli (bukan screenshot/text)."
        )
    }

    // ------------------------------------------------------------------
    // Outer envelope shared by generations 1 and 2
    // ------------------------------------------------------------------

    /**
     * Maps the file to bytes (each UTF-16 char must fit one byte), XORs with
     * the obfuscation key and requires the result to be pure hex before the
     * ChaCha20 container decrypt. Returns null when any step fails.
     */
    private fun outerJson(bytes: ByteArray): com.google.gson.JsonObject? {
        val text = Crypto.utf8OrNull(bytes) ?: return null
        if (text.isEmpty()) return null
        val mapped = ByteArray(text.length) { index ->
            val code = text[index].code
            if (code > 0xFF) return null
            code.toByte()
        }
        val xored = ByteArray(mapped.size) { i ->
            (mapped[i].toInt() xor OUTER_XOR_KEY[i % OUTER_XOR_KEY.size].toInt()).toByte()
        }
        val hexText = String(xored, Charsets.ISO_8859_1)
        if (hexText.isEmpty() || hexText.any { it !in "0123456789abcdefABCDEF" }) return null
        val ciphertext = try {
            Crypto.hexDecode(hexText)
        } catch (_: Exception) {
            return null
        }
        if (ciphertext.size <= 16) return null
        val plain = ChaCha.legacyXor(
            CHACHA_KEYS[5], STATIC_NONCE, 64,
            ciphertext.copyOfRange(0, ciphertext.size - 16)
        )
        return try {
            JsonParser.parseString(String(plain, Charsets.UTF_8)).asJsonObject
        } catch (_: Exception) {
            null
        }
    }

    /** ChaCha20 original-layout stream used everywhere in legacy files. */
    private fun chaChaText(hexValue: String, key: ByteArray, nonce: ByteArray): String? {
        val ct = try {
            Crypto.hexDecode(hexValue)
        } catch (_: Exception) {
            return null
        }
        if (ct.size <= 16) return null
        val plain = ChaCha.legacyXor(key, nonce, 64, ct.copyOfRange(0, ct.size - 16))
        return Crypto.utf8OrNull(plain)
    }

    // ------------------------------------------------------------------
    // Generation 1: build-810 (a.xy)
    // ------------------------------------------------------------------

    private fun legacy810(outer: com.google.gson.JsonObject, bytes: ByteArray, fileName: String): SniffOutcome {
        val container = outer.getAsJsonObject("a")
        val ciphertext = container.stringOrNull("xy")
            ?: throw DecryptionException("kontainer 810 tanpa field xy")
        val delimiter = container.stringOrNull("uv").takeUnless { it.isNullOrEmpty() }
            ?: throw DecryptionException("kontainer 810 tanpa delimiter uv")

        val password = chaChaText(outer.stringOrNull("e") ?: "", CHACHA_KEYS[7], STATIC_NONCE) ?: ""
        val hwid = chaChaText(container.stringOrNull("bb") ?: "", CHACHA_KEYS[7], STATIC_NONCE) ?: ""
        val provider = chaChaText(container.stringOrNull("ed") ?: "", CHACHA_KEYS[7], STATIC_NONCE) ?: ""
        val area = chaChaText(container.stringOrNull("fe") ?: "", CHACHA_KEYS[7], STATIC_NONCE) ?: ""

        val nonce = dynamicNonce(password, hwid, provider, area)
        val slotStream = chaChaText(ciphertext, CHACHA_KEYS[1], STATIC_NONCE)
            ?.takeIf { it.isNotEmpty() }
            ?: throw DecryptionException("slot stream kontainer 810 gagal dibuka")
        val rawSlots = slotStream.split(delimiter)
        if (rawSlots.size != 32) {
            throw DecryptionException("slot kontainer 810 = ${rawSlots.size}, bukan 32")
        }

        val config = linkedMapOf<String, Any?>()
        rawSlots.forEachIndexed { index, raw ->
            if (index == 22 || index == 24) return@forEachIndexed // unknown semantics
            config[FIELD_NAMES.getOrElse(index) { "field_$index" }] =
                decodeSlot(raw, index, nonce)
        }
        return buildOutcome(
            config, bytes, fileName,
            protections = mapOf(
                "password" to password, "hwid" to hwid,
                "provider" to provider, "area" to area
            ),
            keyInfo = "HTTP Custom build 810 — ChaCha20 (kunci tabel #5/#1/#7)"
        )
    }

    // ------------------------------------------------------------------
    // Generation 2: cfg.content (rstKeys AES / ChaCha)
    // ------------------------------------------------------------------

    private fun legacyContent(outer: com.google.gson.JsonObject, bytes: ByteArray, fileName: String): SniffOutcome {
        val cfg = outer.getAsJsonObject("cfg")
        val encrypted = cfg.stringOrNull("content")
            ?: throw DecryptionException("kontainer content tanpa field content")
        val delimiter = cfg.stringOrNull("uv") ?: "[splitConfig]"

        val protections = linkedMapOf<String, String>()
        for ((source, target) in listOf("b" to "hwid", "f" to "area")) {
            val value = (outer.stringOrNull(source) ?: cfg.stringOrNull(source)) ?: ""
            if (value.isNotEmpty()) {
                chaChaText(value, CHACHA_KEYS[7], STATIC_NONCE)?.let { protections[target] = it }
            }
        }

        var plain: String? = null
        // rst AES path: XOR-transformed base64 -> AES-128-ECB
        outer@ for (key in RST_KEYS) {
            val transformed = try {
                val contentBytes = encrypted.toByteArray(Charsets.UTF_8)
                ByteArray(contentBytes.size) { i ->
                    (contentBytes[i].toInt() xor ((i % 20) + 2)).toByte()
                }
            } catch (_: Exception) {
                continue@outer
            }
            val decoded = try {
                java.util.Base64.getDecoder().decode(transformed)
            } catch (_: Exception) {
                continue@outer
            }
            if (decoded.size % 16 != 0 || decoded.isEmpty()) continue@outer
            val aes = try {
                Crypto.aesEcbDecryptNoPad(key.toByteArray(Charsets.ISO_8859_1), decoded)
            } catch (_: Exception) {
                continue@outer
            }
            val unpadded = Crypto.stripPkcs7Soft(aes)
            val text = Crypto.utf8OrNull(unpadded) ?: continue@outer
            if (delimiter in text) {
                plain = text
                break@outer
            }
        }
        // ChaCha fallback: hex ciphertext with any table key.
        if (plain == null) {
            for (key in CHACHA_KEYS) {
                val text = chaChaText(encrypted, key, STATIC_NONCE) ?: continue
                if (delimiter in text) {
                    plain = text
                    break
                }
            }
        }
        plain ?: throw DecryptionException("slot stream kontainer content gagal dibuka (AES + ChaCha)")

        // Protection material drives the per-slot dynamic nonce.
        val password = ""
        val hwid = protections["hwid"] ?: ""
        val provider = protections["provider"] ?: ""
        val area = protections["area"] ?: ""
        val nonce = dynamicNonce(password, hwid, provider, area)

        val config = linkedMapOf<String, Any?>()
        var index = 0
        for (token in plain.split(delimiter)) {
            if (token.isEmpty()) continue
            var value = decodeField(token, nonce, isNew = true)
            if (index == 7) value = sshCredentials(value)
            if (index == 11) value = plainCredentials(value)
            config[FIELD_NAMES.getOrElse(index) { "field_$index" }] = maybeJson(value)
            index++
        }
        return buildOutcome(
            config, bytes, fileName,
            protections = protections,
            keyInfo = "HTTP Custom legacy content — AES-ECB rst + ChaCha20 (kunci tabel)"
        )
    }

    // ------------------------------------------------------------------
    // Generation 3: ancient CJK obfuscation + AES-ECB
    // ------------------------------------------------------------------

    private fun ancientCjk(bytes: ByteArray, fileName: String): SniffOutcome {
        val candidates = linkedMapOf<String, ByteArray>()
        strictDeobfuscate(bytes)?.let { candidates["deobfuscated"] = it }
        lenientDeobfuscate(bytes)?.let { candidates["deobfuscated-lenient"] = it }
        candidates["raw"] = bytes
        SniffEngine.repairMojibake(bytes)?.let { repaired ->
            candidates["repaired"] = repaired
            strictDeobfuscate(repaired)?.let { candidates["repaired-deobfuscated"] = it }
        }

        var lastError: String? = null
        for ((_, encrypted) in candidates) {
            if (encrypted.size < 16) continue
            for (key in DEFAULT_KEYS) {
                val plainText = try {
                    val plain = Crypto.aesEcbDecryptNoPad(Crypto.sha116(key), encrypted)
                    decodePlaintext(plain)
                } catch (e: Exception) {
                    lastError = e.message
                    null
                } ?: continue
                if ("[splitConfig]" !in plainText) continue
                val fields = plainText.trimEnd('\u0000').split("[splitConfig]")
                val mapped = linkedMapOf<String, Any?>()
                FIELD_NAMES.forEachIndexed { i, name ->
                    if (i < fields.size) mapped[name] = fields[i]
                }
                if (fields.size > FIELD_NAMES.size) {
                    mapped["extraFields"] = fields.drop(FIELD_NAMES.size)
                }
                return buildOutcome(
                    mapped, bytes, fileName, protections = emptyMap(),
                    keyInfo = "HTTP Custom CJK-AES (kunci: $key)"
                )
            }
        }
        throw DecryptionException(lastError ?: "tidak ada kunci CJK/AES yang cocok")
    }

    // ------------------------------------------------------------------
    // Slot decoding
    // ------------------------------------------------------------------

    private fun decodeSlot(raw: String, index: Int, nonce: ByteArray): Any? {
        var value = raw
        if (isHexToken(raw)) {
            chaChaText(raw, CHACHA_KEYS[7], nonce)?.takeIf { it.isNotEmpty() }?.let { value = it }
        }
        value = decodeNestedBase64(value)
        if (index == 7) value = sshCredentials(value)
        if (index == 11) value = plainCredentials(value)
        return maybeJson(value)
    }

    private fun isHexToken(value: String): Boolean =
        value.length >= 16 && value.all { it in "0123456789abcdefABCDEF" }

    /** Nested base64 slot: b64 -> JKL XOR -> b64. */
    private fun decodeNestedBase64(input: String): String {
        if (input.isEmpty()) return input
        val padded = input + "=".repeat((4 - input.length % 4) % 4)
        val data = try {
            java.util.Base64.getDecoder().decode(padded)
        } catch (_: Exception) {
            return input
        }
        for (key in listOf(JKL_OLD, JKL_NEW)) {
            val xored = ByteArray(data.size) { i ->
                (data[i].toInt() xor key[i % key.size].toInt()).toByte()
            }
            val inner = Crypto.utf8OrNull(xored) ?: continue
            val decoded = try {
                val innerPadded = inner + "=".repeat((4 - inner.length % 4) % 4)
                java.util.Base64.getDecoder().decode(innerPadded)
            } catch (_: Exception) {
                continue
            }
            Crypto.utf8OrNull(decoded)?.let { return it }
        }
        return input
    }

    /** Per-field ChaCha decode for the cfg.content generation (all table keys). */
    private fun decodeField(value: String, nonce: ByteArray, isNew: Boolean): String {
        if (value.isEmpty() || value == "true" || value == "false" ||
            value == "lifeTime" || value == "[splitPsiphon][splitPsiphon]"
        ) return value
        val candidates = mutableListOf<ByteArray>()
        if (value.length % 2 == 0) {
            try {
                candidates.add(Crypto.hexDecode(value))
            } catch (_: Exception) {
            }
        }
        if (isNew) {
            for (encoding in listOf(Charsets.ISO_8859_1, Charsets.UTF_8)) {
                try {
                    candidates.add(value.toByteArray(encoding))
                } catch (_: Exception) {
                }
            }
        }
        val keys = if (isNew) CHACHA_KEYS else listOf(CHACHA_KEYS[7])
        for (record in candidates.distinctBy { it.toList() }) {
            if (record.size <= 16) continue
            for (key in keys) {
                try {
                    val decoded = ChaCha.legacyXor(
                        key, nonce, 64, record.copyOfRange(0, record.size - 16)
                    )
                    val text = Crypto.utf8OrNull(decoded) ?: continue
                    for (jkl in (listOf(true, false).takeIf { isNew } ?: listOf(false))) {
                        val transformed = jklDecode(text, jkl)
                        if (transformed != text) return transformed
                    }
                    if (readable(text) &&
                        (listOf("HTTP", "@", ":", "{").any { it in text } || text.all { it.isLetterOrDigit() })
                    ) {
                        return text
                    }
                } catch (_: Exception) {
                }
            }
        }
        for (jkl in (listOf(true, false).takeIf { isNew } ?: listOf(false))) {
            val transformed = jklDecode(value, jkl)
            if (transformed != value) return transformed
        }
        return value
    }

    /** JKL nested base64 XOR (old and new byte tables). */
    private fun jklDecode(value: String, new: Boolean): String = try {
        val record = java.util.Base64.getDecoder().decode(value + "=".repeat((4 - value.length % 4) % 4))
        val key = if (new) JKL_NEW else JKL_OLD
        val decoded = ByteArray(record.size) { i ->
            (record[i].toInt() xor key[i % key.size].toInt()).toByte()
        }
        val text = String(
            java.util.Base64.getDecoder().decode(decoded),
            Charsets.UTF_8
        )
        if (readable(text)) text else value
    } catch (_: Exception) {
        value
    }

    private fun readable(value: String): Boolean =
        value.isNotEmpty() && value.count { it.isLetterOrDigit() || it.isWhitespace() || it in "\r\n\t,.:/@-_[]{}#*$!?=&()%+;'\"<>" } * 20 >= value.length * 19

    /** Dynamic 8-byte nonce from protection material (password first). */
    private fun dynamicNonce(
        password: String,
        hwid: String,
        provider: String,
        area: String
    ): ByteArray {
        val onlyHwid = hwid.isNotEmpty() && password.isEmpty() && provider.isEmpty() && area.isEmpty()
        val material = if (onlyHwid) {
            (hwid + hwid).toByteArray(Charsets.UTF_8)
        } else {
            listOf(password, hwid, provider, area)
                .filter { it.isNotEmpty() }
                .joinToString("") { it }
                .toByteArray(Charsets.UTF_8)
        }
        val nonce = STATIC_NONCE.copyOf()
        for (i in 0 until minOf(8, material.size)) nonce[i] = material[i]
        return nonce
    }

    /** SSH credential slot: Braille pairs then numeric tuples on host:port. */
    private fun sshCredentials(value: String): String {
        if (value.isEmpty()) return value
        var v = value
        if (BRAILLE.indexOf(value.firstOrNull() ?: ' ') >= 0) {
            v = decodeBraille(v) ?: v
        }
        val match = SSH_CRED.matchEntire(v) ?: return v
        val (user, port, host, pass) = match.destructured
        return "${user}:${port}@${decodeNumericPairs(host)}:${decodeNumericPairs(pass)}"
    }

    /** Generic credential slot (ovpn user:pass). */
    private fun plainCredentials(value: String): String {
        if (value.isEmpty()) return value
        val match = CRED.matchEntire(value) ?: return value
        val (user, pass) = match.destructured
        return "${decodeNumericPairs(user)}:${decodeNumericPairs(pass)}"
    }

    private fun decodeNumericPairs(value: String): String {
        val pairs = NUMERIC_PAIRS.findAll(value).toList()
        if (pairs.isEmpty()) return value
        val offset = pairs.size
        val out = mutableListOf<Byte>()
        for (match in pairs) {
            val first = match.groupValues[1].toLongOrNull() ?: continue
            val shift = match.groupValues[2].toLongOrNull() ?: continue
            val exponent = shift - offset
            if (exponent < 0 || exponent > 63) continue
            val divisor = 1L shl exponent.toInt()
            val byte = ((first - offset) / divisor).mod(256L)
            out.add(byte.toByte())
        }
        if (out.isEmpty()) return value
        val text = String(out.toByteArray(), Charsets.UTF_8)
        return if (readable(text)) text else value
    }

    private fun decodeBraille(value: String): String? {
        val chars = value.toCharArray()
        if (chars.size % 2 != 0) return null
        val out = mutableListOf<Byte>()
        var i = 0
        while (i + 1 < chars.size) {
            val first = BRAILLE.indexOf(chars[i])
            val second = BRAILLE.indexOf(chars[i + 1])
            if (first < 0 || second < 0) return null
            out.add(((first * 16 + second) and 0xff).toByte())
            i += 2
        }
        val text = String(out.toByteArray(), Charsets.UTF_8)
        return if (readable(text)) text else null
    }

    private fun maybeJson(value: Any?): Any? {
        val text = value as? String ?: return value
        if (!(text.startsWith("{") || text.startsWith("["))) return value
        return try {
            JsonUtils.normalize(gsonValue(JsonParser.parseString(text)))
        } catch (_: Exception) {
            value
        }
    }

    private fun gsonValue(element: com.google.gson.JsonElement): Any? = JsonUtils.gsonValue(element)

    private fun buildOutcome(
        config: Map<String, Any?>,
        bytes: ByteArray,
        fileName: String,
        protections: Map<String, String>,
        keyInfo: String
    ): SniffOutcome {
        val document = linkedMapOf<String, Any?>()
        document["format"] = "HTTP Custom legacy"
        if (protections.isNotEmpty()) document["protections"] = protections.filterValues { it.isNotEmpty() }
        document["config"] = config
        val json = gson.toJson(document)

        val summary = mutableListOf<Pair<String, String>>()
        protections.filterValues { it.isNotEmpty() }.forEach { (key, value) ->
            summary.add("Proteksi $key" to value.take(120))
        }
        // LENGKAP: semua slot config non-kosong tampil — payload/proxy/ssh
        // didahulukan, slot lain (v2rayConfig, slowdns, dsb.) menyusul.
        val interesting = setOf(
            "payload", "proxy", "sni", "sshField", "ovpnUserAndPass", "name",
            "version", "dnsResolver", "slowdnsServer", "expiryTime", "notes"
        )
        val entries = config.map { (name, value) ->
            val text = when (value) {
                null -> ""
                is String -> value
                else -> gson.toJson(value)
            }
            name to text
        }.filter { (_, text) -> text.isNotEmpty() }
        entries.filter { (name, _) -> name in interesting }
            .plus(entries.filter { (name, _) -> name !in interesting })
            .forEach { (name, text) -> summary.add(name to text.take(600)) }
        return SniffOutcome(
            ok = true,
            formatName = "HTTP Custom (.hc)",
            fileName = fileName,
            sizeBytes = bytes.size,
            keyInfo = keyInfo,
            summary = summary,
            prettyJson = json
        )
    }

    // ------------------------------------------------------------------
    // Generation-3 deobfuscation helpers (CJK)
    // ------------------------------------------------------------------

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

    private fun com.google.gson.JsonObject.stringOrNull(key: String): String? {
        val value = get(key) ?: return null
        return if (value.isJsonPrimitive) value.asJsonPrimitive.asString else null
    }
}
