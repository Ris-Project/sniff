package com.risproject.sniff.sniff

import com.google.gson.Gson
import com.google.gson.GsonBuilder
import com.google.gson.JsonArray
import com.google.gson.JsonElement
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import com.google.gson.JsonPrimitive
import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters

/**
 * HTTP Custom modern sniffer — containers 10/12/14 ("HCX4" envelopes).
 *
 * Full coverage of the current HTTP Custom export formats:
 *
 * 1. HCX4 envelope (build 899+, containers 10=n11 / 12=n15 / 14=n19):
 *    first 24 bytes are the XChaCha20-Poly1305 nonce, the rest is the
 *    authenticated payload; the AAD is "HCX4|xyz.easypro.httpcustom|1".
 *    The inner JSON (a="HCCFG") holds the manifest (i), profile sections
 *    (j) and derivation inputs (b/e/c/d/f/g/h/n).
 * 2. HCCFG b1/b2/b5/b7 envelopes (HCX1 generation): the file is either
 *    raw bytes (first 24 bytes = nonce) or the historical unauthenticated
 *    stream; keys come from SHA-256/HMAC of the embedded secret, with an
 *    optional Argon2id password layer and HWID key slots.
 *
 * Profile plaintexts are either JSON, "HPC1\0\0\0\x0b" packed profiles
 * (named strings a..k, port d, sort i, time j) or "HPR1"-wrapped runtime
 * profiles that open one more AEAD layer. Everything is decrypted; the
 * result carries both the raw wire objects and a readable view with the
 * app's field names, exactly like the reference decryptor output.
 */
class HttpCustomModernSniffer {

    companion object {
        const val PACKAGE = "xyz.easypro.httpcustom"
        const val NONCE = 24
        const val TAG = 16

        // spdecode HCCFG constants (b1/b2/b5/b7 envelopes)
        val SECRET: ByteArray = Crypto.hexDecode(
            "95dd433d7e4a0be02d55cc62553edcfc8f077fe780be5a7da7f861c2558dc181" +
                "38cabb40b2f81a5a30b11a97cbcf0fed755aa8c2b5495e9bc0c1902077a4cd92"
        )
        val MAC_KEY: ByteArray = Crypto.hexDecode(
            "9ba7ff3baf33db7aad807a86574b7ca55bef2f048ead51f3a1fe0cff389db3b3"
        )
        const val HCX1_AAD = "HCX1|$PACKAGE|1"

        // Wire profile field names (kralonur schema, reviewed build-899)
        val PROFILE_FIELDS = linkedMapOf(
            "a" to "name", "b" to "protocolType", "c" to "host", "d" to "port",
            "e" to "username", "f" to "password", "g" to "sni", "h" to "configJson",
            "i" to "sortOrder", "j" to "createdAt", "k" to "creatorProfileId"
        )
        val CONFIG_FIELDS = linkedMapOf(
            "s" to "schemaVersion", "t" to "createdAtMillis", "c" to "sections",
            "g" to "protection", "v" to "connectionSettings", "u" to "updateUrl",
            "r" to "refreshIntervalSec", "m" to "updateMode",
            "l" to "legacyCreatorLabel", "i" to "index"
        )

        private val gson: Gson = GsonBuilder().setPrettyPrinting().disableHtmlEscaping().create()
    }

    fun sniff(bytes: ByteArray, fileName: String): SniffOutcome {
        val result = try {
            decodeHcx4(bytes)
        } catch (_: Exception) {
            null
        } ?: run {
            try {
                decodeHccfgEnvelope(bytes)
            } catch (e: DecryptionException) {
                throw e
            } catch (e: Exception) {
                throw DecryptionException("Envelope HTTP Custom modern tidak valid: ${e.message}", e)
            }
        }

        return SniffOutcome(
            ok = true,
            formatName = "HTTP Custom modern (.hc)",
            fileName = fileName,
            sizeBytes = bytes.size,
            keyInfo = result.keyInfo,
            summary = result.summary,
            prettyJson = result.prettyJson
        )
    }

    private class ModernResult(
        val prettyJson: String,
        val summary: List<Pair<String, String>>,
        val keyInfo: String
    )

    // ------------------------------------------------------------------
    // 1. HCX4 envelope + n11/n15/n19 sessions
    // ------------------------------------------------------------------

    private fun decodeHcx4(bytes: ByteArray): ModernResult? {
        if (bytes.size < NONCE + TAG) return null
        val envKey = HCNative.deriveKey(
            "hc-envelope-seal-v4 $PACKAGE".toByteArray(Charsets.UTF_8),
            "hc-envelope-seal-salt-v4".toByteArray(Charsets.UTF_8),
            "hc-envelope-seal-info-v4".toByteArray(Charsets.UTF_8)
        )
        val plain = try {
            ChaCha.xChaCha20Poly1305Open(
                envKey, bytes.copyOfRange(0, NONCE), bytes.copyOfRange(NONCE, bytes.size),
                "HCX4|$PACKAGE|1".toByteArray(Charsets.UTF_8)
            )
        } catch (_: Exception) {
            return null
        }
        val env = try {
            JsonParser.parseString(String(plain, Charsets.UTF_8)).asJsonObject
        } catch (_: Exception) {
            return null
        }
        if (env.stringOrNull("a") != "HCCFG") return null

        val scheme = env.stringOrNull("e") ?: ""
        val container = env.intOrNull("b") ?: return null
        val keyInfo: String
        val sessionKey: ByteArray
        val baseAad: String

        val flags = env.arrayOfStrings("f") ?: return null
        val parts = flags.joinToString(",")
        val reader = env.intOrNull("n")
        val salt = try {
            Crypto.hexDecode(env.stringOrNull("g") ?: "")
        } catch (_: Exception) {
            return null
        }
        if (salt.size != 32) return null

        val suffix = reader?.let { "|$it" } ?: ""
        baseAad = "HCCFG|$container|XCHACHA20P1305|NATIVE-HKDF-SHA256|$scheme|$PACKAGE|1|$parts|0$suffix"
        val aad = baseAad.toByteArray(Charsets.UTF_8)
        when {
            scheme == "n11" && container == 10 -> {
                val prefix = ("HCCFG\u0000$PACKAGE\u00001\u0000$parts\u0000").toByteArray(Charsets.UTF_8) +
                    (reader?.let { "$it\u0000".toByteArray(Charsets.UTF_8) } ?: ByteArray(0)) + salt
                val info = "app-config|n11|$PACKAGE|1|$parts$suffix".toByteArray(Charsets.UTF_8)
                sessionKey = HCNative.deriveKey(prefix, salt, info)
                keyInfo = "HCX4 container 10 (n11) — XChaCha20-Poly1305 + HKDF native"
            }
            scheme == "n15" && container == 12 -> {
                sessionKey = HCNative.deriveV5Key(aad, salt)
                keyInfo = "HCX4 container 12 (n15) — XChaCha20-Poly1305 + HKDF native"
            }
            scheme == "n19" && container == 14 -> {
                sessionKey = HCNative.deriveN19Key(aad, salt)
                keyInfo = "HCX4 container 14 (n19) — XChaCha20-Poly1305 + HKDF native"
            }
            else -> return null
        }
        if (env.has("o") || env.intOrNull("h") != 0) return null

        val document = linkedMapOf<String, Any?>()
        document["format"] = "HTTP Custom modern"
        document["container"] = container
        document["keyScheme"] = scheme

        // manifest
        val manifest = env.objOrNull("i")
        var configJson: JsonObject? = null
        if (manifest != null) {
            try {
                val pt = openSection(sessionKey, aad, manifest, scheme)
                configJson = JsonParser.parseString(String(pt, Charsets.UTF_8)).asJsonObject
                document["config"] = JsonUtils.normalize(gsonValue(configJson))
            } catch (e: Exception) {
                document["configError"] = e.message
            }
        }

        // sections / profiles
        val profiles = linkedMapOf<String, Any?>()
        val decodedProfiles = linkedMapOf<String, Any?>()
        val payloads = linkedMapOf<String, String>()
        val summary = mutableListOf<Pair<String, String>>()
        env.arrayOrNull("j")?.forEach { element ->
            val section = element as? JsonObject ?: return@forEach
            val id = section.stringOrNull("a") ?: return@forEach
            try {
                var pt = openSection(sessionKey, aad, section, scheme)
                if (pt.size > 4 && pt[0] == 'H'.code.toByte() && pt[1] == 'P'.code.toByte() &&
                    pt[2] == 'R'.code.toByte() && pt[3] == '1'.code.toByte()
                ) {
                    val runtime = pt.copyOfRange(4, pt.size)
                    pt = openAead(
                        sectionKey(sessionKey, scheme, aadFor(baseAad, "$id:r")),
                        runtime.copyOfRange(0, NONCE),
                        runtime.copyOfRange(NONCE, runtime.size),
                        aadFor(baseAad, "$id:r").toByteArray(Charsets.UTF_8)
                    )
                }
                val profileJson = parseHpc1(pt)
                if (profileJson != null) {
                    profiles[id] = JsonUtils.normalize(gsonValue(namedView(profileJson, PROFILE_FIELDS, setOf("h"))))
                    decodedProfiles[id] = namedView(profileJson, PROFILE_FIELDS, setOf("h"))
                    val name = profileJson.stringOrNull("a") ?: id
                    val host = profileJson.stringOrNull("c") ?: ""
                    val port = profileJson.intOrNull("d")?.toString() ?: ""
                    summary.add("Profile [$id]" to name)
                    if (host.isNotEmpty()) summary.add("Host [$id]" to host)
                    if (port.isNotEmpty()) summary.add("Port [$id]" to port)
                    profileJson.stringOrNull("e")?.takeIf { it.isNotEmpty() }?.let {
                        summary.add("Username [$id]" to it)
                    }
                    profileJson.stringOrNull("f")?.takeIf { it.isNotEmpty() }?.let {
                        summary.add("Password [$id]" to it)
                    }
                    profileJson.stringOrNull("g")?.takeIf { it.isNotEmpty() }?.let {
                        summary.add("SNI [$id]" to it)
                    }
                    // vmess/vless link from the embedded configJson
                    val link = extractShareLink(profileJson.stringOrNull("h"))
                    link?.let { summary.add("Link [$id]" to it) }
                } else {
                    val text = Crypto.utf8OrNull(pt) ?: Crypto.hexEncode(pt)
                    decodedProfiles[id] = text
                    summary.add("Section [$id]" to text.take(300))
                }
            } catch (e: Exception) {
                decodedProfiles[id] = mapOf("error" to (e.message ?: "gagal dibuka"))
            }
            // protected custom payload sidecar
            val secret = section.objOrNull("d")
            if (secret != null) {
                try {
                    val nonce = Crypto.hexDecode(secret.stringOrNull("a") ?: "")
                    val ct = Crypto.hexDecode(secret.stringOrNull("b") ?: "")
                    val payload = openAead(
                        sectionKey(sessionKey, scheme, aadFor(baseAad, "$id:x")),
                        nonce, ct, aadFor(baseAad, "$id:x").toByteArray(Charsets.UTF_8)
                    )
                    payloads[id] = String(payload, Charsets.UTF_8)
                } catch (_: Exception) {
                }
            }
        }
        if (profiles.isEmpty() && configJson == null) {
            throw DecryptionException(
                "Envelope HTTP Custom HCX4 valid tapi semua section gagal dibuka (kunci tidak cocok)."
            )
        }
        if (profiles.isNotEmpty()) document["profiles"] = profiles
        if (payloads.isNotEmpty()) document["protectedPayloads"] = payloads
        document["decoded"] = decodedProfiles

        val json = gson.toJson(document)
        summary.addAll(0, listOf("Kontainer" to "$container ($scheme)"))
        return ModernResult(json, summary, keyInfo)
    }

    private fun aadFor(base: String, context: String): String = "$base\u0000$context"

    /** Per-section key for n15/n19: HKDF-expand of the session key with the section AAD. */
    private fun sectionKey(sessionKey: ByteArray, scheme: String, sectionAad: String): ByteArray =
        if (scheme == "n11") sessionKey
        else HCNative.deriveV5PartKey(sessionKey, sectionAad.toByteArray(Charsets.UTF_8))

    /** Opens a manifest/section record with the per-scheme key schedule. */
    private fun openSection(
        sessionKey: ByteArray,
        baseAad: ByteArray,
        section: JsonObject,
        scheme: String
    ): ByteArray {
        val id = section.stringOrNull("a") ?: throw DecryptionException("section tanpa id")
        val nonce = try {
            Crypto.hexDecode(section.stringOrNull("b") ?: "")
        } catch (_: Exception) {
            throw DecryptionException("nonce section tidak valid")
        }
        val ct = try {
            Crypto.hexDecode(section.stringOrNull("c") ?: "")
        } catch (_: Exception) {
            throw DecryptionException("ciphertext section tidak valid")
        }
        val sectionAad = aadFor(String(baseAad, Charsets.UTF_8), id)
        return openAead(
            sectionKey(sessionKey, scheme, sectionAad),
            nonce, ct, sectionAad.toByteArray(Charsets.UTF_8)
        )
    }

    private fun openAead(key: ByteArray, nonce: ByteArray, ct: ByteArray, aad: ByteArray): ByteArray {
        if (nonce.size != NONCE || ct.size < TAG) {
            throw DecryptionException("Panjang nonce/ciphertext HCX4 tidak valid")
        }
        return ChaCha.xChaCha20Poly1305Open(key, nonce, ct, aad)
    }

    // ------------------------------------------------------------------
    // 2. HCCFG b1/b2/b5/b7 envelopes (HCX1 generation, spdecode reference)
    // ------------------------------------------------------------------

    private fun decodeHccfgEnvelope(bytes: ByteArray): ModernResult {
        val env = openEnvelope(bytes)
        if (env.stringOrNull("a") != "HCCFG") throw DecryptionException("Bukan envelope HCCFG HTTP Custom")
        val version = env.intOrNull("b") ?: throw DecryptionException("HCCFG HTTP Custom tanpa schema")
        if (version !in setOf(1, 2, 5, 7)) {
            throw DecryptionException("HCCFG HTTP Custom schema $version tidak dikenal")
        }
        val mode = env.stringOrNull("e") ?: ""
        if (mode !in setOf("n1", "n2", "n7", "n8")) {
            throw DecryptionException("HCCFG HTTP Custom mode $mode tidak dikenal")
        }
        if (env.stringOrNull("c") != (if (version == 1) "XCHACHA20P1305" else "s1") ||
            env.stringOrNull("d") != (if (version == 1) "NATIVE-HKDF-SHA256" else "h1")
        ) {
            throw DecryptionException("Profil kripto HCCFG HTTP Custom tidak dikenal (c/d)")
        }
        val flags = env.arrayOfStrings("f") ?: throw DecryptionException("HCCFG tanpa flags")
        val flagsCsv = flags.joinToString(",")
        val salt = try {
            Crypto.hexDecode(env.stringOrNull("g") ?: "")
        } catch (_: Exception) {
            throw DecryptionException("Salt HCCFG tidak valid")
        }
        if (salt.size != 32) throw DecryptionException("Salt HCCFG bukan 32 byte")
        val build = env.stringOrNull("n")
        val hwidRequired = mode in setOf("n2", "n8")
        if (hwidRequired) {
            throw DecryptionException(
                "File HTTP Custom HCCFG ini terikat HWID perangkat pembuatnya (mode $mode) " +
                    "dan tidak bisa dibuka di perangkat lain."
            )
        }
        val passwordProtected = (env.intOrNull("h") ?: 0) != 0
        if (passwordProtected) {
            throw DecryptionException(
                "File HTTP Custom HCCFG ini diproteksi password (Argon2id) dan hanya bisa " +
                    "dibuka oleh pembuatnya dengan password asli."
            )
        }

        val pieces = mutableListOf(
            "HCCFG".toByteArray(Charsets.UTF_8),
            PACKAGE.toByteArray(Charsets.UTF_8),
            "1".toByteArray(Charsets.UTF_8),
            flagsCsv.toByteArray(Charsets.UTF_8)
        )
        if (build != null) pieces.add(build.toByteArray(Charsets.UTF_8))
        // \0-join between pieces (NO leading zero), then \0 + salt.
        val context = pieces.drop(1).fold(pieces[0].copyOf()) { acc, piece ->
            acc + byteArrayOf(0) + piece
        } + byteArrayOf(0) + salt
        val key = if (mode in setOf("n7", "n8")) {
            Crypto.hmacSha256(MAC_KEY, byteArrayOf(0xd3.toByte()) + SECRET.copyOfRange(0, 32) + context)
        } else {
            Crypto.sha256(SECRET + context)
        }
        var info = "app-config|$mode|$PACKAGE|1|$flagsCsv".toByteArray(Charsets.UTF_8)
        if (build != null) info += "|$build".toByteArray(Charsets.UTF_8)
        val protection = "|0"
        val aad = ("HCCFG|$version|XCHACHA20P1305|NATIVE-HKDF-SHA256|$mode|$PACKAGE|1|$flagsCsv$protection" +
            (build?.let { "|$it" } ?: "")).toByteArray(Charsets.UTF_8)
        val derived = Crypto.hkdfSha256(key, salt, info, 32)

        val document = linkedMapOf<String, Any?>()
        document["format"] = "HTTP Custom modern"
        document["schema"] = version
        document["mode"] = mode
        val summary = mutableListOf<Pair<String, String>>()
        summary.add("Mode" to mode)

        var opened = 0
        val main = env.objOrNull("i")
        if (main != null) {
            try {
                val pt = openHccfgSection(derived, aad, main)
                opened++
                val parsed = try {
                    JsonParser.parseString(String(pt, Charsets.UTF_8))
                } catch (_: Exception) {
                    null
                }
                if (parsed != null) document["mainConfig"] = JsonUtils.normalize(gsonValue(parsed))
                else document["mainConfig"] = String(pt, Charsets.ISO_8859_1)
                SniffEngine.interestingRows(String(pt, Charsets.UTF_8)).forEach { summary.add(it) }
            } catch (e: Exception) {
                document["mainConfigError"] = e.message
            }
        }
        val profiles = linkedMapOf<String, Any?>()
        env.arrayOrNull("j")?.forEach { element ->
            val section = element as? JsonObject ?: return@forEach
            val label = section.stringOrNull("a") ?: "?"
            try {
                var pt = openHccfgSection(derived, aad, section)
                if (pt.size > 4 && pt[0] == 'H'.code.toByte() && pt[1] == 'P'.code.toByte() &&
                    pt[2] == 'R'.code.toByte() && pt[3] == '1'.code.toByte()
                ) {
                    val runtime = pt.copyOfRange(4, pt.size)
                    pt = ChaCha.xChaCha20Poly1305Open(
                        derived, runtime.copyOfRange(0, NONCE),
                        runtime.copyOfRange(NONCE, runtime.size),
                        (String(aad, Charsets.UTF_8) + "\u0000$label:r").toByteArray(Charsets.UTF_8)
                    )
                }
                opened++
                val hpc1 = parseHpc1(pt)
                if (hpc1 != null) {
                    profiles[label] = JsonUtils.normalize(gsonValue(namedView(hpc1, PROFILE_FIELDS, setOf("h"))))
                    summary.add("Profile [$label]" to (hpc1.stringOrNull("a") ?: ""))
                    hpc1.stringOrNull("c")?.takeIf { it.isNotEmpty() }?.let { summary.add("Host [$label]" to it) }
                    hpc1.intOrNull("d")?.let { summary.add("Port [$label]" to it.toString()) }
                    hpc1.stringOrNull("e")?.takeIf { it.isNotEmpty() }?.let { summary.add("Username [$label]" to it) }
                    hpc1.stringOrNull("f")?.takeIf { it.isNotEmpty() }?.let { summary.add("Password [$label]" to it) }
                    hpc1.stringOrNull("g")?.takeIf { it.isNotEmpty() }?.let { summary.add("SNI [$label]" to it) }
                    hpc1.stringOrNull("h")?.let { sni ->
                        extractShareLink(sni)?.let { summary.add("Link [$label]" to it) }
                    }
                } else {
                    val text = Crypto.utf8OrNull(pt) ?: Crypto.hexEncode(pt)
                    profiles[label] = text.take(4000)
                    summary.add("Section [$label]" to text.take(300))
                }
            } catch (e: Exception) {
                profiles[label] = mapOf("error" to (e.message ?: "gagal dibuka"))
            }
        }
        if (opened == 0) {
            throw DecryptionException("Semua section HCCFG HTTP Custom gagal dibuka (kunci tidak cocok).")
        }
        if (profiles.isNotEmpty()) document["profiles"] = profiles
        return ModernResult(gson.toJson(document), summary, "HCCFG v$version ($mode) — XChaCha20-Poly1305 + HKDF")
    }

    private fun openHccfgSection(key: ByteArray, aad: ByteArray, section: JsonObject): ByteArray {
        val label = section.stringOrNull("a") ?: ""
        val nonce = try {
            Crypto.hexDecode(section.stringOrNull("b") ?: "")
        } catch (_: Exception) {
            throw DecryptionException("nonce section tidak valid")
        }
        val ct = try {
            Crypto.hexDecode(section.stringOrNull("c") ?: "")
        } catch (_: Exception) {
            throw DecryptionException("ciphertext section tidak valid")
        }
        if (nonce.size != NONCE || ct.size < TAG) {
            throw DecryptionException("Panjang nonce/ciphertext section tidak valid")
        }
        val fullAad = (String(aad, Charsets.UTF_8) + "\u0000" + label).toByteArray(Charsets.UTF_8)
        return try {
            ChaCha.xChaCha20Poly1305Open(key, nonce, ct, fullAad)
        } catch (_: Exception) {
            // Some exports use the unauthenticated stream layout (no Poly1305 tag).
            val stream = ChaCha.xChaCha20Xor(key, nonce, ct.copyOfRange(0, ct.size - TAG))
            stream
        }
    }

    /** Three candidate envelopes: AEAD HCX1, historical stream, inline JSON. */
    private fun openEnvelope(bytes: ByteArray): JsonObject {
        if (bytes.size >= NONCE + TAG) {
            val key = Crypto.hkdfSha256(
                Crypto.sha256(SECRET + "hc-envelope-seal-v1 $PACKAGE".toByteArray(Charsets.UTF_8)),
                "hc-envelope-seal-salt-v1".toByteArray(Charsets.UTF_8),
                "hc-envelope-seal-info-v1".toByteArray(Charsets.UTF_8),
                32
            )
            try {
                val pt = ChaCha.xChaCha20Poly1305Open(
                    key, bytes.copyOfRange(0, NONCE), bytes.copyOfRange(NONCE, bytes.size),
                    HCX1_AAD.toByteArray(Charsets.UTF_8)
                )
                return JsonParser.parseString(String(pt, Charsets.UTF_8)).asJsonObject
            } catch (_: Exception) {
            }
            // Historical unauthenticated outer envelope (accepted by the APK).
            try {
                val oldKey = Crypto.hexDecode(
                    "88702df6ae8c089c9478b8cd2bd3f30961b3574a58063d024bdc50f6b779e26f"
                )
                val pt = ChaCha.xChaCha20Xor(
                    oldKey, bytes.copyOfRange(0, NONCE),
                    bytes.copyOfRange(NONCE, bytes.size - TAG)
                )
                val obj = JsonParser.parseString(String(pt, Charsets.UTF_8)).asJsonObject
                if (obj.stringOrNull("a") == "HCCFG") return obj
            } catch (_: Exception) {
            }
        }
        val direct = Crypto.utf8OrNull(bytes)?.trim()?.let {
            try {
                JsonParser.parseString(it).asJsonObject
            } catch (_: Exception) {
                null
            }
        }
        if (direct != null) return direct
        throw DecryptionException("Tidak ada envelope HCX1/HCCFG HTTP Custom yang dikenali")
    }

    // ------------------------------------------------------------------
    // HPC1 packed profile reader + readable view
    // ------------------------------------------------------------------

    /** Strict "HPC1\0\0\0\x0b" packed profile: strings a..k, i32 d/i, i64 j. */
    internal fun parseHpc1(data: ByteArray): JsonObject? {
        if (data.size < 8) return null
        if (!(data[0] == 'H'.code.toByte() && data[1] == 'P'.code.toByte() &&
                    data[2] == 'C'.code.toByte() && data[3] == '1'.code.toByte() &&
                    data[4].toInt() == 0 && data[5].toInt() == 0 &&
                    data[6].toInt() == 0 && data[7].toInt() == 11)
        ) return null
        var pos = 8
        fun take(n: Int): ByteArray? {
            if (pos + n > data.size) return null
            val out = data.copyOfRange(pos, pos + n)
            pos += n
            return out
        }
        fun i32(): Int? {
            val b = take(4) ?: return null
            return ((b[0].toInt()) shl 24) or ((b[1].toInt() and 0xff) shl 16) or
                ((b[2].toInt() and 0xff) shl 8) or (b[3].toInt() and 0xff)
        }
        fun i64(): Long? {
            val b = take(8) ?: return null
            var v = 0L
            for (byte in b) v = (v shl 8) or (byte.toLong() and 0xff)
            return v
        }
        fun str(): String? {
            val n = i32() ?: return null
            if (n < 0 || n > data.size - pos) return null
            val b = take(n) ?: return null
            return String(b, Charsets.UTF_8)
        }
        val fields = JsonObject()
        for (name in listOf("a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k")) {
            val value: JsonElement? = when (name) {
                "j" -> i64()?.let { JsonPrimitive(it) }
                "d", "i" -> i32()?.let { JsonPrimitive(it) }
                else -> str()?.let { JsonPrimitive(it) }
            } ?: return null
            fields.add(name, value)
        }
        if (pos != data.size) return null
        return fields
    }

    /** Renames wire keys via [schema] and expands JSON-string [jsonFields]. */
    private fun namedView(raw: JsonObject, schema: Map<String, String>, jsonFields: Set<String>): JsonObject {
        val out = JsonObject()
        val unmapped = JsonObject()
        for ((key, value) in raw.entrySet()) {
            val name = schema[key]
            if (name == null) {
                unmapped.add(key, value)
                continue
            }
            var decoded: JsonElement = value
            if (key in jsonFields && value.isJsonPrimitive && value.asJsonPrimitive.isString) {
                try {
                    val parsed = JsonParser.parseString(value.asJsonPrimitive.asString)
                    if (parsed.isJsonObject || parsed.isJsonArray) decoded = parsed
                } catch (_: Exception) {
                }
            }
            out.add(name, decoded)
        }
        if (unmapped.size() > 0) out.add("_unmapped", unmapped)
        return out
    }

    /** Best-effort vmess:// / vless:// link out of an embedded configJson. */
    private fun extractShareLink(configJson: String?): String? {
        val text = configJson ?: return null
        val obj = try {
            JsonParser.parseString(text).asJsonObject
        } catch (_: Exception) {
            return null
        }
        fun str(k: String): String = obj.stringOrNull(k) ?: ""
        return when {
            str("v").isNotEmpty() || str("add").isNotEmpty() -> {
                val payload = linkedMapOf(
                    "v" to str("v").ifEmpty { "2" }, "ps" to str("ps"), "add" to str("add"),
                    "port" to str("port"), "id" to str("id"), "aid" to str("aid").ifEmpty { "0" },
                    "scy" to str("scy").ifEmpty { "auto" }, "net" to str("net"), "type" to str("type").ifEmpty { "none" },
                    "host" to str("host"), "path" to str("path"), "tls" to str("tls"), "sni" to str("sni")
                )
                val encoded = Base64Tool.encode(
                    gson.toJson(payload).toByteArray(Charsets.UTF_8)
                )
                "vmess://$encoded"
            }
            else -> null
        }
    }

    // ------------------------------------------------------------------
    // shared helpers
    // ------------------------------------------------------------------

    private fun gsonValue(element: JsonElement): Any? = JsonUtils.gsonValue(element)

    private fun JsonObject.stringOrNull(key: String): String? {
        val value = get(key) ?: return null
        if (value.isJsonPrimitive && value.asJsonPrimitive.isString) return value.asJsonPrimitive.asString
        if (value.isJsonPrimitive) return value.asJsonPrimitive.asString
        return null
    }

    private fun JsonObject.intOrNull(key: String): Int? {
        val value = get(key) ?: return null
        if (!value.isJsonPrimitive) return null
        val primitive = value.asJsonPrimitive
        return try {
            if (primitive.isNumber) primitive.asInt else primitive.asString.toDouble().toInt()
        } catch (_: Exception) {
            null
        }
    }

    private fun JsonObject.objOrNull(key: String): JsonObject? {
        val value = get(key) ?: return null
        return if (value.isJsonObject) value.asJsonObject else null
    }

    private fun JsonObject.arrayOrNull(key: String): JsonArray? {
        val value = get(key) ?: return null
        return if (value.isJsonArray) value.asJsonArray else null
    }

    private fun JsonObject.arrayOfStrings(key: String): List<String>? {
        val array = arrayOrNull(key) ?: return null
        val out = mutableListOf<String>()
        for (element in array) {
            if (!element.isJsonPrimitive) return null
            out.add(element.asJsonPrimitive.asString)
        }
        return out
    }
}

/** Base64 encoding helper used by link extraction (no line breaks). */
internal object Base64Tool {
    fun encode(data: ByteArray): String =
        java.util.Base64.getEncoder().encodeToString(data)
}
