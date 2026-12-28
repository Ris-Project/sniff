package com.risproject.sniff.sniff

import com.google.gson.GsonBuilder
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import java.util.Base64

/**
 * V2Box export / locked profile (.v2box, v2box://locked=...) sniffer.
 *
 * The export is a JSON document with base64 ciphertext/nonce/tag fields that
 * decrypt with AES-256-GCM using the static app key (or SHA-256 of the
 * password for protected exports). Locked profile links carry plain base64
 * profile lines.
 */
class V2BoxSniffer {

    companion object {
        private const val MAGIC = "v2box_export"
        private const val STATIC_KEY = "V2BoxEncryptionKey2026_Secret!#%"
        private val gson = GsonBuilder().setPrettyPrinting().disableHtmlEscaping().create()
    }

    private fun base64Loose(value: String): ByteArray {
        val clean = value.trim()
        return try {
            Base64.getDecoder().decode(clean)
        } catch (_: Exception) {
            try {
                val noPad = clean.trimEnd('=')
                Base64.getDecoder().decode(noPad + "=".repeat((4 - noPad.length % 4) % 4))
            } catch (_: Exception) {
                val urlSafe = clean.replace('-', '+').replace('_', '/').trimEnd('=')
                Base64.getDecoder().decode(urlSafe + "=".repeat((4 - urlSafe.length % 4) % 4))
            }
        }
    }

    fun sniff(bytes: ByteArray, fileName: String): SniffOutcome {
        val text = bytes.toString(Charsets.UTF_8).trim()

        if (text.lowercase().startsWith("v2box://")) {
            val body = text.substring("v2box://".length)
            if (!body.startsWith("locked=")) {
                throw DecryptionException(
                    "Ini link install V2Box biasa, bukan profil terkunci (locked=)."
                )
            }
            val plain = try {
                String(base64Loose(body.substring("locked=".length)), Charsets.UTF_8)
            } catch (e: Exception) {
                throw DecryptionException("Isi link locked V2Box bukan base64 yang valid", e)
            }
            val lines = plain.split("\n", "\r\n").map { it.trim() }.filter { it.isNotEmpty() }
            val pretty = linkedMapOf<String, Any?>(
                "format" to "V2Box locked profile link",
                "profiles" to lines.size,
                "content" to lines
            )
            val json = gson.toJson(pretty)
            return SniffOutcome(
                ok = true,
                formatName = "V2Box locked link",
                fileName = fileName,
                sizeBytes = bytes.size,
                keyInfo = "Tanpa enkripsi (base64 saja)",
                summary = listOf("profiles" to lines.size.toString()),
                prettyJson = json
            )
        }

        val root = try {
            JsonParser.parseString(text).asJsonObject
        } catch (e: Exception) {
            throw DecryptionException("File V2Box bukan JSON export yang valid", e)
        }

        fun str(key: String): String? {
            val element = root.get(key)
            return if (element != null && element.isJsonPrimitive) element.asJsonPrimitive.asString else null
        }

        if (str("magic") != MAGIC) {
            throw DecryptionException("File V2Box tidak punya magic \"v2box_export\"")
        }
        val ciphertextField = str("ciphertext")
            ?: throw DecryptionException("Export V2Box tidak punya field ciphertext")
        val nonceField = str("nonce")
            ?: throw DecryptionException("Export V2Box tidak punya field nonce")
        val tagField = str("tag")
            ?: throw DecryptionException("Export V2Box tidak punya field tag")

        val nonce = base64Loose(nonceField)
        val tag = base64Loose(tagField)
        val ciphertext = base64Loose(ciphertextField)
        if (nonce.size != 12) throw DecryptionException("Nonce V2Box bukan 12 byte")
        if (tag.size != 16) throw DecryptionException("Tag V2Box bukan 16 byte")
        if (ciphertext.isEmpty()) throw DecryptionException("Ciphertext V2Box kosong")

        val passwordProtected = root.get("isPasswordProtected")?.isJsonPrimitive == true &&
            root.get("isPasswordProtected").asJsonPrimitive.asString.let {
            it == "true" || it == "1"
        }

        val key = if (passwordProtected) {
            // Without the user's password the export cannot be opened; the
            // static key is tried first in case the flag is wrong.
            tryStaticThenFail(root, nonce, ciphertext, tag)
        } else {
            STATIC_KEY.toByteArray(Charsets.ISO_8859_1)
        }

        val plain = try {
            Crypto.aesGcmDecrypt(key, nonce, ciphertext + tag)
        } catch (e: Exception) {
            throw DecryptionException(
                if (passwordProtected) "Password export V2Box salah atau file korup."
                else "Dekripsi export V2Box gagal (file korup).", e
            )
        }

        val payloadText = String(plain, Charsets.UTF_8)
        val pretty = linkedMapOf<String, Any?>()
        pretty["format"] = "V2Box export"
        pretty["version"] = root.get("version")?.toString() ?: ""
        pretty["passwordProtected"] = passwordProtected
        val payload = try {
            JsonParser.parseString(payloadText).asJsonObject
        } catch (_: Exception) {
            null
        }
        if (payload != null) {
            val configs = payload.getAsJsonArray("configs") ?: payload.getAsJsonArray("a")
            val raws = payload.getAsJsonObject("raws") ?: payload.getAsJsonObject("b")
            pretty["configCount"] = configs?.size() ?: 0
            pretty["rawCount"] = raws?.entrySet()?.size ?: 0
            pretty["payload"] = payload
        } else {
            pretty["payload"] = payloadText
        }
        val json = gson.toJson(pretty)

        return SniffOutcome(
            ok = true,
            formatName = "V2Box (.v2box)",
            fileName = fileName,
            sizeBytes = bytes.size,
            keyInfo = if (passwordProtected) "AES-256-GCM (password) — dibuka dengan kunci statis"
            else "AES-256-GCM (kunci statis app)",
            summary = SniffEngine.interestingRows(json),
            prettyJson = json
        )
    }

    private fun tryStaticThenFail(
        root: JsonObject,
        nonce: ByteArray,
        ciphertext: ByteArray,
        tag: ByteArray
    ): ByteArray {
        try {
            Crypto.aesGcmDecrypt(
                STATIC_KEY.toByteArray(Charsets.ISO_8859_1),
                nonce,
                ciphertext + tag
            )
            // Static key worked despite the password flag — caller reuses it.
            return STATIC_KEY.toByteArray(Charsets.ISO_8859_1)
        } catch (_: Exception) {
            throw DecryptionException(
                "Export V2Box ini diproteksi password dan tidak bisa dibuka tanpa passwordnya."
            )
        }
    }
}
