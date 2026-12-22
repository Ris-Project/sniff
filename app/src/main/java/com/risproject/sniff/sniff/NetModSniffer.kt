package com.risproject.sniff.sniff

import com.google.gson.GsonBuilder
import com.google.gson.JsonParser
import java.net.URLDecoder

/**
 * NetMod (.nm) sniffer.
 *
 * The container is Base64 (standard or URL-safe) of AES-128-ECB blocks whose
 * raw ASCII app keys are known; plaintext uses PKCS7 padding. The result is
 * usually a JSON document or an nm-*:// link payload (nm-trojan://,
 * nm-vless://, nm-vmess://, ...). URI payloads are broken down into
 * protocol/host/port/user/password/params rows.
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
        var linkScheme = ""
        if (text.startsWith("nm-", ignoreCase = true) && "://" in text) {
            // Payload links look like nm-xxxx://<base64> — take the part after ://
            linkScheme = text.substringBefore("://").substringAfter("nm-", "").lowercase()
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
                Crypto.aesEcbDecryptNoPad(keyStr.toByteArray(Charsets.ISO_8859_1), ct)
            } catch (_: Exception) {
                continue
            }
            val unpadded = Crypto.stripPkcs7(plain) ?: continue
            val result = unpadded.toString(Charsets.UTF_8)
            if ('\uFFFD' in result) continue

            val fullUri = if (linkScheme.isNotEmpty() && !result.contains("://")) {
                "$linkScheme://$result"
            } else {
                result
            }

            val prettyJson: String
            var summary: MutableList<Pair<String, String>>
            val parsedElement = try {
                JsonParser.parseString(result)
            } catch (_: Exception) {
                null
            }
            val asJson = parsedElement != null && (parsedElement.isJsonObject || parsedElement.isJsonArray)
            if (asJson) {
                prettyJson = gson.toJson(parsedElement)
                summary = SniffEngine.interestingRows(prettyJson).toMutableList()
                if (summary.isEmpty()) summary.add("content" to result.take(220))
            } else if ("://" in fullUri) {
                summary = uriRows(fullUri).toMutableList()
                prettyJson = gson.toJson(linkedMapOf("format" to "NetMod VPN", "link" to fullUri))
            } else {
                summary = mutableListOf("content" to result.take(220))
                prettyJson = gson.toJson(linkedMapOf("format" to "NetMod VPN", "content" to result))
            }

            return SniffOutcome(
                ok = true,
                formatName = "NetMod VPN (.nm)",
                fileName = fileName,
                sizeBytes = bytes.size,
                keyInfo = "AES-128-ECB (kunci: $keyStr)",
                summary = summary,
                prettyJson = prettyJson
            )
        }
        throw DecryptionException(
            "Tidak ada kunci NetMod yang cocok (padding PKCS7 tidak valid)."
        )
    }

    private fun uriRows(uri: String): List<Pair<String, String>> {
        val rows = mutableListOf<Pair<String, String>>()
        val scheme = uri.substringBefore("://")
        rows.add("protocol" to scheme)
        var rest = uri.substringAfter("://")
        val query = if ("?" in rest) rest.substringAfter("?") else ""
        if (query.isNotEmpty()) rest = rest.substringBefore("?")
        if ("#" in rest) rest = rest.substringBefore("#")

        if ("@" in rest) {
            val userinfo = rest.substringBefore("@")
            rest = rest.substringAfter("@")
            val user = userinfo.substringBefore(":")
            val pass = userinfo.substringAfter(":", "")
            if (user.isNotEmpty()) rows.add("username" to safeUrlDecode(user))
            if (pass.isNotEmpty()) rows.add("password" to safeUrlDecode(pass))
        }

        val host = rest.substringBefore(":").substringBefore("/")
        val port = if (":" in rest) rest.substringAfter(":").substringBefore("/").trim() else ""
        if (host.isNotEmpty()) rows.add("host" to host)
        if (port.isNotEmpty() && port.all { it.isDigit() }) rows.add("port" to port)

        if (query.isNotEmpty()) {
            for (param in query.split("&")) {
                if (param.isEmpty()) continue
                val key = param.substringBefore("=")
                val value = param.substringAfter("=", "")
                if (key.isNotEmpty() && value.isNotEmpty()) {
                    rows.add(key to safeUrlDecode(value))
                }
            }
        }
        return rows
    }

    private fun safeUrlDecode(value: String): String = try {
        URLDecoder.decode(value, "UTF-8")
    } catch (_: Exception) {
        value
    }
}
