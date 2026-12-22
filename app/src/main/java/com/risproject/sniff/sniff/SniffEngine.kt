package com.risproject.sniff.sniff

import com.google.gson.GsonBuilder
import com.google.gson.JsonParser

/**
 * Dispatches a sniffed file to the right decryptor. The extension selects the
 * order; unknown extensions simply try every sniffer until one succeeds. When
 * every decryptor fails, a last-resort plain-text/base64 pass runs so that
 * unencrypted configs are still displayed instead of an error.
 */
object SniffEngine {

    private val HC_LEGACY = HttpCustomSniffer()
    private val HC_X = HttpCustomXSniffer()
    private val DARK = DarkTunnelSniffer()
    private val ZIV = ZivSniffer()
    private val NM = NetModSniffer()
    private val EHI = EhiSniffer()
    private val HAT = HatSniffer()
    private val TLS = TlsSniffer()
    private val V2BOX = V2BoxSniffer()
    private val SLIP = SlipNetSniffer()
    private val BPF = BpfSniffer()

    /** Keys shown in the summary card, in the order they appear. */
    private val INTERESTING = Regex(
        "(?i)payload|proxy|sni|host|address|server|port|user|pass|uuid|expire|expired|note|banned|auth|type|protocol"
    )

    private fun allSniffers(): List<Pair<String, (ByteArray, String) -> SniffOutcome>> = listOf(
        "hc" to { b, f -> HC_LEGACY.sniff(b, f) },
        "hcx" to { b, f -> HC_X.sniff(b, f) },
        "ehi" to { b, f -> EHI.sniff(b, f) },
        "dark" to { b, f -> DARK.sniff(b, f) },
        "nm" to { b, f -> NM.sniff(b, f) },
        "ziv" to { b, f -> ZIV.sniff(b, f) },
        "hat" to { b, f -> HAT.sniff(b, f) },
        "tls" to { b, f -> TLS.sniff(b, f) },
        "v2box" to { b, f -> V2BOX.sniff(b, f) },
        "slip" to { b, f -> SLIP.sniff(b, f) },
        "bpf" to { b, f -> BPF.sniff(b, f) }
    )

    private fun orderFor(ext: String): List<String> = when (ext) {
        "hc" -> listOf("hc", "hcx", "dark", "nm", "ziv", "ehi", "hat", "tls", "v2box", "slip", "bpf")
        "ehi" -> listOf("ehi", "hc", "hcx", "dark", "nm", "ziv", "hat", "tls", "v2box", "slip", "bpf")
        "dark" -> listOf("dark", "hcx", "hc", "nm", "ziv", "ehi", "hat", "tls", "v2box", "slip", "bpf")
        "ziv" -> listOf("ziv", "dark", "hcx", "hc", "nm", "ehi", "hat", "tls", "v2box", "slip", "bpf")
        "nm" -> listOf("nm", "hcx", "hc", "dark", "ziv", "ehi", "hat", "tls", "v2box", "slip", "bpf")
        "hat" -> listOf("hat", "hc", "hcx", "dark", "nm", "ziv", "ehi", "tls", "v2box", "slip", "bpf")
        "tls" -> listOf("tls", "hat", "hc", "hcx", "dark", "nm", "ziv", "ehi", "v2box", "slip", "bpf")
        "v2box" -> listOf("v2box", "bpf", "slip", "tls", "hat", "ehi", "ziv", "nm", "dark", "hcx", "hc")
        "slip" -> listOf("slip", "bpf", "v2box", "tls", "hat", "ehi", "ziv", "nm", "dark", "hcx", "hc")
        "bpf" -> listOf("bpf", "v2box", "slip", "tls", "hat", "ehi", "ziv", "nm", "dark", "hcx", "hc")
        else -> listOf("nm", "hc", "hcx", "dark", "ziv", "ehi", "hat", "tls", "v2box", "slip", "bpf")
    }

    fun sniff(bytes: ByteArray, fileName: String): SniffOutcome {
        val ext = fileName.substringAfterLast('.', "").lowercase()

        var lastMessage = "Format file tidak didukung."
        val order = orderFor(ext)
        val tried = mutableSetOf<String>()
        for (which in order) {
            if (!tried.add(which)) continue
            val handler = allSniffers().firstOrNull { it.first == which }?.second ?: continue
            try {
                return handler(bytes, fileName)
            } catch (e: DecryptionException) {
                lastMessage = e.message ?: lastMessage
            } catch (e: Exception) {
                lastMessage = e.message ?: lastMessage
            }
        }

        // Last resort: maybe the file is simply not encrypted.
        sniffPlain(bytes, fileName)?.let { return it }

        return SniffOutcome(
            ok = false,
            formatName = "Tidak dikenali",
            fileName = fileName,
            sizeBytes = bytes.size,
            message = "$lastMessage\n\nFormat yang didukung: .hc (lama + HCX1/HCCFG), .ehi, .dark, " +
                ".ziv, .nm, .hat, .tls, .v2box, .slip, .bpf. File mungkin dibuat app versi " +
                "lebih baru, diproteksi password/HWID, atau format lain lagi.",
            rawPreview = Crypto.rawPreview(bytes)
        )
    }

    /**
     * Plain-content fallback: pretty-prints unencrypted JSON, tunnel share
     * links, or base64-wrapped text so nothing "looks broken" to the user.
     */
    private fun sniffPlain(bytes: ByteArray, fileName: String): SniffOutcome? {
        val gson = GsonBuilder().setPrettyPrinting().disableHtmlEscaping().create()

        fun plainOutcome(label: String, text: String, keyInfo: String): SniffOutcome {
            val trimmed = text.trim()
            val summary: List<Pair<String, String>> =
                if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
                    interestingRows(trimmed)
                } else {
                    listOf("content" to trimmed.take(220))
                }
            val pretty = try {
                if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
                    gson.toJson(JsonParser.parseString(trimmed))
                } else {
                    gson.toJson(linkedMapOf("format" to label, "content" to trimmed.take(6000)))
                }
            } catch (_: Exception) {
                gson.toJson(linkedMapOf("format" to label, "content" to trimmed.take(6000)))
            }
            return SniffOutcome(
                ok = true,
                formatName = label,
                fileName = fileName,
                sizeBytes = bytes.size,
                keyInfo = keyInfo,
                summary = summary,
                prettyJson = pretty
            )
        }

        val text = Crypto.utf8OrNull(bytes)
        if (text != null && text.isNotBlank()) {
            val trimmed = text.trim()
            if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
                try {
                    JsonParser.parseString(trimmed)
                    return plainOutcome("JSON biasa (tidak terenkripsi)", trimmed, "Tanpa enkripsi")
                } catch (_: Exception) {
                    // not valid JSON after all
                }
            }
            if ("://" in trimmed || "@" in trimmed || "|" in trimmed) {
                return plainOutcome("Teks config (tidak terenkripsi)", trimmed, "Tanpa enkripsi")
            }
        }

        val b64Candidate = text?.trim()
        if (b64Candidate != null && b64Candidate.length > 16 &&
            b64Candidate.matches(Regex("[A-Za-z0-9+/_\\-=\\s]+"))
        ) {
            try {
                val decoded = Crypto.decodeBase64Flexible(b64Candidate)
                val inner = Crypto.utf8OrNull(decoded) ?: return null
                val innerTrim = inner.trim()
                if (innerTrim.startsWith("{") || "://" in innerTrim || "@" in innerTrim) {
                    return plainOutcome("Base64 → JSON/teks (tidak terenkripsi)", innerTrim, "Base64 saja, tanpa enkripsi")
                }
            } catch (_: Exception) {
                // not base64
            }
        }
        return null
    }

    /**
     * Flattens a JSON document into ordered rows and keeps only the keys that
     * look interesting (payload, host, port, user, password, ...).
     */
    fun interestingRows(json: String, limit: Int = 14): List<Pair<String, String>> {
        val rows = flattenJson(json)
        return rows.filter { (key, value) -> value.isNotBlank() && INTERESTING.containsMatchIn(key) }
            .let { if (it.size > limit) it.take(limit) else it }
    }

    private fun flattenJson(json: String): List<Pair<String, String>> {
        return try {
            flatten(JsonParser.parseString(json), "")
        } catch (_: Exception) {
            emptyList()
        }
    }

    private fun flatten(element: com.google.gson.JsonElement, prefix: String): List<Pair<String, String>> {
        return when {
            element.isJsonObject -> element.asJsonObject.entrySet().flatMap { (key, child) ->
                val path = if (prefix.isEmpty()) key else "$prefix.$key"
                flatten(child, path)
            }
            element.isJsonArray -> element.asJsonArray.mapIndexed { index, child ->
                flatten(child, "$prefix[$index]")
            }.flatten()
            element.isJsonNull -> emptyList()
            else -> listOf(prefix to element.asJsonPrimitive.asString)
        }
    }
}
