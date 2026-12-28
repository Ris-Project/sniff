package com.risproject.sniff.sniff

import com.google.gson.Gson
import com.google.gson.GsonBuilder
import com.google.gson.JsonParser

/**
 * Dispatches a sniffed file to the right decryptor. The extension selects the
 * order; unknown extensions simply try every sniffer until one succeeds. When
 * every decryptor fails, a last-resort plain-text/base64 pass runs so that
 * unencrypted configs are still displayed instead of an error.
 *
 * Two extra safeguards:
 * 1. Files that were re-saved through a text channel (binary bytes written as
 *    Latin-1 text and then UTF-8 encoded) are repaired and retried on every
 *    sniffer, so mojibake configs still open.
 * 2. The failure message is ALWAYS attributed to the sniffer matching the
 *    file extension — a failing .hc file never again reports the .bpf engine
 *    error that used to confuse users.
 */
object SniffEngine {

    private val HC_LEGACY = HttpCustomSniffer()
    private val HC_MODERN = HttpCustomModernSniffer()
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

    /** `key: value` / `key = value` line used by plain-text config files. */
    internal val KEY_VALUE_LINE = Regex("^([\\w .\\-]{2,40})\\s*[:=]\\s*(\\S.*)$", RegexOption.MULTILINE)

    private fun allSniffers(): List<Pair<String, (ByteArray, String) -> SniffOutcome>> = listOf(
        "hc" to { b, f -> HC_MODERN.sniff(b, f) },
        "hc-legacy" to { b, f -> HC_LEGACY.sniff(b, f) },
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
        "hc" -> listOf("hc", "hc-legacy", "hcx", "dark", "nm", "ziv", "ehi", "hat", "tls", "v2box", "slip", "bpf")
        "ehi" -> listOf("ehi", "hc", "hc-legacy", "hcx", "dark", "nm", "ziv", "hat", "tls", "v2box", "slip", "bpf")
        "dark" -> listOf("dark", "hc", "hcx", "hc-legacy", "nm", "ziv", "ehi", "hat", "tls", "v2box", "slip", "bpf")
        "ziv" -> listOf("ziv", "dark", "hc", "hcx", "hc-legacy", "nm", "ehi", "hat", "tls", "v2box", "slip", "bpf")
        "nm" -> listOf("nm", "hc", "hcx", "hc-legacy", "dark", "ziv", "ehi", "hat", "tls", "v2box", "slip", "bpf")
        "hat" -> listOf("hat", "hc", "hc-legacy", "hcx", "dark", "nm", "ziv", "ehi", "tls", "v2box", "slip", "bpf")
        "tls" -> listOf("tls", "hat", "hc", "hc-legacy", "hcx", "dark", "nm", "ziv", "ehi", "v2box", "slip", "bpf")
        "v2box" -> listOf("v2box", "bpf", "slip", "tls", "hat", "ehi", "ziv", "nm", "dark", "hcx", "hc-legacy", "hc")
        "slip" -> listOf("slip", "bpf", "v2box", "tls", "hat", "ehi", "ziv", "nm", "dark", "hcx", "hc-legacy", "hc")
        "bpf" -> listOf("bpf", "v2box", "slip", "tls", "hat", "ehi", "ziv", "nm", "dark", "hcx", "hc-legacy", "hc")
        else -> listOf("nm", "hc", "hc-legacy", "hcx", "dark", "ziv", "ehi", "hat", "tls", "v2box", "slip", "bpf")
    }

    fun sniff(bytes: ByteArray, fileName: String): SniffOutcome {
        var dotIndex = fileName.lastIndexOf('.')
        var ext = if (dotIndex == -1) "" else fileName.substring(dotIndex + 1).lowercase()
        // Ekstensi ganda: config.ktr.txt → perlakukan sebagai .ktr (daftar
        // referensi memakai pola ".ktr dan .ktr.txt").
        if (ext == "txt" && dotIndex > 0) {
            val dot2 = fileName.substring(0, dotIndex).lastIndexOf('.')
            val inner = if (dot2 >= 0) fileName.substring(dot2 + 1, dotIndex).lowercase() else ""
            if (FileFormats.appForExt(inner) != null) ext = inner
        }
        val order = orderFor(ext)
        val extLabel = FileFormats.fileLabelForExt(ext)

        val attempts = buildList {
            add(bytes)
            repairMojibake(bytes)?.let { repaired ->
                if (!repaired.contentEquals(bytes)) add(repaired)
            }
        }

        var primaryError: String? = null
        var passwordError: String? = null
        val tried = linkedSetOf<String>()
        for ((attemptIndex, candidate) in attempts.withIndex()) {
            val triedThisPass = linkedSetOf<String>()
            for (which in order) {
                if (!triedThisPass.add(which)) continue
                tried.add(which)
                val handler = allSniffers().firstOrNull { it.first == which }?.second ?: continue
                try {
                    return finish(handler(candidate, fileName))
                } catch (e: DecryptionException) {
                    if (attemptIndex == 0 && primaryError == null) primaryError = e.message
                    if (passwordError == null && e.message?.contains(
                            "Export V2Box ini diproteksi password", ignoreCase = true) == true
                    ) passwordError = e.message
                } catch (e: Exception) {
                    if (attemptIndex == 0 && primaryError == null) primaryError = e.message
                }
            }

            // Last resort: maybe the file is simply not encrypted. KECUALI file
            // yang terdeteksi diproteksi password user — isi terenkripsi tidak
            // boleh bocor sebagai "JSON biasa".
            sniffPlain(candidate, fileName, extLabel)?.let { plain ->
                if (passwordError == null) return finish(plain)
                return SniffOutcome(
                    ok = false,
                    formatName = "Tidak dikenali",
                    fileName = fileName,
                    sizeBytes = bytes.size,
                    message = passwordError,
                    rawPreview = null
                )
            }
        }

        val repairNote = if (attempts.size > 1) {
            "\n\nFile juga sudah dicoba lagi setelah perbaikan encoding (mojibake) — hasilnya sama."
        } else ""
        return SniffOutcome(
            ok = false,
            formatName = "Tidak dikenali",
            fileName = fileName,
            sizeBytes = bytes.size,
            message = (primaryError ?: "Format file tidak didukung.") +
                "\n\nSemua mesin dekripsi sudah dicoba satu per satu: " +
                tried.joinToString(", ") +
                repairNote +
                "\n\nFormat yang didukung: .hc (modern HCX4/n11/n15/n19 + legacy + CJK-AES), " +
                ".ehi, .dark/.dt, .ziv, .nm, .hat, .tls, .v2box, .slip, .bpf, .ktr, .nad, " +
                ".xveon/.xvn, .npvs, .npvt, .1ftnl, .ssc, .sip, .tnl, .v2, .sa, .st, .rr, " +
                ".nx, .nv, .pkconfig, .cld, .kozel, .lwk, .ct, .idl — plus semua link/URI " +
                "(vmess, vless, trojan, ss, ssh, zivpn://, dark://, nad://, nm-*, dll). " +
                "File mungkin dibuat app versi lebih baru, diproteksi password/HWID, " +
                "atau format enkripsi lain lagi.",
            rawPreview = Crypto.rawPreview(bytes)
        )
    }

    /**
     * Setiap hasil sukses dibekali `accounts`: semua akun tunnel (vmess, ssh,
     * dll) menyatu jadi daftar baris siap salin. Ekstraksi tidak boleh pernah
     * menggagalkan sniff.
     */
    private fun finish(outcome: SniffOutcome): SniffOutcome {
        if (!outcome.ok) return outcome
        val accounts = try {
            AccountExtractor.extract(outcome)
        } catch (_: Exception) {
            emptyList()
        }
        return outcome.copy(accounts = accounts)
    }

    /**
     * Repairs a double-encoded file: binary bytes saved as Latin-1 text and
     * then UTF-8 encoded (the classic C2/C3 mojibake pattern that appears when
     * a config is sent as text instead of as a file). Returns null when the
     * bytes are not that pattern, so normal configs are never touched.
     */
    internal fun repairMojibake(bytes: ByteArray): ByteArray? {
        val text = Crypto.utf8OrNull(bytes) ?: return null
        if (text.isEmpty()) return null
        var high = 0
        val out = ByteArray(text.length)
        for ((index, ch) in text.withIndex()) {
            val code = ch.code
            if (code > 0xFF) return null // real CJK/Unicode text, not mojibake
            if (code >= 0x80) high++
            out[index] = code.toByte()
        }
        // A repair is only meaningful when the text actually carries Latin-1 range chars.
        if (high < text.length / 4) return null
        return out
    }

    /**
     * Plain-content fallback: pretty-prints unencrypted JSON, tunnel share
     * links, base64-wrapped text, or key:value config text.
     *
     * The gates are deliberately strict: a candidate must be mostly ASCII
     * printable AND have a real config structure (JSON object, share links,
     * `key: value` lines, `[crlf]` payloads). Encrypted blobs that happen to
     * survive a UTF-8 decode are full of mojibake and are rejected here, so
     * they can never again be presented as "Teks config (tidak terenkripsi)".
     *
     * extLabel = nama aplikasi dari ekstensi (mis. "KPN Tunnel Revolution
     * (.ktr)") — dipakai sebagai formatName supaya hasil menyebut aplikasi
     * aslinya sesuai daftar referensi.
     */
    private fun sniffPlain(bytes: ByteArray, fileName: String, extLabel: String? = null): SniffOutcome? {
        val gson = GsonBuilder().setPrettyPrinting().disableHtmlEscaping().create()

        val text = Crypto.utf8OrNull(bytes)
        if (text != null && text.isNotBlank() && Crypto.isMostlyAsciiPrintable(text)) {
            classifyPlainText(
                text.trim(), gson, base64Wrapped = false,
                fileName = fileName, sizeBytes = bytes.size, extLabel = extLabel
            )?.let { return it }
        }

        val b64Candidate = text?.trim()
        if (b64Candidate != null && b64Candidate.length > 16 &&
            b64Candidate.matches(Regex("[A-Za-z0-9+/_\\-=\\s]+"))
        ) {
            try {
                val decoded = Crypto.decodeBase64Flexible(b64Candidate)
                val inner = Crypto.utf8OrNull(decoded) ?: return null
                val innerTrim = inner.trim()
                if (innerTrim.isNotBlank() && Crypto.isMostlyAsciiPrintable(innerTrim)) {
                    classifyPlainText(
                        innerTrim, gson, base64Wrapped = true,
                        fileName = fileName, sizeBytes = bytes.size, extLabel = extLabel
                    )?.let { return it }
                }
            } catch (_: Exception) {
                // not base64
            }
        }
        return null
    }

    /** Structure detection shared by raw text and base64-decoded inner text. */
    private fun classifyPlainText(
        trimmed: String,
        gson: Gson,
        base64Wrapped: Boolean,
        fileName: String,
        sizeBytes: Int,
        extLabel: String? = null
    ): SniffOutcome? {
        // 1. JSON document
        if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
            try {
                JsonParser.parseString(trimmed)
                val prefix = if (base64Wrapped) "Base64 → JSON (tanpa enkripsi)" else "JSON biasa (tidak terenkripsi)"
                return plainJsonOutcome(trimmed, prefix, gson, fileName, sizeBytes, extLabel)
            } catch (_: Exception) {
                // not valid JSON after all
            }
        }

        // 2. Tunnel share links (vmess://, vless://, zivpn://, nad://, nm-*, ...)
        val links = ShareLinkParser.findLinks(trimmed)
        if (links.isNotEmpty()) return linkOutcome(links, trimmed, gson, fileName, sizeBytes, extLabel)

        // 3. key: value / key = value style config text (HTTP Injector style)
        val kvLines = KEY_VALUE_LINE.findAll(trimmed).toList()
        if (kvLines.size >= 2) {
            val rows = kvLines.take(60).map { match ->
                val key = match.groupValues[1].trim().lowercase().replace(' ', '_')
                key to match.groupValues[2].trim().take(4000)
            }
            val label =
                if (base64Wrapped) "Base64 → teks config (tanpa enkripsi)" else "Teks config (tidak terenkripsi)"
            return plainRowsOutcome(rows, trimmed, label, gson, fileName, sizeBytes, extLabel)
        }

        // 4. Raw payload text with [crlf] markers — baris key:value di sekitar
        //    payload (proxy:, sni:, user:, ...) ikut dirangkul.
        if (trimmed.contains("[crlf]", ignoreCase = true) || trimmed.contains("[lf]", ignoreCase = true)) {
            val rows = kvLines.take(20).map { match ->
                val key = match.groupValues[1].trim().lowercase().replace(' ', '_')
                key to match.groupValues[2].trim().take(4000)
            }.toMutableList()
            if (rows.none { it.first == "payload" }) rows.add("payload" to trimmed.take(600))
            val label =
                if (base64Wrapped) "Base64 → payload (tanpa enkripsi)" else "Payload mentah (tanpa enkripsi)"
            return plainRowsOutcome(rows, trimmed, label, gson, fileName, sizeBytes, extLabel)
        }
        return null
    }

    private fun plainJsonOutcome(
        json: String,
        label: String,
        gson: Gson,
        fileName: String,
        sizeBytes: Int,
        extLabel: String? = null
    ): SniffOutcome {
        val pretty = try {
            gson.toJson(JsonParser.parseString(json))
        } catch (_: Exception) {
            json
        }
        return SniffOutcome(
            ok = true,
            formatName = extLabel ?: label,
            fileName = fileName,
            sizeBytes = sizeBytes,
            keyInfo = "Tanpa enkripsi",
            summary = interestingRows(json),
            prettyJson = pretty,
            plainText = json.take(200_000)
        )
    }

    private fun linkOutcome(
        links: List<String>,
        fullText: String,
        gson: Gson,
        fileName: String,
        sizeBytes: Int,
        extLabel: String? = null
    ): SniffOutcome {
        val parsed = links.take(10).map { link ->
            val fields = ShareLinkParser.parseLink(link)
            linkedMapOf(
                "link" to link.take(400),
                *fields.map { it.first to it.second }.toTypedArray()
            )
        }
        val summary = mutableListOf<Pair<String, String>>()
        // Baris `key: value` lain di teks (ssh_host: ..., payload: ..., proxy: ...)
        // masuk duluan supaya akun SSH + detailnya ikut terkumpul di blok AKUN.
        val seenKeys = mutableSetOf<String>()
        var kvCount = 0
        for (match in KEY_VALUE_LINE.findAll(fullText)) {
            if (kvCount >= 60) break
            val key = match.groupValues[1].trim().lowercase().split(" ").joinToString("_")
            val value = match.groupValues[2].trim()
            if (value.isEmpty() || value.startsWith("//") || !seenKeys.add(key)) continue
            summary.add(key to value.take(400))
            kvCount += 1
        }
        parsed.firstOrNull()?.forEach { (key, value) ->
            if (key != "link" && seenKeys.add(key.lowercase())) {
                summary.add(key to value.take(300))
            }
        }
        if (links.size > 1) summary.add("jumlah link" to links.size.toString())

        val doc = linkedMapOf(
            "format" to ShareLinkParser.fileLabel(links),
            "jumlahLink" to links.size,
            "links" to parsed
        )
        val pretty = try {
            gson.toJson(doc)
        } catch (_: Exception) {
            fullText.take(6000)
        }
        return SniffOutcome(
            ok = true,
            formatName = extLabel ?: ShareLinkParser.fileLabel(links),
            fileName = fileName,
            sizeBytes = sizeBytes,
            keyInfo = "Tanpa enkripsi",
            summary = summary,
            prettyJson = pretty,
            plainText = fullText.take(200_000)
        )
    }

    private fun plainRowsOutcome(
        rows: List<Pair<String, String>>,
        fullText: String,
        label: String,
        gson: Gson,
        fileName: String,
        sizeBytes: Int,
        extLabel: String? = null
    ): SniffOutcome {
        val doc = linkedMapOf<String, Any?>("format" to (extLabel ?: label))
        rows.forEach { (key, value) ->
            val uniqueKey = if (doc.containsKey(key)) "$key (2)" else key
            doc[uniqueKey] = value
        }
        doc["content"] = fullText.take(20000)
        val pretty = try {
            gson.toJson(doc)
        } catch (_: Exception) {
            fullText.take(6000)
        }
        return SniffOutcome(
            ok = true,
            formatName = extLabel ?: label,
            fileName = fileName,
            sizeBytes = sizeBytes,
            keyInfo = "Tanpa enkripsi",
            summary = rows,
            prettyJson = pretty,
            plainText = fullText.take(200_000)
        )
    }

    /**
     * Flattens a JSON document into ordered rows. LENGKAP: baris menarik
     * (payload, host, port, user, password, ...) didahulukan, lalu SEMUA field
     * lain menyusul — tidak ada yang dibuang dari kartu hasil. Up to 200 rows.
     */
    fun interestingRows(json: String, limit: Int = 200): List<Pair<String, String>> {
        val rows = flattenJson(json).filter { (_, value) -> value.isNotBlank() }
        val interesting = rows.filter { (key, _) -> INTERESTING.containsMatchIn(key) }
        val rest = rows.filter { (key, _) -> !INTERESTING.containsMatchIn(key) }
        return (interesting + rest).take(limit)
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
