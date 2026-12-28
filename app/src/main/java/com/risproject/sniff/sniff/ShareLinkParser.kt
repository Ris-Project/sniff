package com.risproject.sniff.sniff

/**
 * Parses plain-text tunnel share links (vmess, vless, trojan, ss, ssr, ssh,
 * hysteria2, tuic, ...) so unencrypted configs are shown as neat field rows
 * instead of one long unreadable line.
 *
 * Every parser is defensive: any link that does not fully parse still shows
 * its raw form instead of throwing.
 */
object ShareLinkParser {

    private val LINK_REGEX = Regex(
        "(?i)\\b(vmess|vless|trojan|ss|ssr|ssh|sftp|socks|socks5|hysteria|hysteria2|hy2|tuic|juicity|naive|snell|mieru|v2box|nad|xveontunnel|xveon|xvn|npvt-ssh|1ftunnel|zivpn|tls|darktunnel|dark|dtunnel|dt|nxvpn|nv|klmpk)://[^\\s\"'<>]+|\\b(nm-[a-z0-9_-]+)://[^\\s\"'<>]+|\\b(nadia_sec_v2|nadia_sec_pw2|xvn1|svpn4|surya[a-z0-9_-]*):[^\\s\"'<>]+"
    )

    private val BOOLISH = Regex("^(1|true|yes)$")

    /**
     * Skema dari sebuah link: "://" atau titik dua (NADIA_SEC_V2:, svpn4:).
     */
    private fun schemeOf(link: String): String =
        if ("://" in link) link.substringBefore("://") else link.substringBefore(":")

    /** All raw share links found in [text], in order, deduplicated. */
    fun findLinks(text: String): List<String> =
        LINK_REGEX.findAll(text).map { it.value }.distinct().toList()

    /** Human label for the whole file, e.g. "Link vmess (3 link)". */
    fun fileLabel(links: List<String>): String {
        val schemes = links.map { schemeOf(it).lowercase() }.distinct()
        val schemePart = when {
            schemes.isEmpty() -> "tunnel"
            schemes.size == 1 -> schemes[0]
            else -> schemes.joinToString("/").take(24)
        }
        val count = if (links.size == 1) "" else " (${links.size} link)"
        return "Link $schemePart$count"
    }

    /** Parsed fields of one link, ordered; never empty. */
    fun parseLink(rawLink: String): List<Pair<String, String>> {
        val link = rawLink.trim()
        val scheme = schemeOf(link).lowercase()
        val rows: List<Pair<String, String>> = try {
            when (scheme) {
                "vmess" -> parseVmess(link)
                "vless" -> parseVlessFamily(link, passwordKey = "uuid")
                "trojan", "naive" -> parseVlessFamily(link, passwordKey = "password")
                "hysteria2", "hy2", "tuic", "juicity" -> parseVlessFamily(link, passwordKey = "password")
                "ss" -> parseSs(link)
                "ssr" -> parseSsr(link)
                "ssh", "sftp" -> parseSsh(link)
                "v2box", "nad", "nadia_sec_v2", "nadia_sec_pw2", "xveontunnel", "xveon", "xvn",
                "xvn1", "npvt-ssh", "1ftunnel", "zivpn", "tls", "darktunnel", "dark", "dtunnel",
                "dt", "svpn4", "nxvpn", "nv", "klmpk" -> parseCustomScheme(link)
                else ->
                    if (Regex("^nm-[a-z0-9_-]+$").matches(scheme) || Regex("^surya[a-z0-9_-]*$").matches(scheme)) {
                        parseCustomScheme(link)
                    } else {
                        parseGenericUri(link)
                    }
            }
        } catch (_: Exception) {
            emptyList()
        }
        if (rows.isNotEmpty()) return rows
        return listOf("raw" to link.take(300))
    }

    // ------------------------------------------------------------------
    // Skema kustom aplikasi tunnel: v2box://, nad://, NADIA_SEC_V2:, xveon://,
    // xvn1:, npvt-ssh://, 1ftunnel://, zivpn://, tls://, dark://, dtunnel://,
    // dt://, nm-*, svpn4:, surya://, nxvpn://, nv://, klmpk://. Isinya biasanya
    // JSON, base64 dari JSON/teks, atau parameter — dibuka berlapis-lapis
    // sampai dapat, semua field tampil.
    // ------------------------------------------------------------------

    private fun parseCustomScheme(link: String): List<Pair<String, String>> {
        val scheme = schemeOf(link).lowercase()
        val body = if ("://" in link) link.substringAfter("://") else link.substringAfter(":")
        val rows = linkedMapOf<String, String>()
        fun put(label: String, value: String?) {
            if (!value.isNullOrEmpty() && value.isNotBlank()) rows[label] = value.take(600)
        }

        put("app", FileFormats.appForLink(scheme) ?: scheme)
        put("protocol", scheme)

        val main = body.substringBefore("#").trim()
        val rawCandidates = mutableListOf(main)
        val urlDecoded = urlDecode(main)
        if (urlDecoded != main) rawCandidates.add(urlDecoded.trim())
        // Bentuk "param=BASE64" (mis. dark://initconfig=...) — coba bagian
        // setelah "=" pertama; query ?config=... → nilai param jadi kandidat.
        if ("=" in main && "&" !in main && "?" !in main) {
            rawCandidates.add(urlDecode(main.substringAfter("=", "")).trim())
        }
        if ("?" in main) {
            for (pair in main.substringAfter("?", "").split("&")) {
                val value = urlDecode(pair.substringAfter("=", missingDelimiterValue = ""))
                if (value.isNotBlank()) rawCandidates.add(value.trim())
            }
        }
        // Perluas satu tingkat: kandidat berbentuk base64 → teks aslinya.
        val candidates = mutableListOf<String>()
        for (candidate in rawCandidates) {
            if (candidate.isEmpty() || candidates.contains(candidate)) continue
            candidates.add(candidate)
            if (candidate.length > 8 && candidate.matches(Regex("[A-Za-z0-9+/_\\-=]+"))) {
                val inner = runCatching {
                    Crypto.utf8OrNull(Crypto.decodeBase64Flexible(candidate))
                }.getOrNull()?.trim()
                if (!inner.isNullOrEmpty() && !candidates.contains(inner)) candidates.add(inner)
            }
        }

        for (candidate in candidates) {
            // 1. JSON langsung
            if (candidate.startsWith("{") || candidate.startsWith("[")) {
                try {
                    com.google.gson.JsonParser.parseString(candidate)
                    val fields = SniffEngine.interestingRows(candidate, 60)
                    if (fields.isNotEmpty()) {
                        for ((key, value) in fields) {
                            if (key.lowercase() != "app" && key.lowercase() != "protocol") put(key, value)
                        }
                        return rows.toList()
                    }
                } catch (_: Exception) {
                    // bukan JSON — lanjut
                }
            }
            // 2. Baris key: value / key = value
            val kv = SniffEngine.KEY_VALUE_LINE.findAll(candidate).toList()
            if (kv.size >= 2) {
                val seen = mutableSetOf<String>()
                for (match in kv.take(60)) {
                    val key = match.groupValues[1].trim().lowercase().replace(' ', '_')
                    if (key == "app" || key == "protocol" || !seen.add(key)) continue
                    put(key, match.groupValues[2].trim())
                }
                return rows.toList()
            }
            // 3. Kandidat berbentuk link tunnel (hasil param config=...)
            if (Regex("^[a-z][a-z0-9_-]{1,30}://", RegexOption.IGNORE_CASE).containsMatchIn(candidate)) {
                put("config", candidate)
                return rows.toList()
            }
            // 4. Teks payload mentah ([crlf], snippet HTTP, dsb.)
            val lower = candidate.lowercase()
            if (lower.contains("[crlf]") || lower.contains("[lf]") || lower.contains("http")) {
                put("payload", candidate)
                return rows.toList()
            }
        }

        // 5. host:port@user:pass — bentuk NPVT-SSH (host:port di depan @)
        if (scheme == "npvt-ssh" && "@" in main) {
            val hostPort = main.substringBefore("@")
            val userInfo = main.substringAfter("@")
            put("address", stripBrackets(hostPort.substringBeforeLast(":")))
            val port = hostPort.substringAfterLast(":", missingDelimiterValue = "")
            if (port.isNotEmpty()) put("port", port)
            put("user", urlDecode(userInfo.substringBefore(":")).take(200))
            val pass = userInfo.substringAfter(":", missingDelimiterValue = "")
            if (pass.isNotEmpty()) put("password", urlDecode(pass).take(400))
            return rows.toList()
        }
        // 5b. user:pass@host:port
        if ("@" in main && Regex(":\\d+").containsMatchIn(main)) {
            val userInfo = main.substringBefore("@")
            val hostPort = main.substringAfterLast("@")
            put("user", urlDecode(userInfo.substringBefore(":")).take(200))
            val pass = userInfo.substringAfter(":", missingDelimiterValue = "")
            if (pass.isNotEmpty()) put("password", urlDecode(pass).take(400))
            put("address", stripBrackets(hostPort.substringBeforeLast(":")))
            val port = hostPort.substringAfterLast(":", missingDelimiterValue = "")
            if (port.isNotEmpty()) put("port", port)
            return rows.toList()
        }

        if (main.isNotEmpty()) {
            // Tampilkan kandidat paling terbuka (hasil dekode) kalau ada.
            put("raw", candidates.lastOrNull() ?: main)
        }
        if (rows.isNotEmpty()) return rows.toList()
        return listOf("raw" to link.take(300))
    }

    // ------------------------------------------------------------------
    // vmess:// base64 JSON
    // ------------------------------------------------------------------

    private fun parseVmess(link: String): List<Pair<String, String>> {
        val body = link.substringAfter("://").trim()
        val decoded = Crypto.utf8OrNull(Crypto.decodeBase64Flexible(body)) ?: return emptyList()
        val root = try {
            com.google.gson.JsonParser.parseString(decoded).asJsonObject
        } catch (_: Exception) {
            return emptyList()
        }
        val rows = linkedMapOf<String, String>()
        fun put(label: String, value: String?) {
            if (!value.isNullOrEmpty() && value != "null") rows[label] = value.take(400)
        }
        fun str(vararg keys: String): String? {
            for (key in keys) {
                val el = root.get(key) ?: continue
                if (el.isJsonPrimitive) return el.asJsonPrimitive.asString
            }
            return null
        }
        put("name", str("ps", "name", "remarks"))
        put("address", str("add", "address", "server"))
        put("port", str("port"))
        put("uuid", str("id", "uuid"))
        put("alterId", str("aid", "alterId"))
        put("security", str("scy", "security"))
        put("network", str("net", "network"))
        put("tls", str("tls"))
        put("sni", str("sni", "peer"))
        put("hostHeader", str("host"))
        put("path", str("path"))
        put("type", str("type"))
        put("flow", str("flow"))
        put("fingerprint", str("fp", "fingerprint"))
        return rows.toList()
    }

    // ------------------------------------------------------------------
    // vless:// / trojan:// / hysteria2:// / tuic:// — URI style
    // ------------------------------------------------------------------

    private fun parseVlessFamily(link: String, passwordKey: String): List<Pair<String, String>> {
        val scheme = link.substringBefore("://").lowercase()
        val body = link.substringAfter("://")
        val fragment = body.substringAfter("#", "").trim()
        val noFragment = body.substringBefore("#")
        val query = noFragment.substringAfter("?", "")
        val authority = noFragment.substringBefore("?")

        val userInfo = authority.substringBefore("@", missingDelimiterValue = "")
        val hostPort = if ("@" in authority) authority.substringAfterLast("@") else authority
        if (hostPort.isEmpty()) return emptyList()

        val host = stripBrackets(hostPort.substringBeforeLast(":"))
        val portText = hostPort.substringAfterLast(":", missingDelimiterValue = "")
        if (host.isEmpty()) return emptyList()

        val params = linkedMapOf<String, String>()
        for (pair in query.split("&")) {
            if (pair.isEmpty()) continue
            val key = pair.substringBefore("=", missingDelimiterValue = "").trim().lowercase()
            val value = urlDecode(pair.substringAfter("=", missingDelimiterValue = ""))
            if (key.isNotEmpty() && value.isNotEmpty()) params[key] = value
        }

        val rows = linkedMapOf<String, String>()
        fun put(label: String, value: String?) {
            if (!value.isNullOrEmpty()) rows[label] = value.take(400)
        }
        if (fragment.isNotEmpty()) put("name", fragment)
        if (userInfo.isNotEmpty()) put(passwordKey, urlDecode(userInfo).take(400))
        put("address", host)
        put("port", portText)

        val security = params["security"] ?: params["encryption"] ?: ""
        if (security.isNotEmpty() && security != "none") put("security", security)
        params["sni"]?.let { put("sni", it) }
        params["host"]?.let { put("hostHeader", it) }
        params["type"]?.let { put("network", it) }
        params["path"]?.let { put("path", it) }
        params["serviceName"]?.let { put("serviceName", it) }
        params["flow"]?.let { put("flow", it) }
        params["fp"]?.let { put("fingerprint", it) }
        params["pbk"]?.let { put("publicKey", it) }
        params["sid"]?.let { put("shortId", it) }
        params["alpn"]?.let { put("alpn", it) }
        if (BOOLISH.matches(params["insecure"] ?: params["allowInsecure"] ?: "")) {
            put("allowInsecure", params["insecure"] ?: params["allowInsecure"])
        }
        if (scheme == "tuic") params["congestion_control"]?.let { put("congestion", it) }
        return rows.toList()
    }

    // ------------------------------------------------------------------
    // ss:// (SIP002 + legacy)
    // ------------------------------------------------------------------

    private fun parseSs(link: String): List<Pair<String, String>> {
        val body = link.substringAfter("://")
        val tag = body.substringAfter("#", "").trim()
        val main = body.substringBefore("#").substringBefore("?")

        val rows = linkedMapOf<String, String>()
        fun put(label: String, value: String?) {
            if (!value.isNullOrEmpty()) rows[label] = value.take(400)
        }
        if (tag.isNotEmpty()) put("name", urlDecode(tag))

        val userInfo: String
        val hostPort: String
        if ("@" in main) {
            userInfo = main.substringBeforeLast("@")
            hostPort = main.substringAfterLast("@")
        } else {
            // legacy: whole body is base64 of method:password@host:port
            val decoded = runCatching {
                Crypto.utf8OrNull(Crypto.decodeBase64Flexible(main))
            }.getOrNull() ?: return emptyList()
            if ("@" !in decoded) return emptyList()
            userInfo = decoded.substringBeforeLast("@")
            hostPort = decoded.substringAfterLast("@")
        }

        val cred = if (looksBase64(userInfo)) {
            runCatching { Crypto.utf8OrNull(Crypto.decodeBase64Flexible(userInfo)) }.getOrNull() ?: userInfo
        } else {
            urlDecode(userInfo)
        }
        put("cipher", cred.substringBefore(":").take(60))
        put("password", cred.substringAfter(":", missingDelimiterValue = "").take(400))

        val host = stripBrackets(hostPort.substringBeforeLast(":"))
        val port = hostPort.substringAfterLast(":", missingDelimiterValue = "")
        put("address", host)
        put("port", port)
        return if (rows.size >= 3) rows.toList() else emptyList()
    }

    private fun looksBase64(text: String): Boolean =
        text.isNotEmpty() && !text.contains(':') &&
            text.matches(Regex("[A-Za-z0-9+/_\\-]+=*"))

    // ------------------------------------------------------------------
    // ssr:// base64 body
    // ------------------------------------------------------------------

    private fun parseSsr(link: String): List<Pair<String, String>> {
        val body = link.substringAfter("://").substringBefore("#")
        val decoded = Crypto.utf8OrNull(Crypto.decodeBase64Flexible(body)) ?: return emptyList()
        val main = decoded.substringBefore("/")
        val params = decoded.substringAfter("/", missingDelimiterValue = "")

        val parts = main.split(":")
        if (parts.size < 6) return emptyList()
        // host may itself contain ':' (IPv6) — treat the last 5 as fixed fields.
        val fixed = parts.take(parts.size - 5)
        val host = stripBrackets(fixed.joinToString(":"))
        val port = parts[parts.size - 5]
        val protocol = parts[parts.size - 4]
        val method = parts[parts.size - 3]
        val obfs = parts[parts.size - 2]
        val passB64 = parts[parts.size - 1]

        val rows = linkedMapOf<String, String>()
        fun put(label: String, value: String?) {
            if (!value.isNullOrEmpty()) rows[label] = value.take(400)
        }
        put("address", host)
        put("port", port)
        put("protocol", protocol)
        put("method", method)
        put("obfs", obfs)
        put("password", runCatching {
            Crypto.utf8OrNull(Crypto.decodeBase64Flexible(passB64))
        }.getOrNull() ?: passB64)
        for (pair in params.split("&")) {
            val key = pair.substringBefore("=", missingDelimiterValue = "")
            val value = pair.substringAfter("=", missingDelimiterValue = "")
            if (key.isEmpty()) continue
            val decodedValue = runCatching {
                Crypto.utf8OrNull(Crypto.decodeBase64Flexible(value))
            }.getOrNull() ?: value
            put(key, decodedValue)
        }
        return rows.toList()
    }

    // ------------------------------------------------------------------
    // ssh:// / sftp:// and a generic URI fallback
    // ------------------------------------------------------------------

    private fun parseSsh(link: String): List<Pair<String, String>> {
        val scheme = link.substringBefore("://").lowercase()
        val body = link.substringAfter("://").substringBefore("#")
        val userInfo = body.substringBefore("@", missingDelimiterValue = "")
        val hostPort = if ("@" in body) body.substringAfterLast("@") else body
        val host = stripBrackets(hostPort.substringBeforeLast(":"))
        val port = hostPort.substringAfterLast(":", missingDelimiterValue = "")
        if (host.isEmpty()) return emptyList()
        val rows = linkedMapOf<String, String>()
        if (userInfo.isNotEmpty()) {
            rows["user"] = urlDecode(userInfo.substringBefore(":")).take(200)
            val pass = userInfo.substringAfter(":", missingDelimiterValue = "")
            if (pass.isNotEmpty()) rows["password"] = urlDecode(pass).take(400)
        }
        rows["address"] = host
        if (port.isNotEmpty()) rows["port"] = port
        rows["protocol"] = scheme
        return rows.toList()
    }

    private fun parseGenericUri(link: String): List<Pair<String, String>> {
        val scheme = schemeOf(link).lowercase()
        val body = if ("://" in link) link.substringAfter("://") else link.substringAfter(":")
        val fragment = body.substringAfter("#", "").trim()
        val authority = body.substringBefore("?").substringBefore("#")
        val userInfo = authority.substringBefore("@", missingDelimiterValue = "")
        val hostPort = if ("@" in authority) authority.substringAfterLast("@") else authority
        val host = stripBrackets(hostPort.substringBeforeLast(":"))
        if (host.isEmpty()) return emptyList()
        val rows = linkedMapOf<String, String>()
        if (fragment.isNotEmpty()) rows["name"] = urlDecode(fragment)
        if (userInfo.isNotEmpty() && userInfo != hostPort) {
            rows["user"] = urlDecode(userInfo.substringBefore(":")).take(200)
            val pass = userInfo.substringAfter(":", missingDelimiterValue = "")
            if (pass.isNotEmpty()) rows["password"] = urlDecode(pass).take(400)
        }
        rows["address"] = host
        val port = hostPort.substringAfterLast(":", missingDelimiterValue = "")
        if (port.isNotEmpty()) rows["port"] = port
        rows["protocol"] = scheme
        return rows.toList()
    }

    // ------------------------------------------------------------------

    private fun stripBrackets(host: String): String =
        host.trim().removePrefix("[").removeSuffix("]").trim()

    private fun urlDecode(value: String): String = try {
        java.net.URLDecoder.decode(value, "UTF-8")
    } catch (_: Exception) {
        value
    }
}
