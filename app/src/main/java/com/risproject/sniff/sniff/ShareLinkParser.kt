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
        "(?i)\\b(vmess|vless|trojan|ss|ssr|ssh|sftp|socks|socks5|hysteria|hysteria2|hy2|tuic|juicity|naive|snell|mieru)://[^\\s\"'<>]+"
    )

    private val BOOLISH = Regex("^(1|true|yes)$")

    /** All raw share links found in [text], in order, deduplicated. */
    fun findLinks(text: String): List<String> =
        LINK_REGEX.findAll(text).map { it.value }.distinct().toList()

    /** Human label for the whole file, e.g. "Link vmess (3 link)". */
    fun fileLabel(links: List<String>): String {
        val schemes = links.map { it.substringBefore("://").lowercase() }.distinct()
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
        val scheme = link.substringBefore("://").lowercase()
        val rows: List<Pair<String, String>> = try {
            when (scheme) {
                "vmess" -> parseVmess(link)
                "vless" -> parseVlessFamily(link, passwordKey = "uuid")
                "trojan", "naive" -> parseVlessFamily(link, passwordKey = "password")
                "hysteria2", "hy2", "tuic", "juicity" -> parseVlessFamily(link, passwordKey = "password")
                "ss" -> parseSs(link)
                "ssr" -> parseSsr(link)
                "ssh", "sftp" -> parseSsh(link)
                else -> parseGenericUri(link)
            }
        } catch (_: Exception) {
            emptyList()
        }
        if (rows.isNotEmpty()) return rows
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
        val scheme = link.substringBefore("://").lowercase()
        val body = link.substringAfter("://")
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
