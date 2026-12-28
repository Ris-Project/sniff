package com.risproject.sniff.sniff

import com.google.gson.GsonBuilder
import com.google.gson.JsonElement
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import java.util.Base64

/**
 * Mengumpulkan SEMUA akun tunnel dari satu hasil sniff menjadi satu daftar
 * entri polos — satu entri = satu akun siap salin/tempel ke aplikasi tunnel,
 * plus baris detail config yang menyatu di bawah akunnya supaya mudah dipahami.
 *
 * Format (mengikuti kebiasaan aplikasi tunnel Indonesia):
 *   - link : vless://uuid@host:443?...#Nama  (persis seperti aslinya)
 *   - ssh  : host:port@user:pass
 *            Bug SNI: host-bug    (jika ada)
 *            Payload: GET / HTTP/1.1[crlf]...  (jika ada)
 *            Proxy: 1.2.3.4:443   (jika ada)
 *            NS: ns.slowdns       (jika ada — slowdns)
 *
 * Sumber akun (urutan muncul dipertahankan, duplikat dibuang):
 *  1. Link tunnel mentah di mana pun (summary, plainText, prettyJson)
 *  2. Link ssh:// dipecah juga jadi `host:port@user:pass`
 *  3. Pasangan field akun dari summary (Username [id], ssh.user, ssh_user, ...)
 *  4. vmess:// dibangun ulang dari objek JSON (config .dark/.bpf/.v2box)
 *
 * Port dari telegram-worker/src/engine/accounts.js — perilaku harus identik
 * dengan sisi bot.
 */
object AccountExtractor {

    private val LINK_REGEX = Regex(
        "(?i)\\b(vmess|vless|trojan|ss|ssr|ssh|sftp|socks|socks5|hysteria|hysteria2|hy2|tuic|juicity|naive|snell|mieru)://[^\\s\"'<>]+"
    )
    private val BRACKET_KEY = Regex("^(.*?)\\s*\\[([^\\]]*)\\]$")
    private val HOST_PORT_LINE = Regex("^(\\[[^\\]]+\\]|[^:\\s]+):(\\d{1,5})$")

    private val USER_KEYS = setOf("user", "username", "email", "login", "account")
    private val PASS_KEYS = setOf("pass", "password", "pwd")
    private val HOST_KEYS = setOf("host", "address", "server", "add", "hostname", "ip", "bug")
    private val HOST_FALLBACK_KEYS = setOf("proxy")
    private val PORT_KEYS = setOf("port")
    private val FIELD_PREFIXES = listOf("ssh_", "vless_", "vmess_", "v2ray_", "v2_", "proxy_", "server_")

    /** Nama field → jenis detail tambahan yang ditampilkan di bawah akun. */
    private val EXTRA_KEYS = mapOf(
        "payload" to "payload",
        "proxy" to "proxy",
        "sni" to "sni",
        "bug" to "sni",
        "bug_sni" to "sni",
        "snibug" to "sni",
        "ns" to "ns",
        "nameserver" to "ns",
        "dns" to "ns",
        "dns_server" to "ns",
        "public_dns" to "ns",
        "slowdns_ns" to "ns",
        "dns_ns" to "ns"
    )
    private val EXTRA_ORDER = listOf("sni", "payload", "proxy", "ns")
    private val EXTRA_LABELS = mapOf(
        "sni" to "Bug SNI",
        "payload" to "Payload",
        "proxy" to "Proxy",
        "ns" to "NS"
    )

    private const val MAX_ACCOUNTS = 50
    private const val MAX_LINE = 1500
    private const val MAX_VALUE = 400

    /** Semua entri akun siap salin untuk [result]; kosong bila tidak ada akun. */
    fun extract(result: SniffOutcome): List<String> {
        if (!result.ok) return emptyList()
        val seen = linkedSetOf<String>()
        val accounts = mutableListOf<String>()
        fun push(line: String) {
            val t = line.trim()
            if (t.isEmpty() || t.length > MAX_LINE) return
            if (seen.add(t)) accounts.add(t)
        }

        // 1 + 2. Link mentah di mana pun; ssh:// juga dipecah jadi host:port@user:pass.
        val texts = buildList {
            result.summary.forEach { add(it.second) }
            result.keyInfo?.let { add(it) }
            result.plainText?.let { add(it) }
            result.prettyJson?.let { add(it) }
        }
        for (text in texts) {
            for (match in LINK_REGEX.findAll(text)) {
                val link = match.value
                push(link)
                val scheme = link.substringBefore("://").lowercase()
                if (scheme == "ssh" || scheme == "sftp") {
                    bareFromSshLink(link)?.let { push(it) }
                }
            }
        }

        // 3. Pasangan field akun dari baris summary (+ Bug SNI/Payload/Proxy/NS).
        val jsonExtras = result.prettyJson?.let { extrasFromJson(it) } ?: emptyMap()
        summarizeAccounts(result.summary, jsonExtras).forEach { push(it) }

        // 4. vmess:// dibangun ulang dari objek JSON.
        result.prettyJson?.let { json ->
            runCatching { JsonParser.parseString(json) }.getOrNull()?.let { root ->
                walkForVmess(root) { push(it) }
            }
        }
        return accounts.take(MAX_ACCOUNTS)
    }

    /**
     * ssh://user:pass@host:port → host:port@user:pass (tanpa scheme, tanpa
     * query/fragment) supaya bisa ditempel langsung ke field akun aplikasi.
     */
    internal fun bareFromSshLink(link: String): String? {
        val body = link.substringAfter("://", missingDelimiterValue = "")
        if (body.isEmpty()) return null
        val at = body.lastIndexOf('@')
        if (at <= 0) return null
        val creds = body.substring(0, at)
        var hostPart = body.substring(at + 1)
        val cut = hostPart.indexOfAny(charArrayOf('?', '#'))
        if (cut >= 0) hostPart = hostPart.substring(0, cut)
        if (creds.isEmpty() || hostPart.isEmpty()) return null
        val colon = creds.indexOf(':')
        val user = if (colon == -1) creds else creds.substring(0, colon)
        val pass = if (colon == -1) "" else creds.substring(colon + 1)
        if (user.isEmpty()) return null
        val cred = if (pass.isNotEmpty()) "$user:$pass" else user
        return "$hostPart@$cred".take(MAX_LINE)
    }

    /** Burinkkan nama field: lowercase + lepas prefiks (ssh_, vless_, ...). */
    internal fun normalizeField(name: String): String {
        var f = name.trim().lowercase()
        for (prefix in FIELD_PREFIXES) {
            if (f.startsWith(prefix)) {
                f = f.removePrefix(prefix)
                break
            }
        }
        return f
    }

    /** user → "user", ssh_host → "host", proxy → "proxyhost", dst.; null jika bukan field akun. */
    internal fun fieldOf(name: String): String? {
        val f = normalizeField(name)
        return when (f) {
            in USER_KEYS -> "user"
            in PASS_KEYS -> "pass"
            in HOST_KEYS -> "host"
            in HOST_FALLBACK_KEYS -> "proxyhost"
            in PORT_KEYS -> "port"
            else -> null
        }
    }

    /** payload → "payload", sni/bug → "sni", nameserver/dns → "ns" (slowdns), dst. */
    internal fun extraOf(name: String): String? = EXTRA_KEYS[normalizeField(name)]

    private class AccountGroup {
        var user: String? = null
        var pass: String? = null
        var host: String? = null
        var hostProxy: String? = null
        var port: String? = null
        val extras = LinkedHashMap<String, String>()
    }

    /** Detail tambahan dari JSON penuh (fallback untuk field yang difilter dari summary). */
    internal fun extrasFromJson(json: String): Map<String, String> {
        val root = runCatching { JsonParser.parseString(json) }.getOrNull() ?: return emptyMap()
        val extras = LinkedHashMap<String, String>()
        fun visit(element: JsonElement) {
            if (element.isJsonObject) {
                for ((key, child) in element.asJsonObject.entrySet()) {
                    if (child.isJsonObject || child.isJsonArray) {
                        visit(child)
                        continue
                    }
                    if (child.isJsonPrimitive) {
                        val extra = extraOf(key)
                        if (extra != null && !extras.containsKey(extra)) {
                            try {
                                val v = child.asJsonPrimitive.asString.trim()
                                if (v.isNotEmpty()) extras[extra] = v.take(MAX_VALUE)
                            } catch (_: Exception) {
                                // primitive aneh — lewati
                            }
                        }
                    }
                }
            } else if (element.isJsonArray) {
                for (child in element.asJsonArray) visit(child)
            }
        }
        visit(root)
        return extras
    }

    /**
     * Pasangkan baris summary jadi akun. Tiga gaya kunci didukung:
     *   "Username [a1]"  → grup a1 (HTTP Custom modern)
     *   "ssh.user"       → grup ssh (JSON nested, dipisah titik)
     *   "ssh_user"       → grup ""  (JSON datar)
     * Grup dengan user+host (opsional pass/port) → `host:port@user:pass` + baris
     * detail (Bug SNI/Payload/Proxy/NS) dari grup itu, dengan fallback ke detail
     * yang ditemukan di JSON penuh.
     */
    internal fun summarizeAccounts(
        summary: List<Pair<String, String>>,
        jsonExtras: Map<String, String> = emptyMap()
    ): List<String> {
        val groups = LinkedHashMap<String, AccountGroup>()
        for ((rawKey, rawValue) in summary) {
            val key = rawKey.trim()
            val value = rawValue.trim()
            if (key.isEmpty() || value.isEmpty()) continue
            var base = key
            var group = ""
            val bracket = BRACKET_KEY.find(key)
            if (bracket != null) {
                base = bracket.groupValues[1]
                group = bracket.groupValues[2]
            }
            if (group.isEmpty()) {
                val dot = base.lastIndexOf('.')
                if (dot > 0) {
                    group = base.substring(0, dot)
                    base = base.substring(dot + 1)
                }
            }
            val g = groups.getOrPut(group.lowercase()) { AccountGroup() }
            when (fieldOf(base)) {
                "user" -> if (g.user == null) g.user = value.take(MAX_VALUE)
                "pass" -> if (g.pass == null) g.pass = value.take(MAX_VALUE)
                "host" -> if (g.host == null) g.host = value.take(MAX_VALUE)
                "proxyhost" -> if (g.hostProxy == null) g.hostProxy = value.take(MAX_VALUE)
                "port" -> if (g.port == null) g.port = value.take(MAX_VALUE)
            }
            val extra = extraOf(base)
            if (extra != null && !g.extras.containsKey(extra)) g.extras[extra] = value.take(MAX_VALUE)
        }

        val out = mutableListOf<String>()
        for (g in groups.values) {
            val entryLines = mutableListOf<String>()
            var builtAccount = false
            val host = g.host ?: g.hostProxy
            if (g.user != null && host != null) {
                var h = host
                var port = g.port
                if (port == null) {
                    val m = HOST_PORT_LINE.find(h)
                    if (m != null) {
                        h = m.groupValues[1]
                        port = m.groupValues[2]
                    }
                }
                h = h.removeSurrounding("[", "]")
                if (h.isNotEmpty()) {
                    val cred = if (g.pass != null) "${g.user}:${g.pass}" else g.user
                    entryLines.add("$h" + (if (port != null) ":$port" else "") + "@$cred")
                    builtAccount = true
                }
            }
            val extras = LinkedHashMap(jsonExtras)
            extras.putAll(g.extras)
            for (type in EXTRA_ORDER) {
                extras[type]?.let { entryLines.add("${EXTRA_LABELS[type]}: $it") }
            }
            // Entri detail-only (tanpa baris akun) hanya untuk grup yang sama
            // sekali tidak punya field akun/host — mis. config payload/proxy
            // polos. Grup yang punya host/port tapi tanpa user adalah field
            // link (detailnya sudah melekat di link), bukan akun.
            if (!builtAccount && (g.user != null || g.pass != null || g.host != null || g.port != null)) continue
            if (entryLines.isNotEmpty()) out.add(entryLines.joinToString("\n"))
        }
        return out
    }

    private fun walkForVmess(element: JsonElement, push: (String) -> Unit) {
        if (element.isJsonObject) {
            val obj = element.asJsonObject
            vmessLinkFrom(obj)?.let { push(it) }
            for ((_, child) in obj.entrySet()) walkForVmess(child, push)
        } else if (element.isJsonArray) {
            for (child in element.asJsonArray) walkForVmess(child, push)
        }
    }

    /** vmess:// base64 dari objek JSON bergaya v2ray (add+port+id+v2-ish). */
    private fun vmessLinkFrom(obj: JsonObject): String? {
        fun s(vararg keys: String): String? {
            for (key in keys) {
                val el = obj.get(key) ?: continue
                if (el.isJsonPrimitive) {
                    val v = try {
                        el.asJsonPrimitive.asString
                    } catch (_: Exception) {
                        null
                    }
                    if (!v.isNullOrBlank()) return v.trim()
                }
            }
            return null
        }
        val add = s("add", "address", "server", "host") ?: return null
        val port = s("port") ?: return null
        val id = s("id", "uuid") ?: return null
        if (!port.matches(Regex("\\d{1,5}"))) return null
        val vmessish = s("v") == "2" || obj.has("ps") || obj.has("aid") ||
            obj.has("scy") || obj.has("net") || obj.has("tls")
        if (!vmessish) return null
        val doc = linkedMapOf(
            "v" to (s("v") ?: "2"),
            "ps" to (s("ps", "name", "remarks") ?: ""),
            "add" to add,
            "port" to port,
            "id" to id,
            "aid" to (s("aid", "alterId") ?: "0"),
            "scy" to (s("scy", "security") ?: "auto"),
            "net" to (s("net", "network") ?: "tcp"),
            "type" to (s("type") ?: "none"),
            "host" to (s("hostHeader") ?: ""),
            "path" to (s("path") ?: ""),
            "tls" to (s("tls") ?: ""),
            "sni" to (s("sni", "peer") ?: "")
        )
        val json = runCatching {
            GsonBuilder().disableHtmlEscaping().create().toJson(doc)
        }.getOrNull() ?: return null
        return "vmess://" + Base64.getEncoder().encodeToString(json.toByteArray(Charsets.UTF_8))
    }
}
