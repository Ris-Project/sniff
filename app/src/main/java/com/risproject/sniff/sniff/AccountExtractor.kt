package com.risproject.sniff.sniff

import com.google.gson.GsonBuilder
import com.google.gson.JsonElement
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import java.util.Base64

/**
 * Mengumpulkan SEMUA akun tunnel dari satu hasil sniff menjadi satu daftar
 * baris polos — satu baris = satu akun siap salin/tempel ke aplikasi tunnel
 * (vmess://..., vless://..., ssh user:pass@host:port, dst).
 *
 * Sumber akun (urutan muncul dipertahankan, duplikat dibuang):
 *  1. Link tunnel mentah di mana pun (summary, plainText, prettyJson)
 *  2. Link ssh:// dipecah juga jadi baris polos `user:pass@host:port`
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
    private val HOST_KEYS = setOf("host", "address", "server", "add", "hostname", "ip", "bug", "proxy")
    private val PORT_KEYS = setOf("port")
    private val FIELD_PREFIXES = listOf("ssh_", "vless_", "vmess_", "v2ray_", "v2_", "proxy_", "server_")

    private const val MAX_ACCOUNTS = 50
    private const val MAX_LINE = 1000

    /** Semua baris akun siap salin untuk [result]; kosong bila tidak ada akun. */
    fun extract(result: SniffOutcome): List<String> {
        if (!result.ok) return emptyList()
        val seen = linkedSetOf<String>()
        val accounts = mutableListOf<String>()
        fun push(line: String) {
            val t = line.trim()
            if (t.isEmpty() || t.length > MAX_LINE) return
            if (seen.add(t)) accounts.add(t)
        }

        // 1 + 2. Link mentah di mana pun; ssh:// juga dipecah jadi baris polos.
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

        // 3. Pasangan field akun dari baris summary.
        summarizeAccounts(result.summary).forEach { push(it) }

        // 4. vmess:// dibangun ulang dari objek JSON.
        result.prettyJson?.let { json ->
            runCatching { JsonParser.parseString(json) }.getOrNull()?.let { root ->
                walkForVmess(root) { push(it) }
            }
        }
        return accounts.take(MAX_ACCOUNTS)
    }

    /**
     * ssh://user:pass@host:port → user:pass@host:port (tanpa scheme, tanpa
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
        return "$creds@$hostPart".take(MAX_LINE)
    }

    /** user → "user", password → "pass", ssh_host → "host"; null bila bukan field akun. */
    internal fun fieldOf(name: String): String? {
        var f = name.trim().lowercase()
        for (prefix in FIELD_PREFIXES) {
            if (f.startsWith(prefix)) {
                f = f.removePrefix(prefix)
                break
            }
        }
        return when (f) {
            in USER_KEYS -> "user"
            in PASS_KEYS -> "pass"
            in HOST_KEYS -> "host"
            in PORT_KEYS -> "port"
            else -> null
        }
    }

    private data class AccountFields(
        var user: String? = null,
        var pass: String? = null,
        var host: String? = null,
        var port: String? = null
    )

    /**
     * Pasangkan baris summary jadi akun. Tiga gaya kunci didukung:
     *   "Username [a1]"  → grup a1 (HTTP Custom modern)
     *   "ssh.user"       → grup ssh (JSON nested, dipisah titik)
     *   "ssh_user"       → grup ""  (JSON datar)
     * Grup dengan user+host (opsional pass/port) → `user:pass@host:port`.
     */
    internal fun summarizeAccounts(summary: List<Pair<String, String>>): List<String> {
        val groups = LinkedHashMap<String, AccountFields>()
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
            val field = fieldOf(base) ?: continue
            val g = groups.getOrPut(group.lowercase()) { AccountFields() }
            when (field) {
                "user" -> if (g.user == null) g.user = value.take(400)
                "pass" -> if (g.pass == null) g.pass = value.take(400)
                "host" -> if (g.host == null) g.host = value.take(400)
                "port" -> if (g.port == null) g.port = value.take(400)
            }
        }

        val out = mutableListOf<String>()
        for (g in groups.values) {
            val user = g.user ?: continue
            var host = g.host ?: continue
            var port = g.port
            if (port == null) {
                val m = HOST_PORT_LINE.find(host)
                if (m != null) {
                    host = m.groupValues[1]
                    port = m.groupValues[2]
                }
            }
            host = host.removeSurrounding("[", "]")
            if (host.isEmpty()) continue
            val cred = if (g.pass != null) "$user:${g.pass}" else user
            out.add("$cred@$host" + (if (port != null) ":$port" else ""))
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
