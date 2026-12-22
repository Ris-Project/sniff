package com.risproject.sniff.sniff

import java.util.Base64

/**
 * SlipNet (.slip) sniffer.
 *
 * slipnet-enc: base64 of [0xB0 prefix] + AES-256-GCM (static key) blob with
 * a 12-byte nonce at offset 1..13. The plaintext is a pipe-separated profile
 * whose first segment selects the field schema.
 *
 * slipnet (unlocked): plain base64 of the pipe-separated profile.
 *
 * slipnet-bundle-enc requires the user's password (PBKDF2-SHA256, 600k
 * iterations) and is therefore reported as password-protected.
 */
class SlipNetSniffer {

    companion object {
        private val KEY = Crypto.hexDecode(
            "214F052025B2F949605A5429EC3D5FA80C2022C168AD946E68852D447214DBD3"
        )

        private val SCHEMA_1 = listOf(
            "Version", "Tunnel Type/Mode", "Name", "Domain", "Resolvers", "AuthMode",
            "KeepAlive", "CC", "Port", "Host", "GSO"
        )

        private val SCHEMA_V20 = SCHEMA_1 + listOf(
            "DNSTT Public Key", "SOCKS Username", "SOCKS Password", "SSH Enabled", "SSH Username",
            "SSH Password", "SSH Port", "Forward DNS thru SSH", "SSH Host", "Use Server DNS",
            "DoH URL", "DNS Transport", "SSH Auth Type", "SSH Private Key (B64)", "SSH Key Passphrase (B64)",
            "Tor Bridge Lines (B64)", "DNSTT Authoritative", "Naive Port", "Naive Username", "Naive Password (B64)",
            "Is Locked", "Lock Password Hash", "Expiration Date", "Allow Sharing", "Bound Device ID",
            "Resolvers Hidden", "Hidden Resolvers", "NoizDNS Stealth", "DNS Payload Size", "SOCKS5 Server Port",
            "VayDNS DNSTT Compat", "VayDNS Record Type", "VayDNS Max Qname Len", "VayDNS RPS", "VayDNS Idle Timeout",
            "VayDNS Keepalive", "VayDNS UDP Timeout", "VayDNS Max Num Labels", "VayDNS Client Id Size"
        )

        private val SCHEMA_V21 = SCHEMA_V20 + listOf(
            "SSH TLS Enabled", "SSH TLS SNI", "SSH HTTP Proxy Host", "SSH HTTP Proxy Port",
            "SSH HTTP Proxy Custom Host", "SSH WS Enabled", "SSH WS Path", "SSH WS Use TLS",
            "SSH WS Custom Host"
        )

        private val SCHEMA_V22 = SCHEMA_V21 + listOf("SSH Payload (B64)")

        private val SCHEMA_V24 = SCHEMA_V22 + listOf("Resolver Mode", "RR Spread Count")

        private val SCHEMA_V25 = SCHEMA_V24 + listOf(
            "VLESS UUID", "VLESS Security", "VLESS Transport", "VLESS WS Path", "CDN IP",
            "CDN Port", "SNI Fragment Enabled", "SNI Fragment Strategy", "SNI Fragment Delay MS",
            "Legacy SNI (Empty)"
        )

        private val SCHEMA_V27 = SCHEMA_V25 + listOf(
            "CH Padding Enabled", "WS Header Obfuscation", "WS Padding Enabled",
            "SNI Spoof TTL", "Fake Decoy Host", "TCP Max Seg"
        )

        private val SCHEMA_V28 = SCHEMA_V27 + listOf("VLESS SNI")

        private val SCHEMAS = mapOf(
            "1" to SCHEMA_1, "20" to SCHEMA_V20, "21" to SCHEMA_V21, "22" to SCHEMA_V22,
            "23" to SCHEMA_V24, "24" to SCHEMA_V24, "25" to SCHEMA_V25, "26" to SCHEMA_V27,
            "27" to SCHEMA_V27, "28" to SCHEMA_V28
        )
    }

    private fun parseProfile(decryptedText: String): Pair<List<Pair<String, String>>, String> {
        val trimmed = decryptedText.trimEnd('|')
        val parts = trimmed.split("|")
        if (parts.isEmpty() || parts[0].isEmpty()) {
            return listOf("error" to "Profil SlipNet kosong") to "{}"
        }
        val schema = SCHEMAS[parts[0].trim()]
        val rows = mutableListOf<Pair<String, String>>()
        for ((i, value) in parts.withIndex()) {
            var label = if (schema != null && i < schema.size) schema[i] else "Field $i"
            if (label.isEmpty()) label = "Field $i"
            rows.add(label to value.ifEmpty { "(kosong)" })
        }
        return rows to parts[0]
    }

    private fun outcome(
        fileName: String,
        bytes: ByteArray,
        text: String,
        keyInfo: String,
        formatName: String
    ): SniffOutcome {
        val (rows, version) = parseProfile(text)
        val pretty = com.google.gson.GsonBuilder().setPrettyPrinting().disableHtmlEscaping()
            .create().toJson(
                linkedMapOf<String, Any?>(
                    "format" to formatName,
                    "profileVersion" to version,
                    "fields" to rows.associate { it.first to it.second }
                )
            )
        return SniffOutcome(
            ok = true,
            formatName = formatName,
            fileName = fileName,
            sizeBytes = bytes.size,
            keyInfo = keyInfo,
            summary = rows.take(14),
            prettyJson = pretty
        )
    }

    fun sniff(bytes: ByteArray, fileName: String): SniffOutcome {
        val text = bytes.toString(Charsets.UTF_8).trim()

        if (text.startsWith("slipnet-bundle-enc://", ignoreCase = true)) {
            throw DecryptionException(
                "Bundle SlipNet ini diproteksi password (PBKDF2 600.000 iterasi) dan " +
                    "tidak bisa dibuka tanpa password pembuatnya."
            )
        }

        if (text.startsWith("slipnet://", ignoreCase = true) &&
            !text.startsWith("slipnet-enc://", ignoreCase = true)
        ) {
            val body = text.substringAfter("://").trim()
            val plain = try {
                String(Base64.getDecoder().decode(body), Charsets.UTF_8)
            } catch (_: Exception) {
                throw DecryptionException("Link slipnet:// bukan base64 yang valid")
            }
            return outcome(fileName, bytes, plain, "Tanpa enkripsi (base64 saja)", "SlipNet (.slip)")
        }

        val body = if (text.startsWith("slipnet-enc://", ignoreCase = true)) {
            text.substringAfter("://").trim()
        } else {
            text
        }

        val data = try {
            Base64.getMimeDecoder().decode(body)
        } catch (e: IllegalArgumentException) {
            throw DecryptionException("Isi file SlipNet bukan base64 yang valid", e)
        }
        if (data.size < 13) {
            throw DecryptionException("Blob SlipNet terlalu pendek")
        }

        val nonce = data.copyOfRange(1, 13)
        val plaintext = try {
            Crypto.aesGcmDecrypt(KEY, nonce, data.copyOfRange(13, data.size))
        } catch (_: Exception) {
            throw DecryptionException(
                "Dekripsi SlipNet gagal (kunci statis tidak cocok — mungkin versi app lebih baru)."
            )
        }
        return outcome(
            fileName, bytes, String(plaintext, Charsets.UTF_8),
            "AES-256-GCM (kunci statis app) + nonce di offset 1",
            "SlipNet terenkripsi (.slip)"
        )
    }
}
