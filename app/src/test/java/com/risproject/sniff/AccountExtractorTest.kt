package com.risproject.sniff

import com.risproject.sniff.sniff.AccountExtractor
import com.risproject.sniff.sniff.SniffOutcome
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Regresi untuk extractor akun menyatu (AccountExtractor): link tunnel utuh,
 * SSH gaya host:port@user:pass + detail Bug SNI/Payload/Proxy/NS (slowdns),
 * dedup, dan pemangkasan ulang vmess dari JSON. Harus paritas dengan
 * telegram-worker/test/accounts.test.mjs.
 */
class AccountExtractorTest {

    private fun outcome(
        summary: List<Pair<String, String>> = emptyList(),
        prettyJson: String? = null,
        plainText: String? = null,
        ok: Boolean = true
    ) = SniffOutcome(
        ok = ok,
        formatName = "uji",
        fileName = "uji.txt",
        sizeBytes = 10,
        summary = summary,
        prettyJson = prettyJson,
        plainText = plainText
    )

    @Test
    fun fieldOf_memetakanNamaFieldTermasukPrefiks() {
        assertEquals("user", AccountExtractor.fieldOf("user"))
        assertEquals("user", AccountExtractor.fieldOf("Username"))
        assertEquals("user", AccountExtractor.fieldOf("ssh_user"))
        assertEquals("pass", AccountExtractor.fieldOf("Password"))
        assertEquals("host", AccountExtractor.fieldOf("ssh_host"))
        assertEquals("host", AccountExtractor.fieldOf("address"))
        assertEquals("port", AccountExtractor.fieldOf("port"))
        assertEquals("proxyhost", AccountExtractor.fieldOf("proxy"))
        assertNull(AccountExtractor.fieldOf("uuid"))
        assertNull(AccountExtractor.fieldOf("Proteksi"))
    }

    @Test
    fun extraOf_memetakanFieldDetail() {
        assertEquals("payload", AccountExtractor.extraOf("Payload"))
        assertEquals("proxy", AccountExtractor.extraOf("proxy"))
        assertEquals("sni", AccountExtractor.extraOf("sni"))
        assertEquals("sni", AccountExtractor.extraOf("bug_sni"))
        assertEquals("ns", AccountExtractor.extraOf("nameserver"))
        assertEquals("ns", AccountExtractor.extraOf("ssh_ns"))
        assertNull(AccountExtractor.extraOf("uuid"))
    }

    @Test
    fun bareFromSshLink_menjadiHostPortUserPass() {
        assertEquals(
            "1.2.3.4:22@budi:rahasia",
            AccountExtractor.bareFromSshLink("ssh://budi:rahasia@1.2.3.4:22")
        )
        assertEquals(
            "1.2.3.4:22@budi:rahasia",
            AccountExtractor.bareFromSshLink("ssh://budi:rahasia@1.2.3.4:22?timeout=5#nama")
        )
        assertEquals("1.2.3.4@budi", AccountExtractor.bareFromSshLink("ssh://budi@1.2.3.4"))
        assertNull(AccountExtractor.bareFromSshLink("ssh://1.2.3.4:22"))
    }

    @Test
    fun pasanganGayaHttpCustom_hostPortUserPass_denganBugSni() {
        val rows = listOf(
            "Profile [a1]" to "akunku",
            "Username [a1]" to "budi",
            "Password [a1]" to "rahasia",
            "Host [a1]" to "10.0.0.1",
            "Port [a1]" to "443",
            "SNI [a1]" to "bug.example.com"
        )
        assertEquals(
            listOf("10.0.0.1:443@budi:rahasia\nBug SNI: bug.example.com"),
            AccountExtractor.summarizeAccounts(rows)
        )
    }

    @Test
    fun jsonNestedPathTitik_danJsonDatar_hasilSama() {
        val nested = listOf(
            "ssh.user" to "budi",
            "ssh.pass" to "rahasia",
            "ssh.host" to "1.2.3.4",
            "ssh.port" to "22"
        )
        val flat = listOf(
            "ssh_user" to "budi",
            "ssh_pass" to "rahasia",
            "ssh_host" to "1.2.3.4",
            "ssh_port" to "22"
        )
        assertEquals(listOf("1.2.3.4:22@budi:rahasia"), AccountExtractor.summarizeAccounts(nested))
        assertEquals(listOf("1.2.3.4:22@budi:rahasia"), AccountExtractor.summarizeAccounts(flat))
    }

    @Test
    fun contohLengkap_bugSniPayloadProxyMenyatuDiBawahAkun() {
        val payload =
            "HEAD / HTTP/1.1[crlf]Host: io.ruangguru.com[crlf][crlf]PATCH / HTTP/1.1[crlf]Host: [host][crlf]Upgrade: websocket[crlf][crlf][split]HTTP/ 1[crlf][crlf]"
        val rows = listOf(
            "ssh_host" to "freeserver.nevpn.my.id",
            "ssh_port" to "80",
            "ssh_user" to "newbie",
            "ssh_pass" to "Store26",
            "sni" to "freeserver.nevpn.my.id",
            "payload" to payload,
            "proxy" to "104.18.17.214:443"
        )
        assertEquals(
            listOf(
                "freeserver.nevpn.my.id:80@newbie:Store26\n" +
                    "Bug SNI: freeserver.nevpn.my.id\n" +
                    "Payload: $payload\n" +
                    "Proxy: 104.18.17.214:443"
            ),
            AccountExtractor.summarizeAccounts(rows)
        )
    }

    @Test
    fun slowdns_nsNameserverIkutTampil() {
        val rows = listOf(
            "ssh_host" to "1.2.3.4",
            "ssh_port" to "22",
            "ssh_user" to "budi",
            "ssh_pass" to "rahasia",
            "ns" to "ns.slowdns.example.com:5353"
        )
        assertEquals(
            listOf("1.2.3.4:22@budi:rahasia\nNS: ns.slowdns.example.com:5353"),
            AccountExtractor.summarizeAccounts(rows)
        )
    }

    @Test
    fun proxyJadiHostHanyaTanpaHostLain_danProxyTetapTampil() {
        val onlyProxy = listOf(
            "user" to "budi",
            "pass" to "rahasia",
            "proxy" to "104.18.17.214:443"
        )
        assertEquals(
            listOf("104.18.17.214:443@budi:rahasia\nProxy: 104.18.17.214:443"),
            AccountExtractor.summarizeAccounts(onlyProxy)
        )
    }

    @Test
    fun configTanpaAkun_tapiBerisiPayloadProxyTetapTampil() {
        val rows = listOf(
            "payload" to "HEAD / HTTP/1.1[crlf]Host: bug.id[crlf][crlf]",
            "proxy" to "1.1.1.1:443"
        )
        assertEquals(
            listOf("Payload: HEAD / HTTP/1.1[crlf]Host: bug.id[crlf][crlf]\nProxy: 1.1.1.1:443"),
            AccountExtractor.summarizeAccounts(rows)
        )
    }

    @Test
    fun fallbackDetailDariJsonPenuh() {
        val rows = listOf(
            "ssh.user" to "budi",
            "ssh.pass" to "rahasia",
            "ssh.host" to "1.2.3.4",
            "ssh.port" to "22"
        )
        assertEquals(
            listOf("1.2.3.4:22@budi:rahasia\nPayload: GET / HTTP/1.1[crlf]"),
            AccountExtractor.summarizeAccounts(rows, mapOf("payload" to "GET / HTTP/1.1[crlf]"))
        )
    }

    @Test
    fun hostBerisiPortDipisah_tanpaPasswordTetapJadiBaris() {
        val withPort = listOf("user" to "budi", "host" to "1.2.3.4:8443")
        assertEquals(listOf("1.2.3.4:8443@budi"), AccountExtractor.summarizeAccounts(withPort))
        val noPass = listOf("username" to "budi", "address" to "1.2.3.4", "port" to "22")
        assertEquals(listOf("1.2.3.4:22@budi"), AccountExtractor.summarizeAccounts(noPass))
        assertEquals(
            emptyList<String>(),
            AccountExtractor.summarizeAccounts(listOf("address" to "1.2.3.4", "port" to "443"))
        )
    }

    @Test
    fun extrasFromJson_mengumpulkanPayloadSniNs() {
        val json = """
            {"config":{"payload":"GET / HTTP/1.1[crlf]","ssh":{"ns":"ns.slowdns.id:5353"}},"sni":"bug.example.com"}
        """.trimIndent()
        val extras = AccountExtractor.extrasFromJson(json)
        assertEquals("GET / HTTP/1.1[crlf]", extras["payload"])
        assertEquals("ns.slowdns.id:5353", extras["ns"])
        assertEquals("bug.example.com", extras["sni"])
        assertTrue(AccountExtractor.extrasFromJson("{bukan json").isEmpty())
    }

    @Test
    fun linkBerurutan_danSshDipecahGayaHostDulu() {
        val vmess = "vmess://" + java.util.Base64.getEncoder().encodeToString(
            """{"v":"2","ps":"A","add":"1.1.1.1","port":443,"id":"u1"}""".toByteArray()
        )
        val text = "awal\n$vmess\nvless://uuid-abc@2.2.2.2:443?sni=b.example.com#V\nssh://budi:rahasia@3.3.3.3:22\n"
        assertEquals(listOf(vmess), AccountExtractor.extract(outcome(summary = listOf("link" to vmess))))
        val full = AccountExtractor.extract(outcome(summary = listOf("teks" to text)))
        assertEquals(
            listOf(
                vmess,
                "vless://uuid-abc@2.2.2.2:443?sni=b.example.com#V",
                "ssh://budi:rahasia@3.3.3.3:22",
                "3.3.3.3:22@budi:rahasia"
            ),
            full
        )
    }

    @Test
    fun vmessDibangunUlangDariObjekJson() {
        val doc = """{"profiles":[{"ps":"akunku","add":"1.2.3.4","port":443,"id":"abcd","aid":0,"net":"ws","tls":"tls"}]}"""
        val accounts = AccountExtractor.extract(outcome(prettyJson = doc))
        assertEquals(1, accounts.size)
        assertTrue(accounts[0].startsWith("vmess://"))
        val decoded = String(java.util.Base64.getDecoder().decode(accounts[0].removePrefix("vmess://")))
        assertTrue(decoded.contains("\"add\":\"1.2.3.4\""))
        assertTrue(decoded.contains("\"port\":\"443\""))
        assertTrue(decoded.contains("\"id\":\"abcd\""))
        assertTrue(decoded.contains("\"ps\":\"akunku\""))
    }

    @Test
    fun akunDariSummaryDanJson_tanpaDuplikat() {
        val rows = listOf(
            "Username [a1]" to "budi",
            "Password [a1]" to "rahasia",
            "Host [a1]" to "10.0.0.1",
            "Port [a1]" to "443"
        )
        val accounts = AccountExtractor.extract(
            outcome(summary = rows, prettyJson = """{"user":"budi","password":"rahasia","host":"10.0.0.1","port":443}""")
        )
        assertEquals(listOf("10.0.0.1:443@budi:rahasia"), accounts)
    }

    @Test
    fun maksimal50Akun_danHasilGagalSelaluKosong() {
        val many = (0 until 60).joinToString("\n") { i -> "vless://id$i@1.2.3.${i % 256}:443#N$i" }
        assertEquals(50, AccountExtractor.extract(outcome(summary = listOf("teks" to many))).size)
        assertTrue(AccountExtractor.extract(outcome(ok = false)).isEmpty())
    }

    @Test
    fun plainTextJugaDiskanSebagaiSumberLink() {
        val text = "kunci lain\nvmess://YWJj\n akhir"
        val accounts = AccountExtractor.extract(outcome(plainText = text))
        assertEquals(listOf("vmess://YWJj"), accounts)
    }
}
