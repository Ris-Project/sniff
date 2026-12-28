package com.risproject.sniff

import com.risproject.sniff.sniff.AccountExtractor
import com.risproject.sniff.sniff.SniffOutcome
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Regresi untuk extractor akun menyatu (AccountExtractor): link tunnel,
 * kredensial SSH dari field, dedup, dan pemangkasan ulang vmess dari JSON.
 * Harus paritas dengan telegram-worker/test/accounts.test.mjs.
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
        assertNull(AccountExtractor.fieldOf("uuid"))
        assertNull(AccountExtractor.fieldOf("payload"))
        assertNull(AccountExtractor.fieldOf("Proteksi"))
    }

    @Test
    fun bareFromSshLink_melepasSchemeDanFragment() {
        assertEquals(
            "budi:rahasia@1.2.3.4:22",
            AccountExtractor.bareFromSshLink("ssh://budi:rahasia@1.2.3.4:22")
        )
        assertEquals(
            "budi:rahasia@1.2.3.4:22",
            AccountExtractor.bareFromSshLink("ssh://budi:rahasia@1.2.3.4:22?timeout=5#nama")
        )
        assertEquals("budi@1.2.3.4", AccountExtractor.bareFromSshLink("ssh://budi@1.2.3.4"))
        assertNull(AccountExtractor.bareFromSshLink("ssh://1.2.3.4:22"))
    }

    @Test
    fun pasanganGayaHttpCustom_usernameHostPortBerlabelId() {
        val rows = listOf(
            "Profile [a1]" to "akunku",
            "Username [a1]" to "budi",
            "Password [a1]" to "rahasia",
            "Host [a1]" to "10.0.0.1",
            "Port [a1]" to "443",
            "SNI [a1]" to "bug.example.com"
        )
        assertEquals(listOf("budi:rahasia@10.0.0.1:443"), AccountExtractor.summarizeAccounts(rows))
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
        assertEquals(listOf("budi:rahasia@1.2.3.4:22"), AccountExtractor.summarizeAccounts(nested))
        assertEquals(listOf("budi:rahasia@1.2.3.4:22"), AccountExtractor.summarizeAccounts(flat))
    }

    @Test
    fun hostBerisiPortDipisah_tanpaPasswordTetapJadiBaris() {
        val withPort = listOf("user" to "budi", "host" to "1.2.3.4:8443")
        assertEquals(listOf("budi@1.2.3.4:8443"), AccountExtractor.summarizeAccounts(withPort))
        val noPass = listOf("username" to "budi", "address" to "1.2.3.4", "port" to "22")
        assertEquals(listOf("budi@1.2.3.4:22"), AccountExtractor.summarizeAccounts(noPass))
        assertEquals(emptyList<String>(), AccountExtractor.summarizeAccounts(listOf("address" to "1.2.3.4", "port" to "443")))
    }

    @Test
    fun linkBerurutan_danSshDipecahJadiBarisPolos() {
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
                "budi:rahasia@3.3.3.3:22"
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
        assertEquals(listOf("budi:rahasia@10.0.0.1:443"), accounts)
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
