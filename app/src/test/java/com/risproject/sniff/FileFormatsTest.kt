package com.risproject.sniff

import com.risproject.sniff.sniff.FileFormats
import com.risproject.sniff.sniff.ShareLinkParser
import com.risproject.sniff.sniff.SniffEngine
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64

/**
 * Cakupan format referensi (@fzdecrypter_bot): 28 format file + 13 kelompok
 * skema URI — registry nama aplikasi, parser skema kustom, ekstensi ganda
 * (.ktr.txt), dan label hasil per aplikasi.
 */
class FileFormatsTest {

    private fun b64(content: String): String =
        Base64.getEncoder().encodeToString(content.toByteArray(Charsets.UTF_8))

    // ------------------------------------------------------------------
    // Registry nama aplikasi
    // ------------------------------------------------------------------

    @Test
    fun registry_ext28_dipetakanKeNamaAplikasi() {
        val expected = listOf(
            "hc" to "HTTP Custom", "ktr" to "KPN Tunnel Revolution", "nad" to "NadiaVPN",
            "xveon" to "XVEON", "xvn" to "XVEON", "v2box" to "V2Box", "npvs" to "NPVS",
            "npvt" to "NPVT", "1ftnl" to "1FTunnel", "tls" to "TLS Tunnel", "hat" to "HA Tunnel",
            "ssc" to "SSC Custom", "sip" to "SocksIP", "dark" to "Dark Tunnel",
            "dt" to "Dark Tunnel", "ehi" to "HTTP Injector", "tnl" to "Open Tunnel",
            "v2" to "eV2ray", "nm" to "NetMod", "ziv" to "Zivpn", "sa" to "Surya Tunnel",
            "st" to "Surya Tunnel", "rr" to "RustRay", "nx" to "NxVPN", "nv" to "NusaVpn",
            "pkconfig" to "Pesawat Kertas", "cld" to "Cloud Custom", "kozel" to "KOZEL VPN",
            "lwk" to "LUWAKLIEUK", "ct" to "Drack VPN / Draksystem", "idl" to "IDL VPN"
        )
        for ((ext, app) in expected) {
            assertEquals("ekstensi $ext", app, FileFormats.appForExt(ext))
        }
        assertEquals("KPN Tunnel Revolution (.ktr)", FileFormats.fileLabelForExt("ktr"))
    }

    @Test
    fun registry_semuaKelompokSkemaReferensiTertandai() {
        val schemes = listOf(
            "v2box", "nad", "nadia_sec_v2", "nadia_sec_pw2", "xveontunnel", "xveon", "xvn", "xvn1",
            "tls", "1ftunnel", "zivpn", "dark", "dtunnel", "dt", "darktunnel", "npvt-ssh",
            "nm-vmess", "nm-vless", "nm-dns", "nm-trojan", "nm-ssh", "nm-ssr", "nm-xray-json",
            "nm-anything", "svpn4", "surya", "suryatunnel", "nxvpn", "nv", "klmpk"
        )
        for (scheme in schemes) {
            assertNotNull("skema $scheme", FileFormats.appForLink(scheme))
        }
    }

    // ------------------------------------------------------------------
    // Parser skema kustom
    // ------------------------------------------------------------------

    private data class Case(val link: String, val expects: List<Pair<String, String>>)

    @Test
    fun parseCustomScheme_semuaSkemaUtama() {
        val cases = listOf(
            Case("zivpn://" + b64("""{"servername":"1.2.3.4","server_port":"443","uuid":"abc-uuid"}"""),
                listOf("app" to "Zivpn", "servername" to "1.2.3.4")),
            Case("NADIA_SEC_V2:" + b64("""{"host":"5.6.7.8","port":"22","user":"budi","pass":"pw"}"""),
                listOf("app" to "NadiaVPN", "user" to "budi")),
            Case("NADIA_SEC_PW2:" + b64("""{"host":"5.6.7.9","user":"budi2"}"""),
                listOf("app" to "NadiaVPN")),
            Case("xveon://" + b64("""{"server":"9.9.9.9","port":"8443","sni":"bug.x.id"}"""),
                listOf("app" to "XVEON", "sni" to "bug.x.id")),
            Case("xveontunnel://" + b64("""{"server":"9.9.9.9"}"""), listOf("app" to "XVEON")),
            Case("xvn1:" + b64("Payload: GET /HTTP/1.1[crlf]Host: x.id[crlf][crlf]\nProxy: 1.1.1.1:80"),
                listOf("app" to "XVEON", "payload" to "GET /HTTP/1.1")),
            Case("nm-vmess://" + b64("""{"add":"10.0.0.1","port":"443","id":"uuid-x"}"""),
                listOf("app" to "NetMod", "add" to "10.0.0.1")),
            Case("nm-ssh://budi:pw@10.0.0.2:22", listOf("app" to "NetMod", "address" to "10.0.0.2")),
            Case("nm-dns://" + b64("ns.slowdns.id:5353"), listOf("app" to "NetMod", "raw" to "ns.slowdns.id")),
            Case("svpn4:" + """{"hostname":"s.id","port":"443","uuid":"zz"}""",
                listOf("app" to "Surya Tunnel", "uuid" to "zz")),
            Case("surya://" + b64("""{"host":"s.id"}"""), listOf("app" to "Surya Tunnel")),
            Case("nxvpn://" + b64("""{"server":"nx.id","port":"443"}"""), listOf("app" to "NxVPN")),
            Case("nv://" + b64("""{"host":"nv.id","port":"8443"}"""), listOf("app" to "NusaVpn")),
            Case("klmpk://" + b64("""{"host":"kl.id","port":"443"}"""), listOf("app" to "KLMPK VPN")),
            Case("1ftunnel://" + b64("""{"host":"1f.id","port":"443"}"""), listOf("app" to "1FTunnel")),
            Case("tls://" + b64("payload: GET /HTTP/1.1[crlf]Host: tls.bug.id[crlf][crlf]\nproxy: 2.2.2.2:443"),
                listOf("app" to "TLS Tunnel", "payload" to "GET")),
            Case("npvt-ssh://host1.example.com:22@user1:pass1",
                listOf("address" to "host1.example.com", "user" to "user1")),
            Case("dark://" + b64("""{"type":"SSH","name":"Dark Test"}"""),
                listOf("app" to "Dark Tunnel", "type" to "SSH")),
            Case("dark://initconfig=" + b64("""{"type":"SSH","EncryptedUsername":"udin"}"""),
                listOf("app" to "Dark Tunnel", "EncryptedUsername" to "udin")),
            Case("v2box://import/?config=" + java.net.URLEncoder.encode(
                    "vless://uuid@1.2.3.4:443?type=ws#V2B", "UTF-8"),
                listOf("app" to "V2Box", "config" to "vless://uuid@1.2.3.4:443")),
            Case("nad://user:pass@1.2.3.4:443#AKUN", listOf("app" to "NadiaVPN", "address" to "1.2.3.4"))
        )
        for (case in cases) {
            assertEquals("link \"${case.link.take(24)}\" harus terdeteksi", 1, ShareLinkParser.findLinks(case.link).size)
            val map = ShareLinkParser.parseLink(case.link).toMap()
            for ((key, contains) in case.expects) {
                val value = map[key]
                assertNotNull("${case.link.take(24)}: key \"$key\" harus ada di $map", value)
                assertTrue(
                    "${case.link.take(24)}: $key=\"$value\" harus memuat \"$contains\"",
                    value!!.contains(contains)
                )
            }
        }
    }

    // ------------------------------------------------------------------
    // File teks format baru terbuka dengan nama aplikasi
    // ------------------------------------------------------------------

    @Test
    fun fileKtr_teksTerbuka_denganNamaAplikasi() {
        val content = "payload: GET /HTTP/1.1[crlf]Host: ktr.bug.id[crlf][crlf]\nProxy: 1.2.3.4:443\n"
        val result = SniffEngine.sniff(content.toByteArray(Charsets.UTF_8), "config.ktr")
        assertTrue(result.ok)
        assertEquals("KPN Tunnel Revolution (.ktr)", result.formatName)
        assertTrue(result.summary.any { it.first == "proxy" })
    }

    @Test
    fun fileEkstensiGanda_ktrTxt_dikenaliSebagaiKtr() {
        val content = "host: ktr.example.com\nport: 443\n"
        val result = SniffEngine.sniff(content.toByteArray(Charsets.UTF_8), "config.ktr.txt")
        assertTrue(result.ok)
        assertEquals("KPN Tunnel Revolution (.ktr)", result.formatName)
    }

    @Test
    fun fileFormatBaru_lainnya_denganNamaAplikasi() {
        val cases = listOf(
            "config.nad" to ("NadiaVPN (.nad)" to "server: 1.2.3.4\nport: 443\nuser: budi\npass: pw\n"),
            "config.1ftnl" to ("1FTunnel (.1ftnl)" to "host: 1f.example.com\nport: 443\nsni: 1f.bug.id\n"),
            "config.tnl" to ("Open Tunnel (.tnl)" to "payload: GET /HTTP/1.1[crlf]Host: otn.bug.id[crlf][crlf]\nproxy: 1.2.3.4:443\n"),
            "config.sa" to ("Surya Tunnel (.sa)" to "hostname: surya.id\nport: 443\nuuid: abc\n"),
            "config.idl" to ("IDL VPN (.idl)" to "host: idl.example.com\nport: 443\nuuid: x-y-z\n"),
            "config.ct" to ("Drack VPN / Draksystem (.ct)" to "server: drack.example.com:443\nusername: u\n"),
            "config.kozel" to ("KOZEL VPN (.kozel)" to "host: kozel.example.com\nport: 443\nuser: u\npass: p\n"),
            "config.pkconfig" to ("Pesawat Kertas (.pkconfig)" to "host: pk.example.com\nport: 443\n"),
            "config.ssc" to ("SSC Custom (.ssc)" to "server: ssc.example.com:443\nuser: u\npass: p\n"),
            "config.sip" to ("SocksIP (.sip)" to "host: sip.example.com\nport: 443\nuser: u\npass: p\n"),
            "config.rr" to ("RustRay (.rr)" to "host: rr.example.com\nport: 443\n")
        )
        for ((fileName, pair) in cases) {
            val (expectedFormat, content) = pair
            val result = SniffEngine.sniff(content.toByteArray(Charsets.UTF_8), fileName)
            assertTrue("$fileName harus terbuka: ${result.message}", result.ok)
            assertEquals("$fileName", expectedFormat, result.formatName)
        }
    }

    @Test
    fun fileV2_jsonTerbuka_denganNamaAplikasi() {
        val content = """{"add":"1.2.3.4","port":"443","id":"uuid-1","net":"ws"}"""
        val result = SniffEngine.sniff(content.toByteArray(Charsets.UTF_8), "config.v2")
        assertTrue(result.ok)
        assertEquals("eV2ray (.v2)", result.formatName)
    }

    // ------------------------------------------------------------------
    // Guard: file diproteksi password user tidak bocor sebagai JSON
    // ------------------------------------------------------------------

    @Test
    fun v2boxPasswordFlag_tanpaPassword_tidakBocorSebagaiJson() {
        // nonce 12 byte, tag 16 byte (agar lolos validasi bentuk), ciphertext
        // palsu — dekripsi kunci statis gagal → pesan password, bukan JSON.
        val doc = """{"magic":"v2box_export","version":"1","isPasswordProtected":true,""" +
            """"nonce":"AAAAAAAAAAAAAAAA","ciphertext":"AAAA","tag":"AAAAAAAAAAAAAAAAAAAAAA=="}"""
        val result = SniffEngine.sniff(doc.toByteArray(Charsets.UTF_8), "locked.v2box")
        assertTrue("harus gagal tanpa password", !result.ok)
        assertTrue("pesan harus menyebut password: ${result.message}", result.message!!.contains("password", ignoreCase = true))
    }
}
