package com.risproject.sniff

import com.risproject.sniff.sniff.ChaCha
import com.risproject.sniff.sniff.Crypto
import com.risproject.sniff.sniff.DarkTunnelSniffer
import com.risproject.sniff.sniff.EhiSniffer
import com.risproject.sniff.sniff.HttpCustomXSniffer
import com.risproject.sniff.sniff.SniffEngine
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.util.Base64
import java.util.zip.GZIPOutputStream
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Round-trip tests: every fixture is built with the same algorithms the
 * target apps use (mirroring the reference decryptors), then pushed through
 * the real sniffers. Known-answer vectors come from RFC 8439, draft
 * draft-irtf-cfrg-xchacha, RFC 5869 and RFC 7914.
 */
class SniffersTest {

    // ------------------------------------------------------------------
    // Small helpers
    // ------------------------------------------------------------------

    private fun aesEcbEncryptPkcs7(key: ByteArray, plain: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/ECB/PKCS5Padding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"))
        return cipher.doFinal(plain)
    }

    private fun aesCbcEncryptPkcs7(key: ByteArray, iv: ByteArray, plain: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/CBC/PKCS5Padding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), IvParameterSpec(iv))
        return cipher.doFinal(plain)
    }

    private fun aesGcmEncrypt(key: ByteArray, iv: ByteArray, plain: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, iv))
        return cipher.doFinal(plain)
    }

    private fun hex(s: String): ByteArray = Crypto.hexDecode(s)

    private fun be32(out: java.io.OutputStream, v: Int) {
        out.write(((v ushr 24) and 0xff).toByte().toInt())
        out.write(((v ushr 16) and 0xff).toByte().toInt())
        out.write(((v ushr 8) and 0xff).toByte().toInt())
        out.write((v and 0xff).toByte().toInt())
    }

    private fun beStr(out: ByteArrayOutputStream, s: String) {
        val bytes = s.toByteArray(Charsets.UTF_8)
        be32(out, bytes.size)
        out.write(bytes)
    }

    private fun chachaDbNonce(): ByteArray {
        val nonce = ByteArray(12)
        System.arraycopy(ByteArray(8) { 0xdb.toByte() }, 0, nonce, 4, 8)
        return nonce
    }

    private val K1 = HttpCustomXSniffer.CHACHA_KEY_1
    private val K5 = hex("81342f558a6273bac4548d473f54c4ffc7c41747dee81369acab9c787d41ab9c")

    // ------------------------------------------------------------------
    // Primitive known-answer vectors
    // ------------------------------------------------------------------

    @Test
    fun chaCha20_matchesRfc8439BlockVector() {
        val key = hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
        val nonce = hex("000000090000004a00000000")
        val ks = ChaCha.xor(key, nonce, 1, ByteArray(64))
        assertEquals(
            "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e" +
                "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e",
            Crypto.hexEncode(ks)
        )
    }

    @Test
    fun chaCha20_matchesRfc8439SunscreenVector() {
        val key = hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
        val nonce = hex("000000000000004a00000000")
        val plain = ("Ladies and Gentlemen of the class of '99: If I could offer you only " +
            "one tip for the future, sunscreen would be it.").toByteArray(Charsets.UTF_8)
        val ct = ChaCha.xor(key, nonce, 1, plain)
        assertEquals(
            "6e2e359a2568f98041ba0728dd0d6981" + "e97e7aec1d4360c20a27afccfd9fae0b" +
                "f91b65c5524733ab8f593dabcd62b357" + "1639d624e65152ab8f530c359f0861d8" +
                "07ca0dbf500d6a6156a38e088a22b65e" + "52bc514d16ccf806818ce91ab7793736" +
                "5af90bbf74a35be6b40b8eedf2785e42" + "874d",
            Crypto.hexEncode(ct)
        )
    }

    @Test
    fun hChaCha20_matchesDraftVector() {
        val key = hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
        val nonce = hex("000000090000004a0000000031415927")
        assertEquals(
            "82413b4227b27bfed30e42508a877d73" + "a0f9e4d58a74a853c12ec41326d3ecdc",
            Crypto.hexEncode(ChaCha.hChaCha20(key, nonce))
        )
    }

    @Test
    fun hkdfSha256_matchesRfc5869Case1() {
        val okm = Crypto.hkdfSha256(
            ByteArray(22) { 0x0b },
            hex("000102030405060708090a0b0c"),
            hex("f0f1f2f3f4f5f6f7f8f9"),
            42
        )
        assertEquals(
            "3cb25f25faacd57a90434f64d0362f2a" + "2d2d0a90cf1a5a4c5db02d56ecc4c5bf" +
                "34007208d5b887185865",
            Crypto.hexEncode(okm)
        )
    }

    @Test
    fun pbkdf2Sha256_multiIteration_realVector() {
        // Vector cross-checked against Python hashlib.pbkdf2_hmac (1000 rounds
        // exercise the U_c = PRF(U_{c-1}) chain, which a broken accumulator
        // implementation fails). Salt+password come from the real .ziv fixture.
        val key = Crypto.pbkdf2HmacSha256(
            "fubvx788b46v".toByteArray(Charsets.UTF_8),
            hex("d1f4a899d5fed0dd49580f4f4df6cfe65f5605038f0cf643eba0ebcdbe25bfee")
        )
        assertEquals("1f2426c9db74859038fc5256436a0b7c", Crypto.hexEncode(key))
    }

    @Test
    fun pbkdf2Sha256_matchesRfc7914Vector() {
        val key = Crypto.pbkdf2HmacSha256(
            "passwd".toByteArray(Charsets.UTF_8),
            "salt".toByteArray(Charsets.UTF_8),
            1, 64
        )
        assertEquals(
            "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacb" +
                "c49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783",
            Crypto.hexEncode(key)
        )
    }

    // ------------------------------------------------------------------
    // HTTP Custom — legacy + HCX1 ordinary + HCCFG
    // ------------------------------------------------------------------

    private val HC_LEGACY_XOR = charArrayOf(
        '。', '〃', '〄', '々', '〆', '〇', '〈', '〉', '《', '》',
        '「', '」', '『', '』', '【', '】', '〒', '〓', '〔', '〕'
    )

    @Test
    fun httpCustomLegacy_sniffsRoundTrip() {
        val plain = "PAYLOAD[splitConfig]PROXY[splitConfig]false[splitConfig]false"
        val key = "hc_reborn_4"
        val aesKey = Crypto.sha1(key.toByteArray(Charsets.ISO_8859_1)).copyOfRange(0, 16)
        val blob = aesEcbEncryptPkcs7(aesKey, plain.toByteArray(Charsets.ISO_8859_1))
        val b64 = Base64.getEncoder().encodeToString(blob)
        val chars = CharArray(b64.length) { i ->
            (b64[i].code xor HC_LEGACY_XOR[i % HC_LEGACY_XOR.size].code).toChar()
        }
        val file = String(chars).toByteArray(Charsets.UTF_8)

        val result = SniffEngine.sniff(file, "config.hc")
        assertTrue(result.ok)
        assertTrue(result.formatName.startsWith("HTTP Custom"))
        val payload = result.summary.firstOrNull { it.first == "payload" }
        assertEquals("PAYLOAD", payload?.second)
    }

    @Test
    fun httpCustomOrdinary_sniffsRoundTrip() {
        val parts = "payloadtext|proxytext|false".toByteArray(Charsets.ISO_8859_1)
        val xyField = Crypto.hexEncode(ChaCha.xor(K1, chachaDbNonce(), 1, parts) + ByteArray(16))
        val rootJson = "{\"xy\":\"$xyField\",\"uv\":\"|\"}".toByteArray(Charsets.ISO_8859_1)
        val rootBytes = ChaCha.xor(K5, chachaDbNonce(), 1, rootJson) + ByteArray(16)
        val hx = Crypto.hexEncode(rootBytes)
        val data = ByteArray(hx.length) { i ->
            (hx[i].code xor HttpCustomXSniffer.OUTER_XOR_KEY[i % HttpCustomXSniffer.OUTER_XOR_KEY.size].toInt()).toByte()
        }

        val result = SniffEngine.sniff(data, "config.hc")
        assertTrue(result.ok)
        assertTrue(result.prettyJson!!.contains("payloadtext"))
        assertTrue(result.prettyJson!!.contains("proxytext"))
    }

    @Test
    fun httpCustomHccfg_sniffsRoundTrip() {
        val file = buildHccfgFile(schema = 7, hJson = "0", schedule = "n7")

        val result = SniffEngine.sniff(file, "config.hc")
        assertTrue("harus terbuka: ${result.message}", result.ok)
        assertTrue("pretty=${result.prettyJson!!.take(400)}", result.prettyJson!!.contains("\"v\": \"hello\""))
        assertTrue(result.prettyJson!!.contains("\"host\": \"1.2.3.4\""))
        assertTrue(result.prettyJson!!.contains("\"port\": \"22\""))
        // Complete summary: rows must be prebuilt from the decrypted sections.
        assertTrue(result.summary.any { it.first.startsWith("Host") && it.second == "1.2.3.4" })
        assertTrue(result.summary.any { it.first.startsWith("Username") && it.second == "u" })
    }

    /**
     * Builds a full HCCFG file with the given schema / h (lock flag) /
     * schedule, encrypted with the exact derivation the app uses.
     */
    private fun buildHccfgFile(schema: Int, hJson: String, schedule: String): ByteArray {
        val gkey = ByteArray(32) { 0x42 }
        val version = "test"
        val fieldCsv = "ssh"
        val header = "HCCFG".toByteArray() + byteArrayOf(0) +
            HttpCustomXSniffer.HC_APP_ID.toByteArray() + byteArrayOf(0) +
            "1".toByteArray() + byteArrayOf(0) +
            fieldCsv.toByteArray() + byteArrayOf(0) +
            version.toByteArray() + byteArrayOf(0) + gkey
        val headerKey = Crypto.hmacSha256(
            HttpCustomXSniffer.SEAL_KEY,
            byteArrayOf(0xd3.toByte()) + HttpCustomXSniffer.SEAL_INFO.copyOfRange(0, 32) + header
        )
        val appCfg = "app-config|$schedule|${HttpCustomXSniffer.HC_APP_ID}|1|$fieldCsv|$version"
        val g = Crypto.hkdfSha256(headerKey, gkey, appCfg.toByteArray(Charsets.UTF_8), 32)

        val meta = "{\"g\":{\"v\":\"hello\"}}".toByteArray(Charsets.UTF_8)
        val metaSalt = ByteArray(24) { 0x11 }
        val metaCt = ChaCha.xChaCha20Xor(g, metaSalt, meta) + ByteArray(16)

        val sec = ByteArrayOutputStream()
        sec.write("HPC1".toByteArray())
        be32(sec, 11)
        beStr(sec, "name")
        beStr(sec, "SSH")
        beStr(sec, "1.2.3.4")
        be32(sec, 22)
        beStr(sec, "u")
        beStr(sec, "p")
        beStr(sec, "")
        beStr(sec, "{}")
        be32(sec, 0)                      // flags
        sec.write(ByteArray(8))           // updated_at_ms (i64)
        beStr(sec, "direct")              // mode
        val secSalt = ByteArray(24) { 0x22 }
        val secCt = ChaCha.xChaCha20Xor(g, secSalt, sec.toByteArray()) + ByteArray(16)

        val envJson = ("{\"a\":\"HCCFG\",\"b\":$schema,\"c\":\"s1\",\"d\":\"h1\",\"e\":\"$schedule\"," +
            "\"f\":[\"ssh\"],\"g\":\"" + Crypto.hexEncode(gkey) + "\",\"h\":$hJson," +
            "\"i\":{\"a\":\"m\",\"b\":\"" + Crypto.hexEncode(metaSalt) + "\",\"c\":\"" +
            Crypto.hexEncode(metaCt) + "\"}," +
            "\"j\":[{\"a\":\"s0\",\"b\":\"" + Crypto.hexEncode(secSalt) + "\",\"c\":\"" +
            Crypto.hexEncode(secCt) + "\"}],\"n\":\"$version\"}").toByteArray(Charsets.UTF_8)
        val outerSalt = ByteArray(24) { 0x33 }
        val outerCt = ChaCha.xChaCha20Xor(HttpCustomXSniffer.STATIC_KEY, outerSalt, envJson)
        return outerSalt + outerCt + ByteArray(16)
    }

    // ------------------------------------------------------------------
    // UNLOCK: locked HCCFG files must be force-opened, not refused
    // ------------------------------------------------------------------

    @Test
    fun httpCustomHccfg_passwordLocked_forcedOpen() {
        val file = buildHccfgFile(schema = 7, hJson = "\"1\"", schedule = "n7")
        val result = SniffEngine.sniff(file, "locked-password.hc")
        assertTrue("file ber-password harus terbuka", result.ok)
        assertTrue(result.formatName.contains("dibuka paksa"))
        assertTrue(result.keyInfo!!.contains("dibuka paksa"))
        assertTrue(result.prettyJson!!.contains("\"v\": \"hello\""))
        assertTrue(result.summary.any { it.first == "host" && it.second == "1.2.3.4" })
    }

    @Test
    fun httpCustomHccfg_hwidLocked_n2_forcedOpen() {
        val file = buildHccfgFile(schema = 2, hJson = "0", schedule = "n2")
        val result = SniffEngine.sniff(file, "locked-hwid.hc")
        assertTrue("file terkunci HWID harus terbuka", result.ok)
        assertTrue(result.formatName.contains("dibuka paksa"))
        assertTrue(result.prettyJson!!.contains("host: 1.2.3.4"))
    }

    @Test
    fun httpCustomHccfg_hwidLocked_n8_booleanH_forcedOpen() {
        val file = buildHccfgFile(schema = 5, hJson = "true", schedule = "n8")
        val result = SniffEngine.sniff(file, "locked-hwid-n8.hc")
        assertTrue("file terkunci HWID n8 harus terbuka", result.ok)
        assertTrue(result.formatName.contains("dibuka paksa"))
    }

    @Test
    fun httpCustomHccfg_schema1_nowAttempted() {
        val file = buildHccfgFile(schema = 1, hJson = "0", schedule = "n7")
        val result = SniffEngine.sniff(file, "schema1.hc")
        assertTrue("schema 1 harus dicoba, bukan langsung ditolak", result.ok)
        assertTrue(result.prettyJson!!.contains("\"v\": \"hello\""))
    }

    // ------------------------------------------------------------------
    // Dark Tunnel (CFB8-built, MessagePack payload)
    // ------------------------------------------------------------------

    @Test
    fun darkTunnel_sniffsRoundTrip() {
        val key256 = DarkTunnelSniffer.KEY_256
        val key192 = DarkTunnelSniffer.KEY_192
        val iv = DarkTunnelSniffer.IV

        val innerPacked = packMsgpack(linkedMapOf<Any, Any>("p" to "s3cret"))
        val innerEnc = cfb8Encrypt(key192, iv, innerPacked)

        val outerPacked = packMsgpack(linkedMapOf<Any, Any>(
            "SSHHost" to "1.2.3.4",
            "SSHPort" to 22L,
            "EncryptedPassword" to innerEnc
        ))
        val outerEnc = cfb8Encrypt(key256, iv, outerPacked)

        // The real .dark file is base64(JSON), so encode it exactly like the
        // app exports it.
        val outerJson = "{\"name\":\"dark test\",\"encryptedLockedConfig\":\"" +
            Base64.getEncoder().encodeToString(outerEnc) + "\"}"
        val file = Base64.getEncoder()
            .encodeToString(outerJson.toByteArray(Charsets.UTF_8)).toByteArray(Charsets.UTF_8)

        val result = SniffEngine.sniff(file, "config.dark")
        assertTrue(result.ok)
        assertTrue(result.prettyJson!!.contains("1.2.3.4"))
        assertTrue(result.prettyJson!!.contains("s3cret"))
    }

    private fun cfb8Encrypt(key: ByteArray, iv: ByteArray, plain: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/CFB8/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), IvParameterSpec(iv))
        return cipher.doFinal(plain)
    }

    private fun packMsgpack(map: Map<Any, Any?>): ByteArray {
        val packer = org.msgpack.core.MessagePack.newDefaultBufferPacker()
        packer.packMapHeader(map.size)
        for ((k, v) in map) {
            packer.packString(k as String)
            when (v) {
                is String -> packer.packString(v)
                is Long -> packer.packLong(v)
                is ByteArray -> {
                    packer.packBinaryHeader(v.size)
                    packer.writePayload(v)
                }
                else -> throw IllegalArgumentException("value type")
            }
        }
        packer.close()
        return packer.toByteArray()
    }

    // ------------------------------------------------------------------
    // ZIVPN
    // ------------------------------------------------------------------

    @Test
    fun zivpn_sniffsRoundTrip() {
        val salt = "0123456789abcdef".toByteArray(Charsets.ISO_8859_1)
        val nonce = ByteArray(12) { 0x0a }
        val xml = "<entry key=\"host\">ssh.example.com</entry>" +
            "<entry key=\"user\">bidirect</entry>" +
            "<entry key=\"pass\">secret123</entry>"
        val key = Crypto.pbkdf2HmacSha256(
            "zivpn".toByteArray(Charsets.UTF_8), salt, 1000, 16
        )
        val ct = aesGcmEncrypt(key, nonce, xml.toByteArray(Charsets.UTF_8))
        val enc = Base64.getEncoder()
        val file = (enc.encodeToString(salt) + "." + enc.encodeToString(nonce) + "." +
            enc.encodeToString(ct)).toByteArray(Charsets.UTF_8)

        val result = SniffEngine.sniff(file, "config.ziv")
        assertTrue(result.ok)
        assertEquals("ssh.example.com", result.summary.firstOrNull { it.first == "host" }?.second)
        assertEquals("secret123", result.summary.firstOrNull { it.first == "pass" }?.second)
    }

    // ------------------------------------------------------------------
    // NetMod (URI payload)
    // ------------------------------------------------------------------

    @Test
    fun netMod_sniffsUriPayload() {
        val plain = "trojan://user:secret@1.2.3.4:443?sni=example.com&type=ws"
        val key = "<n3t5yn4^n3tm0d>".toByteArray(Charsets.ISO_8859_1)
        val ct = aesEcbEncryptPkcs7(key, plain.toByteArray(Charsets.UTF_8))
        val file = Base64.getEncoder().encodeToString(ct).toByteArray(Charsets.UTF_8)

        val result = SniffEngine.sniff(file, "config.nm")
        assertTrue(result.ok)
        assertEquals("trojan", result.summary.firstOrNull { it.first == "protocol" }?.second)
        assertEquals("1.2.3.4", result.summary.firstOrNull { it.first == "host" }?.second)
        assertEquals("user", result.summary.firstOrNull { it.first == "username" }?.second)
        assertEquals("secret", result.summary.firstOrNull { it.first == "password" }?.second)
        assertEquals("example.com", result.summary.firstOrNull { it.first == "sni" }?.second)
    }

    // ------------------------------------------------------------------
    // HA Tunnel
    // ------------------------------------------------------------------

    @Test
    fun hat_sniffsRoundTrip() {
        val key = Crypto.sha1("8515D40BD04D8C97".toByteArray(Charsets.ISO_8859_1))
            .copyOfRange(0, 16)
        val json = "{\"sni\":\"example.com\",\"user\":\"hatuser\",\"password\":\"hatpass\"}"
        val ct = aesEcbEncryptPkcs7(key, json.toByteArray(Charsets.UTF_8))
        val file = Base64.getEncoder().encodeToString(ct).toByteArray(Charsets.UTF_8)

        val result = SniffEngine.sniff(file, "config.hat")
        assertTrue(result.ok)
        assertTrue(result.prettyJson!!.contains("example.com"))
        assertTrue(result.prettyJson!!.contains("hatuser"))
    }

    // ------------------------------------------------------------------
    // TLS Tunnel
    // ------------------------------------------------------------------

    private val TLS_KEY_LITERAL =
        "0Vtx%\u0431\u043d\u043ea\u06363nh\u01b0nV5\u1ea1\u03c4\u03b7\u03c23"

    private fun tlsEncrypt(plaintext: ByteArray, key: ByteArray): ByteArray {
        val iv = ByteArray(36) { (it * 7 + 3).toByte() }
        val prefix = ByteArray(12) { 0x11 }
        val suffix = ByteArray(84) { 0x22 }
        val ciphertext = aesGcmEncrypt(key, iv, plaintext)
        val half = ciphertext.size / 2

        fun rev(b: ByteArray) = ByteArray(b.size) { i -> b[b.size - 1 - i] }
        val blob = prefix +
            rev(ciphertext.copyOfRange(0, half)) +
            rev(iv.copyOfRange(0, 18)) +
            rev(ciphertext.copyOfRange(half, ciphertext.size)) +
            rev(iv.copyOfRange(18, 36)) +
            suffix
        val text = Base64.getEncoder().encodeToString(blob).trimEnd('=')
        val reversed = String(ByteArray(text.length) { i -> text[text.length - 1 - i].code.toByte() })
        return (reversed + ":::::").toByteArray(Charsets.ISO_8859_1)
    }

    @Test
    fun tlsTunnel_sniffsRoundTrip() {
        val key = TLS_KEY_LITERAL.reversed().toByteArray(Charsets.UTF_8)
        assertEquals(32, key.size)
        val enc = Base64.getEncoder()
        val fields = listOf(
            "507", "0", "1", "false",
            enc.encodeToString("sshuser".toByteArray()),
            enc.encodeToString("sshpass".toByteArray()),
            enc.encodeToString("ssh.example.com".toByteArray()),
            "", "", "", "",
            "true",
            enc.encodeToString("GET / HTTP/1.1".toByteArray()),
            "true",
            enc.encodeToString("sni.example.com".toByteArray()),
            "false", "", "false", "", "",
            "false", "false", "false", "false", "",
            "false", "false",
            enc.encodeToString("hello note".toByteArray()),
            "true"
        )
        assertTrue(fields.size >= 29)
        val plaintext = fields.joinToString(":")
        val file = tlsEncrypt(plaintext.toByteArray(Charsets.UTF_8), key)

        val result = SniffEngine.sniff(file, "config.tls")
        assertTrue(result.ok)
        assertTrue(result.prettyJson!!.contains("ssh.example.com"))
        assertTrue(result.prettyJson!!.contains("sni.example.com"))
        assertTrue(result.prettyJson!!.contains("sshuser"))
    }

    // ------------------------------------------------------------------
    // V2Box
    // ------------------------------------------------------------------

    @Test
    fun v2box_sniffsRoundTrip() {
        val key = "V2BoxEncryptionKey2026_Secret!#%".toByteArray(Charsets.ISO_8859_1)
        val nonce = ByteArray(12) { 0x05 }
        val payload = "{\"configs\":[{\"configType\":\"vless\",\"remarks\":\"Test 1\"," +
            "\"server\":\"v.example.com\",\"serverPort\":\"443\"}],\"raws\":{}}"
        val ct = aesGcmEncrypt(key, nonce, payload.toByteArray(Charsets.UTF_8))
        val ciphertext = ct.copyOfRange(0, ct.size - 16)
        val tag = ct.copyOfRange(ct.size - 16, ct.size)
        val enc = Base64.getEncoder()
        val file = ("{\"version\":1,\"magic\":\"v2box_export\",\"isPasswordProtected\":false," +
            "\"ciphertext\":\"" + enc.encodeToString(ciphertext) + "\"," +
            "\"nonce\":\"" + enc.encodeToString(nonce) + "\"," +
            "\"tag\":\"" + enc.encodeToString(tag) + "\"}").toByteArray(Charsets.UTF_8)

        val result = SniffEngine.sniff(file, "config.v2box")
        assertTrue(result.ok)
        assertTrue(result.prettyJson!!.contains("v.example.com"))
        assertTrue(result.prettyJson!!.contains("Test 1"))
    }

    /**
     * UNLOCK: an export flagged isPasswordProtected=true that was actually
     * encrypted with the static key must still open (lock flag ignored).
     */
    @Test
    fun v2box_passwordFlagButStaticKey_stillOpens() {
        val key = "V2BoxEncryptionKey2026_Secret!#%".toByteArray(Charsets.ISO_8859_1)
        val nonce = ByteArray(12) { 0x05 }
        val payload = "{\"configs\":[{\"configType\":\"vless\",\"remarks\":\"Locked 1\"," +
            "\"server\":" + "\"v.example.com\",\"serverPort\":\"443\"}],\"raws\":{}}"
        val ct = aesGcmEncrypt(key, nonce, payload.toByteArray(Charsets.UTF_8))
        val ciphertext = ct.copyOfRange(0, ct.size - 16)
        val tag = ct.copyOfRange(ct.size - 16, ct.size)
        val enc = Base64.getEncoder()
        val file = ("{\"version\":1,\"magic\":\"v2box_export\",\"isPasswordProtected\":true," +
            "\"ciphertext\":\"" + enc.encodeToString(ciphertext) + "\"," +
            "\"nonce\":\"" + enc.encodeToString(nonce) + "\"," +
            "\"tag\":\"" + enc.encodeToString(tag) + "\"}").toByteArray(Charsets.UTF_8)

        val result = SniffEngine.sniff(file, "locked.v2box")
        assertTrue("flag password dengan kunci statis harus tetap terbuka", result.ok)
        assertTrue(result.prettyJson!!.contains("v.example.com"))
        assertTrue(result.prettyJson!!.contains("Locked 1"))
    }

    // ------------------------------------------------------------------
    // SlipNet
    // ------------------------------------------------------------------

    @Test
    fun slipnet_sniffsRoundTrip() {
        val key = hex("214F052025B2F949605A5429EC3D5FA80C2022C168AD946E68852D447214DBD3")
        val nonce = ByteArray(12) { 0x07 }
        val profile = "1|ssh|My Slip Profile|tunnel.example.com|1.1.1.1|none|10|SG|443|direct|0"
        val blob = byteArrayOf(0x01) + nonce +
            aesGcmEncrypt(key, nonce, profile.toByteArray(Charsets.UTF_8))
        val file = Base64.getEncoder().encodeToString(blob).toByteArray(Charsets.UTF_8)

        val result = SniffEngine.sniff(file, "config.slip")
        assertTrue(result.ok)
        assertTrue(result.prettyJson!!.contains("My Slip Profile"))
        assertTrue(result.prettyJson!!.contains("tunnel.example.com"))
    }

    // ------------------------------------------------------------------
    // sing-box .bpf
    // ------------------------------------------------------------------

    @Test
    fun bpf_sniffsRoundTrip() {
        val config = "{\"outbounds\":[{\"type\":\"vless\",\"server\":\"sb.example.com\"," +
            "\"server_port\":443,\"uuid\":\"11111111-2222-3333-4444-555555555555\"}]}"
        val gzipOut = ByteArrayOutputStream()
        GZIPOutputStream(gzipOut).use { gz ->
            fun uvarint(v: Int) {
                var x = v
                while (true) {
                    if (x and 0x7f == 0) {
                        gz.write(x)
                        return
                    }
                    gz.write((x and 0x7f) or 0x80)
                    x = x ushr 7
                }
            }
            val name = "My Sing-box".toByteArray(Charsets.UTF_8)
            uvarint(name.size)
            gz.write(name)
            be32(gz, 0)
            uvarint(config.length)
            gz.write(config.toByteArray(Charsets.UTF_8))
        }
        val file = byteArrayOf(0x03, 0x01) + gzipOut.toByteArray()

        val result = SniffEngine.sniff(file, "profile.bpf")
        assertTrue(result.ok)
        assertTrue(result.prettyJson!!.contains("My Sing-box"))
        assertTrue(result.prettyJson!!.contains("sb.example.com"))
    }

    // ------------------------------------------------------------------
    // HTTP Injector — bypass path + XXTEA
    // ------------------------------------------------------------------

    private fun xxteaEncrypt(data: ByteArray, key: ByteArray): ByteArray {
        var d = data
        val rem = d.size % 4
        if (rem != 0) {
            val padded = ByteArray(d.size + (4 - rem))
            System.arraycopy(d, 0, padded, 0, d.size)
            d = padded
        }
        val paddedKey = ByteArray(16)
        System.arraycopy(key, 0, paddedKey, 0, minOf(16, key.size))
        val n = d.size / 4
        val v = IntArray(n) { i ->
            (d[i * 4].toInt() and 0xff) or ((d[i * 4 + 1].toInt() and 0xff) shl 8) or
                ((d[i * 4 + 2].toInt() and 0xff) shl 16) or ((d[i * 4 + 3].toInt() and 0xff) shl 24)
        }
        val k = IntArray(4) { i ->
            (paddedKey[i * 4].toInt() and 0xff) or ((paddedKey[i * 4 + 1].toInt() and 0xff) shl 8) or
                ((paddedKey[i * 4 + 2].toInt() and 0xff) shl 16) or ((paddedKey[i * 4 + 3].toInt() and 0xff) shl 24)
        }
        val delta = 0x9e3779b9.toInt()
        var sum = 0
        var z = v[n - 1]
        var rounds = 6 + 52 / n
        while (rounds-- > 0) {
            sum += delta
            val e = (sum ushr 2) and 3
            for (p in 0 until n - 1) {
                val y = v[p + 1]
                val mx = (((z ushr 5) xor (y shl 2)) + ((y ushr 3) xor (z shl 4))) xor
                    ((sum xor y) + (k[(p and 3) xor e] xor z))
                v[p] = v[p] + mx
                z = v[p]
            }
            val y = v[0]
            // C's `for (p=0; p<n-1; p++)` exits with p == n-1, so the canonical
            // final step indexes the key with (n-1)&3.
            val mx = (((z ushr 5) xor (y shl 2)) + ((y ushr 3) xor (z shl 4))) xor
                ((sum xor y) + (k[(n - 1) and 3 xor e] xor z))
            v[n - 1] = v[n - 1] + mx
            z = v[n - 1]
        }
        val out = ByteArray(n * 4)
        for (i in 0 until n) {
            out[i * 4] = (v[i] and 0xff).toByte()
            out[i * 4 + 1] = ((v[i] ushr 8) and 0xff).toByte()
            out[i * 4 + 2] = ((v[i] ushr 16) and 0xff).toByte()
            out[i * 4 + 3] = ((v[i] ushr 24) and 0xff).toByte()
        }
        return out
    }

    @Test
    fun xxtea_roundTrips() {
        val key = EhiSniffer.EOO_MASTER_KEY
        val plain = "just a small xxtea test string!".toByteArray(Charsets.ISO_8859_1)
        val sniffer = EhiSniffer()
        val round = sniffer.xxteaDecrypt(xxteaEncrypt(plain, key), key)
        assertEquals(String(plain, Charsets.ISO_8859_1), String(round, Charsets.ISO_8859_1))
    }

    @Test
    fun ehi_sniffsBypassContainer() {
        val iv2 = ByteArray(16) { 0x13 }
        val configJson = ("{\"configSalt\":\"EVZJNI\"," +
            "\"version\":2,\"locked\":false," +
            "\"configMessage\":\"" + encodeConfigMessage("user: secret-user") + "\"}")
        val inner = xxteaEncrypt(configJson.toByteArray(Charsets.ISO_8859_1), EhiSniffer.EOO_MASTER_KEY)
        val garbage = aesCbcEncryptPkcs7(EhiSniffer.L2_KEY_STATIC, iv2, inner)
        val enc = Base64.getEncoder()
        val parts = enc.encodeToString(iv2) + ":filler:" + enc.encodeToString(garbage)
        val payload = aesCbcEncryptPkcs7(
            EhiSniffer.L1_KEY,
            EhiSniffer.SIDE_IVS[0],
            parts.toByteArray(Charsets.ISO_8859_1)
        )

        val container = ByteArrayOutputStream()
        fun writeUtf(s: String) {
            val bytes = s.toByteArray(Charsets.UTF_8)
            container.write(((bytes.size ushr 8) and 0xff).toByte().toInt())
            container.write((bytes.size and 0xff).toByte().toInt())
            container.write(bytes)
        }
        writeUtf("EHI-HEADER")
        container.write(ByteArray(8))
        writeUtf("EHI-NAME")
        container.write(ByteArray(8))
        be32(container, payload.size)
        container.write(ByteArray(8))
        container.write(payload)
        val file = container.toByteArray()

        val result = SniffEngine.sniff(file, "config.ehi")
        assertTrue(result.ok)
        assertTrue(result.prettyJson!!.contains("secret-user"))
        assertTrue(result.prettyJson!!.contains("2"))
    }

    private fun encodeConfigMessage(text: String): String {
        val keyChars = charArrayOf('E', 'H', 'I', 'M', 'S', 'G')
        val xored = CharArray(text.length) { i ->
            (text[i].code xor keyChars[i % keyChars.size].code).toChar()
        }
        val bytes = String(xored).toByteArray(Charsets.UTF_8)
        return Base64.getEncoder().encodeToString(bytes)
    }

    // ------------------------------------------------------------------
    // Fallbacks
    // ------------------------------------------------------------------

    @Test
    fun plainJson_fallsBackToUnencryptedResult() {
        val file = "{\"payload\":\"GET / HTTP/1.1\",\"host\":\"plain.example.com\"}"
            .toByteArray(Charsets.UTF_8)
        val result = SniffEngine.sniff(file, "unknown.cfg")
        assertTrue(result.ok)
        assertTrue(result.formatName.contains("JSON"))
        assertTrue(result.prettyJson!!.contains("plain.example.com"))
    }

    @Test
    fun base64Json_fallsBackToUnencryptedResult() {
        val inner = "{\"host\":\"b64.example.com\",\"port\":\"443\"}"
        val file = Base64.getEncoder().encodeToString(inner.toByteArray(Charsets.UTF_8))
            .toByteArray(Charsets.UTF_8)
        val result = SniffEngine.sniff(file, "unknown.cfg")
        assertTrue(result.ok)
        assertTrue(result.prettyJson!!.contains("b64.example.com"))
    }

    @Test
    fun unknownBinary_reportsSupportedFormats() {
        val file = ByteArray(64) { (it * 37 + 11).toByte() }
        val result = SniffEngine.sniff(file, "mystery.bin")
        assertFalse(result.ok)
        assertTrue(result.message!!.contains(".hc"))
        assertTrue(result.message!!.contains(".ehi"))
        assertTrue(result.rawPreview!!.isNotEmpty())
    }

    @Test
    fun corruption_reportsErrorNotCrash() {
        val result = SniffEngine.sniff(ByteArray(16) { 0x5a }, "broken.hat")
        assertFalse(result.ok)
    }

    // ------------------------------------------------------------------
    // Regression: encrypted .hc blobs must never surface as plain text
    // ------------------------------------------------------------------

    /**
     * Mimics the "v2ray.hc" failure: an encrypted blob that happens to decode
     * as valid UTF-8 (Latin-1 mojibake) and even contains '@'. The old plain
     * fallback showed this as "Teks config (tidak terenkripsi)" with garbage
     * content. It must be a clean error instead.
     */
    @Test
    fun binaryMojibake_isNeverReportedAsPlainTextConfig() {
        val sample = "è?6áu- B«Ç[ðI®gI±i°©1sêêèa%1H¾¤m+üüLeFêàz¼È¾¿2_è¿õâèôÂÃè=+h¾9¾È¤ý0ÔÃ+Jã"
        val sb = StringBuilder()
        while (sb.length < 9000) {
            sb.append(sample)
            if (sb.length % 7 == 0) sb.append('@')
        }
        val result = SniffEngine.sniff(sb.toString().toByteArray(Charsets.UTF_8), "v2ray.hc")
        assertFalse("mojibake tidak boleh dianggap teks config", result.ok)
        assertTrue(result.message!!.contains(".hc"))
    }

    /** Valid UTF-8 garbage made purely of ASCII, with an '@' and ':' inside. */
    @Test
    fun asciiNoise_isNeverReportedAsPlainTextConfig() {
        val noise = buildString {
            repeat(600) { i ->
                append(if (i % 11 == 0) '@' else (33 + (i * 17) % 90).toChar())
            }
        }
        val result = SniffEngine.sniff(noise.toByteArray(Charsets.UTF_8), "noise.hc")
        assertFalse(result.ok)
    }

    @Test
    fun vmessLink_isDecodedIntoFields() {
        val json = "{\"v\":\"2\",\"ps\":\"MyVPS\",\"add\":\"103.1.2.3\",\"port\":\"443\"," +
            "\"id\":\"b831381d-6324-4d53-ad4f-8cda48b30811\",\"aid\":\"0\",\"net\":\"ws\"," +
            "\"type\":\"none\",\"host\":\"cdn.example.com\",\"path\":\"/wss\",\"tls\":\"tls\"," +
            "\"sni\":\"sni.example.com\"}"
        val b64 = Base64.getEncoder().encodeToString(json.toByteArray(Charsets.UTF_8))
        val result = SniffEngine.sniff("vmess://$b64".toByteArray(Charsets.UTF_8), "v2ray.txt")
        assertTrue(result.ok)
        assertTrue(result.formatName.contains("vmess", ignoreCase = true))
        assertTrue(result.summary.any { it.first == "address" && it.second == "103.1.2.3" })
        assertTrue(result.summary.any { it.first == "port" && it.second == "443" })
        assertTrue(result.summary.any { it.first == "sni" && it.second == "sni.example.com" })
        assertTrue(result.prettyJson!!.contains("b831381d-6324-4d53-ad4f-8cda48b30811"))
    }

    @Test
    fun vlessLink_isDecodedIntoFields() {
        val link = "vless://b831381d-6324-4d53-ad4f-8cda48b30811@1.2.3.4:443" +
            "?encryption=none&security=tls&sni=cdn.example.com&type=ws&host=cdn.example.com" +
            "&path=%2Fvless#MyVLESS"
        val result = SniffEngine.sniff(link.toByteArray(Charsets.UTF_8), "akun.txt")
        assertTrue(result.ok)
        assertTrue(result.formatName.contains("vless", ignoreCase = true))
        assertTrue(result.summary.any { it.first == "address" && it.second == "1.2.3.4" })
        assertTrue(result.summary.any { it.first == "sni" && it.second == "cdn.example.com" })
        assertTrue(result.summary.any { it.first == "name" && it.second == "MyVLESS" })
    }

    @Test
    fun plainKeyText_stillDetectedAsTeksConfig() {
        val text = "payload: GET / HTTP/1.1[crlf]Host: example.com[crlf][crlf]\n" +
            "sshAddress: 5.6.7.8:22\npassword: rahasia123"
        val result = SniffEngine.sniff(text.toByteArray(Charsets.UTF_8), "catatan.txt")
        assertTrue(result.ok)
        assertTrue(result.formatName.contains("Teks config"))
        assertTrue(result.summary.any { it.first == "password" && it.second == "rahasia123" })
        assertTrue(result.summary.any { it.first == "sshaddress" && it.second == "5.6.7.8:22" })
    }

    // ------------------------------------------------------------------
    // Dark Tunnel — full 3-layer chain (reference layout)
    // ------------------------------------------------------------------

    private fun cfb128Encrypt(key: ByteArray, iv: ByteArray, plain: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/CFB128/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), IvParameterSpec(iv))
        return cipher.doFinal(plain)
    }

    /**
     * Builds a real Dark Tunnel file the way the app does:
     * darktunnel://base64url(JSON) with encryptedLockedConfig ->
     * AES-CFB128(KEY_256) -> msgpack {LockedAppConfig, EncryptedLockedConfig} ->
     * AES-CFB128(KEY_192) -> msgpack {InjectConfig, SshConfig, V2RayConfig}
     * with per-field AES-CFB128(KEY_192) encrypted PLAIN TEXT fields.
     */
    private fun buildDarkFile(
        v2rayJson: String,
        mode: String
    ): ByteArray {
        val encrypt = { key: ByteArray, plain: ByteArray ->
            if (mode == "cfb128") cfb128Encrypt(key, DarkTunnelSniffer.IV, plain)
            else cfb8Encrypt(key, DarkTunnelSniffer.IV, plain)
        }

        val payloadText = "GET http://serverku.example.com/ HTTP/1.1[crlf]Host: serverku.example.com[crlf][crlf]"
        val inject = packMsgpack(linkedMapOf<Any, Any>(
            "EncryptedPayload" to encrypt(DarkTunnelSniffer.KEY_192, payloadText.toByteArray(Charsets.UTF_8)),
            "EncryptedMode" to encrypt(DarkTunnelSniffer.KEY_192, "ssh".toByteArray(Charsets.UTF_8))
        ))
        val ssh = packMsgpack(linkedMapOf<Any, Any>(
            "EncryptedHost" to encrypt(DarkTunnelSniffer.KEY_192, "103.55.12.9".toByteArray(Charsets.UTF_8)),
            "SSHPort" to 22L,
            "EncryptedUser" to encrypt(DarkTunnelSniffer.KEY_192, "bidirect".toByteArray(Charsets.UTF_8)),
            "EncryptedPass" to encrypt(DarkTunnelSniffer.KEY_192, "rahasia99".toByteArray(Charsets.UTF_8))
        ))
        val v2ray = packMsgpack(linkedMapOf<Any, Any>(
            "EncryptedConfig" to encrypt(DarkTunnelSniffer.KEY_192, v2rayJson.toByteArray(Charsets.UTF_8))
        ))
        val layer2 = packMsgpack(linkedMapOf<Any, Any>(
            "InjectConfig" to inject,
            "SshConfig" to ssh,
            "V2RayConfig" to v2ray
        ))
        val layer1 = packMsgpack(linkedMapOf<Any, Any>(
            "LockedAppConfig" to packMsgpack(linkedMapOf<Any, Any>(
                "VersionCode" to 32L,
                "VersionName" to "1.0.26",
                "TunnelType" to "v2ray",
                "ExpiredAtTimestamp" to "1767225600"
            )),
            "EncryptedLockedConfig" to encrypt(DarkTunnelSniffer.KEY_192, layer2)
        ))

        val outerJson = "{\"name\":\"Config Siang\",\"type\":\"v2ray\",\"encryptedLockedConfig\":\"" +
            Base64.getUrlEncoder().withoutPadding()
                .encodeToString(encrypt(DarkTunnelSniffer.KEY_256, layer1)) + "\"}"
        val text = "darktunnel://" + Base64.getUrlEncoder().withoutPadding()
            .encodeToString(outerJson.toByteArray(Charsets.UTF_8))
        return text.toByteArray(Charsets.UTF_8)
    }

    @Test
    fun darkTunnel_textFields_completeUnpack_cfb128() {
        val v2ray = "{\"outbounds\":[{\"settings\":{\"vnext\":[{" +
            "\"address\":\"104.18.7.11\",\"port\":443," +
            "\"users\":[{\"id\":\"b831381d-6324-4d53-ad4f-8cda48b30811\"}]}]}}]}"
        val file = buildDarkFile(v2ray, "cfb128")
        val result = SniffEngine.sniff(file, "config.dark")
        assertTrue("dark harus terbuka: ${result.message}", result.ok)

        // Layer-3 plain text fields must appear as TEXT, never as integers,
        // with the ORIGINAL Encrypted* key names (channel-style output).
        assertTrue(result.summary.any { it.first == "EncryptedPayload" && it.second.startsWith("GET http://") })
        assertEquals("ssh", result.summary.firstOrNull { it.first == "EncryptedMode" }?.second)
        assertEquals("103.55.12.9", result.summary.firstOrNull { it.first == "EncryptedHost" }?.second)
        assertEquals("bidirect", result.summary.firstOrNull { it.first == "EncryptedUser" }?.second)
        assertEquals("rahasia99", result.summary.firstOrNull { it.first == "EncryptedPass" }?.second)
        assertEquals("22", result.summary.firstOrNull { it.first == "SSHPort" }?.second)

        // Key names keep the Encrypted prefix exactly like the reference results.
        assertTrue(result.prettyJson!!.contains("EncryptedPayload"))
        assertTrue(result.prettyJson!!.contains("EncryptedHost"))

        // LockedAppConfig metadata is included.
        assertTrue(result.prettyJson!!.contains("1.0.26"))
        assertTrue(result.prettyJson!!.contains("v2ray"))

        // V2Ray config JSON parsed completely with UUID visible.
        assertTrue(result.prettyJson!!.contains("b831381d-6324-4d53-ad4f-8cda48b30811"))
        assertTrue(result.prettyJson!!.contains("104.18.7.11"))
    }

    @Test
    fun darkTunnel_cfb8Variant_stillOpens() {
        val file = buildDarkFile(
            "{\"log\":{\"level\":\"info\"},\"inbounds\":[],\"outbounds\":[]}",
            "cfb8"
        )
        val result = SniffEngine.sniff(file, "lama.dark")
        assertTrue("dark CFB8 harus terbuka: ${result.message}", result.ok)
        assertTrue(result.summary.any { it.first == "EncryptedHost" && it.second == "103.55.12.9" })
    }

    @Test
    fun darkTunnel_v2rayTemplateVars_stillParsed() {
        val withVar = "{\"outbounds\":[{\"port\":" + "\$PORT" + ",\"settings\":{\"vnext\":[]}}]}"
        val file = buildDarkFile(withVar, "cfb128")
        val result = SniffEngine.sniff(file, "template.dark")
        assertTrue(result.ok)
        // The $PORT placeholder must be visible instead of the JSON being dropped.
        assertTrue(result.prettyJson!!.contains("\$PORT"))
    }

    // ------------------------------------------------------------------
    // HTTP Custom — mojibake repair + honest error attribution
    // ------------------------------------------------------------------

    /** AES-ECB encrypt with NoPadding (input must be 16-aligned, zero-padded). */
    private fun aesEcbEncryptNoPad(key: ByteArray, plain: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/ECB/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"))
        return cipher.doFinal(plain)
    }

    /** Re-encodes bytes the way a text channel does: Latin-1 chars saved as UTF-8. */
    private fun doubleEncodeAsUtf8(data: ByteArray): ByteArray {
        val sb = StringBuilder()
        for (b in data) {
            sb.appendCodePoint(b.toInt() and 0xff)
        }
        return sb.toString().toByteArray(Charsets.UTF_8)
    }

    @Test
    fun httpCustom_mojibakeRepaired_sniffsRoundTrip() {
        // New-style export: the raw AES blob is written as Latin-1 text that a
        // text channel then re-saves as UTF-8 (the C2/C3 mojibake pattern seen
        // in the user's failing file: HEX 2F C2 B7 C3 B6 ...).
        val plain = "PAYLOAD[splitConfig]HOSTKU[splitConfig]false[splitConfig]false"
        val padded = plain.toByteArray(Charsets.ISO_8859_1) +
            ByteArray((16 - plain.length % 16) % 16)
        val aesKey = Crypto.sha1("hc_reborn_4".toByteArray(Charsets.ISO_8859_1)).copyOfRange(0, 16)
        val blob = aesEcbEncryptNoPad(aesKey, padded)
        val mangled = doubleEncodeAsUtf8(blob)

        val result = SniffEngine.sniff(mangled, "rusak.hc")
        assertTrue("mojibake .hc harus terbuka: ${result.message}", result.ok)
        assertTrue(result.formatName.startsWith("HTTP Custom"))
        assertEquals("PAYLOAD", result.summary.firstOrNull { it.first == "payload" }?.second)
        assertEquals("HOSTKU", result.summary.firstOrNull { it.first == "proxy" }?.second)
    }

    @Test
    fun httpCustom_textChannelMangledClassic_sniffsRoundTrip() {
        // Classic CJK-obfuscated file whose UTF-16 chars were truncated to
        // Latin-1 bytes and re-saved as UTF-8 — the lenient deobfuscation
        // recovers the base64 from the low bytes.
        val plain = "PAYLOADKU[splitConfig]ssh.server.com:22[splitConfig]false"
        val aesKey = Crypto.sha1("hc_reborn_4".toByteArray(Charsets.ISO_8859_1)).copyOfRange(0, 16)
        val blob = aesEcbEncryptNoPad(
            aesKey,
            plain.toByteArray(Charsets.ISO_8859_1) +
                ByteArray((16 - plain.length % 16) % 16)
        )
        val b64 = Base64.getEncoder().encodeToString(blob)
        val chars = CharArray(b64.length) { i ->
            (b64[i].code xor HC_LEGACY_XOR[i % HC_LEGACY_XOR.size].code).toChar()
        }
        val latinBytes = ByteArray(chars.size) { i -> (chars[i].code and 0xff).toByte() }
        val mangled = doubleEncodeAsUtf8(latinBytes)

        val result = SniffEngine.sniff(mangled, "kiriman.hc")
        assertTrue("file kirim-teks harus terbuka: ${result.message}", result.ok)
        assertEquals("PAYLOADKU", result.summary.firstOrNull { it.first == "payload" }?.second)
    }

    @Test
    fun hcFailure_errorIsAttributedToHcEngine_notBpf() {
        // Binary garbage that no sniffer can open, presented as a .hc file.
        val garbage = ByteArray(600) { i -> ((i * 31 + 7) % 256).toByte() }
        val result = SniffEngine.sniff(garbage, "bener.hc")
        assertFalse(result.ok)
        val message = result.message ?: ""
        val primary = message.substringBefore("\n\nSemua mesin dekripsi")
        assertTrue("error utama harus menyebut HTTP Custom: $message", primary.contains("HTTP Custom"))
        assertFalse(
            "error utama tidak boleh salah tunjuk engine .bpf: $primary",
            primary.contains(".bpf")
        )
    }
}
