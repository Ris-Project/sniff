package com.risproject.sniff.sniff

import java.security.MessageDigest
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Low-level crypto helpers shared by every sniffer. All primitives are pure
 * javax.crypto / java.security so the app has no native dependency and every
 * cipher behaves identically on any Android device.
 */
object Crypto {

    /** Base64 that accepts standard and URL-safe alphabets, with or without padding. */
    fun decodeBase64Flexible(value: String): ByteArray {
        val clean = value.trim().replace('\n', ' ').replace('\r', ' ')
            .replace('-', '+').replace('_', '/')
            .filterNot { it == ' ' || it == '\t' }
        val padded = clean + "=".repeat((4 - clean.length % 4) % 4)
        return Base64.getMimeDecoder().decode(padded)
    }

    fun sha116(text: String): ByteArray =
        MessageDigest.getInstance("SHA-1").digest(text.toByteArray(Charsets.UTF_8)).copyOfRange(0, 16)

    fun aesEcbDecryptNoPad(key: ByteArray, data: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/ECB/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"))
        return cipher.doFinal(data)
    }

    fun aesCfbDecrypt(key: ByteArray, iv: ByteArray, data: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/CFB8/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), IvParameterSpec(iv))
        return cipher.doFinal(data)
    }

    /**
     * AES-CFB with 128-bit (full block) feedback — the mode the Go
     * implementations of the Dark Tunnel format use. Java's bare "CFB" is
     * CFB8, which is why this variant exists separately.
     */
    fun aesCfb128Decrypt(key: ByteArray, iv: ByteArray, data: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/CFB128/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), IvParameterSpec(iv))
        return cipher.doFinal(data)
    }

    /** AES-GCM decrypt-and-verify; [ciphertextWithTag] = ciphertext + 16-byte tag. */
    fun aesGcmDecrypt(key: ByteArray, nonce: ByteArray, ciphertextWithTag: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        return cipher.doFinal(ciphertextWithTag)
    }

    /**
     * PBKDF2-HMAC-SHA256 implemented with javax.crypto.Mac so the byte-oriented
     * password handling matches PyCryptodome / BouncyCastle exactly (no char[]
     * encoding ambiguity) and works on every API level.
     */
    fun pbkdf2HmacSha256(
        password: ByteArray,
        salt: ByteArray,
        iterations: Int = 1000,
        dkLen: Int = 16
    ): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(password, "HmacSHA256"))
        val hashLen = 32
        val blocks = (dkLen + hashLen - 1) / hashLen
        val out = ByteArray(dkLen)
        var filled = 0
        for (block in 1..blocks) {
            val first = ByteArray(salt.size + 4)
            System.arraycopy(salt, 0, first, 0, salt.size)
            first[salt.size] = ((block ushr 24) and 0xff).toByte()
            first[salt.size + 1] = ((block ushr 16) and 0xff).toByte()
            first[salt.size + 2] = ((block ushr 8) and 0xff).toByte()
            first[salt.size + 3] = (block and 0xff).toByte()
            // U_1 = PRF(P, S || INT(i)); U_c = PRF(U_{c-1}) — the PRF chain
            // always feeds the PREVIOUS U block, never the XOR accumulator.
            var u = mac.doFinal(first)
            val t = u.copyOf()
            for (round in 2..iterations) {
                u = mac.doFinal(u)
                for (j in t.indices) t[j] = (t[j].toInt() xor u[j].toInt()).toByte()
            }
            val n = minOf(hashLen, dkLen - filled)
            System.arraycopy(t, 0, out, filled, n)
            filled += n
        }
        return out
    }

    /** Validates PKCS7 padding and returns the unpadded bytes, or null when invalid. */
    fun stripPkcs7(data: ByteArray): ByteArray? {
        if (data.isEmpty()) return null
        val padLen = data[data.size - 1].toInt() and 0xff
        if (padLen < 1 || padLen > 16 || padLen > data.size) return null
        for (i in data.size - padLen until data.size) {
            if ((data[i].toInt() and 0xff) != padLen) return null
        }
        return data.copyOfRange(0, data.size - padLen)
    }

    fun isMostlyPrintableUtf8(data: ByteArray): Boolean {
        if (data.isEmpty()) return false
        val text = try {
            data.toString(Charsets.UTF_8)
        } catch (_: Exception) {
            return false
        }
        if ('\uFFFD' in text) return false
        return text.count { it == '\n' || it == '\r' || it == '\t' || !it.isISOControl() } >= text.length * 0.95
    }

    /** First bytes as hex + printable string dump, shown when nothing could be decrypted. */
    fun rawPreview(data: ByteArray, limit: Int = 256): String {
        val slice = data.copyOfRange(0, minOf(limit, data.size))
        val hex = slice.joinToString(" ") { String.format("%02X", it) }
        val printable = slice.toString(Charsets.ISO_8859_1)
            .map { if (it.code in 32..126) it else '.' }
            .joinToString("")
        return "HEX (${slice.size}/${data.size} byte):\n$hex\n\nSTRINGS:\n$printable"
    }

    // ---------------------------------------------------------------------
    // Extended helpers used by the wider format support (HCX1/HCCFG, EHI,
    // TLS Tunnel, V2Box, SlipNet, HA Tunnel, sing-box .bpf).
    // ---------------------------------------------------------------------

    fun hexDecode(value: String): ByteArray {
        val clean = value.filterNot { it == ' ' || it == '\n' || it == '\r' || it == '\t' }
        require(clean.length % 2 == 0) { "hex string has odd length" }
        return ByteArray(clean.length / 2) { i ->
            ((Character.digit(clean[i * 2], 16) shl 4) or Character.digit(clean[i * 2 + 1], 16)).toByte()
        }
    }

    fun hexEncode(data: ByteArray): String =
        data.joinToString("") { String.format("%02x", it) }

    fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(data)
    }

    fun sha256(data: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(data)

    fun sha1(data: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-1").digest(data)

    /** HKDF-SHA256 extract-and-expand (RFC 5869). */
    fun hkdfSha256(ikm: ByteArray, salt: ByteArray, info: ByteArray, length: Int): ByteArray {
        val prk = hmacSha256(if (salt.isEmpty()) ByteArray(32) else salt, ikm)
        val out = ByteArray(length)
        var t = ByteArray(0)
        var filled = 0
        var counter = 1
        while (filled < length) {
            val input = t + info + byteArrayOf(counter.toByte())
            t = hmacSha256(prk, input)
            val n = minOf(t.size, length - filled)
            System.arraycopy(t, 0, out, filled, n)
            filled += n
            counter++
        }
        return out
    }

    /** PBKDF2-HMAC-SHA1 with configurable iteration count and key length. */
    fun pbkdf2HmacSha1(password: ByteArray, salt: ByteArray, iterations: Int, dkLen: Int): ByteArray {
        val mac = Mac.getInstance("HmacSHA1")
        mac.init(SecretKeySpec(password, "HmacSHA1"))
        val hashLen = 20
        val blocks = (dkLen + hashLen - 1) / hashLen
        val out = ByteArray(dkLen)
        var filled = 0
        for (block in 1..blocks) {
            val first = ByteArray(salt.size + 4)
            System.arraycopy(salt, 0, first, 0, salt.size)
            first[salt.size] = ((block ushr 24) and 0xff).toByte()
            first[salt.size + 1] = ((block ushr 16) and 0xff).toByte()
            first[salt.size + 2] = ((block ushr 8) and 0xff).toByte()
            first[salt.size + 3] = (block and 0xff).toByte()
            var u = mac.doFinal(first)
            val t = u.copyOf()
            for (round in 2..iterations) {
                u = mac.doFinal(t)
                for (j in t.indices) t[j] = (t[j].toInt() xor u[j].toInt()).toByte()
            }
            val n = minOf(hashLen, dkLen - filled)
            System.arraycopy(t, 0, out, filled, n)
            filled += n
        }
        return out
    }

    /** AES-CBC decrypt with strict PKCS7 unpadding. */
    fun aesCbcDecrypt(key: ByteArray, iv: ByteArray, data: ByteArray): ByteArray {
        require(iv.size == 16) { "CBC IV must be 16 bytes" }
        require(data.size % 16 == 0) { "CBC data length must be a multiple of 16" }
        val cipher = Cipher.getInstance("AES/CBC/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), IvParameterSpec(iv))
        val plain = cipher.doFinal(data)
        return stripPkcs7(plain) ?: throw DecryptionException("Padding PKCS7 tidak valid")
    }

    /** AES-CBC decrypt without unpadding. */
    fun aesCbcDecryptNoPad(key: ByteArray, iv: ByteArray, data: ByteArray): ByteArray {
        require(iv.size == 16) { "CBC IV must be 16 bytes" }
        require(data.size % 16 == 0) { "CBC data length must be a multiple of 16" }
        val cipher = Cipher.getInstance("AES/CBC/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), IvParameterSpec(iv))
        return cipher.doFinal(data)
    }

    /** AES-GCM decrypt with a 16-byte key length tag and arbitrary nonce size. */
    fun aesGcmDecrypt(key: ByteArray, iv: ByteArray, ciphertextWithTag: ByteArray, tagBits: Int = 128): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(tagBits, iv))
        return cipher.doFinal(ciphertextWithTag)
    }

    /**
     * PKCS7 unpad with the soft fallback used by HA Tunnel: when the padding
     * is not valid, trailing control bytes and spaces are trimmed instead.
     */
    fun stripPkcs7Soft(data: ByteArray): ByteArray {
        val strict = stripPkcs7(data)
        if (strict != null) return strict
        var end = data.size
        while (end > 0) {
            val last = data[end - 1].toInt() and 0xff
            if (last < 32 || last == 32) end-- else break
        }
        return data.copyOfRange(0, end)
    }

    /** Gzip inflate with a sane output cap. */
    fun gunzip(data: ByteArray, maxBytes: Int = 4 shl 20): ByteArray {
        java.util.zip.GZIPInputStream(java.io.ByteArrayInputStream(data)).use { gz ->
            val out = java.io.ByteArrayOutputStream()
            val buf = ByteArray(8192)
            var total = 0
            while (true) {
                val n = gz.read(buf)
                if (n < 0) break
                total += n
                if (total > maxBytes) throw DecryptionException("Hasil dekompresi terlalu besar")
                out.write(buf, 0, n)
            }
            return out.toByteArray()
        }
    }

    /**
     * Gate for the plain-text fallback: real config text is essentially ASCII.
     * Encrypted blobs that accidentally survive a UTF-8 decode are full of
     * accented/CJK mojibake and fail this check, so they are never shown as
     * "teks config" again.
     */
    fun isMostlyAsciiPrintable(text: String, minRatio: Double = 0.85): Boolean {
        if (text.isEmpty()) return false
        if ('\uFFFD' in text) return false
        val ok = text.count { it.code in 32..126 || it == '\n' || it == '\r' || it == '\t' }
        return ok >= text.length * minRatio
    }

    /** Decodes bytes as UTF-8 text, or null when the bytes are not valid UTF-8. */
    fun utf8OrNull(data: ByteArray): String? = try {
        val text = data.toString(Charsets.UTF_8)
        if ('\uFFFD' in text) null else text
    } catch (_: Exception) {
        null
    }
}
