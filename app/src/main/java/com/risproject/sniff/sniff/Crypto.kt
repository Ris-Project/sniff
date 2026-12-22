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
        val cipher = Cipher.getInstance("AES/CFB/NoPadding")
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
}
