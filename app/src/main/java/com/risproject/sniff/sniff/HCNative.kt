package com.risproject.sniff.sniff

/**
 * HTTP Custom "native" key derivation (build 899 / 934 / 942 + HCX4 envelope).
 *
 * The app derives HKDF keys through a native SHA-256 whose HMAC key blocks
 * are pre-expanded, so the decoder must continue SHA-256 from midstates.
 * The midstates below were published by the verified multi-vpn-decryptor-rs
 * reference (MIT) for containers 10 (n11), 12 (n15) and 14 (n19).
 */
object HCNative {

    // 32-byte signing-certificate digest embedded in the app.
    val CERTIFICATE_DIGEST: ByteArray = Crypto.hexDecode(
        "95dd433d7e4a0be02d55cc62553edcfc8f077fe780be5a7da7f861c2558dc181"
    )

    // SHA-256 states after the native HMAC's 64-byte ipad/opad blocks.
    private val V4_IPAD_STATE = intArrayOf(
        -2108597606, -152304132, -162482483, 1379896550,
        -302769684, 493708659, 1727994761, -200670847
    )
    private val V4_OPAD_STATE = intArrayOf(
        -2112333055, 902514878, -613664698, -1116647739,
        1651976367, -609557285, 1178582925, -2002631807
    )
    private val V5_IPAD_STATE = intArrayOf(
        -1430439394, 1029939729, -434785416, 1184920855,
        301320884, -1481705431, -2084088773, 764877495
    )
    private val V5_OPAD_STATE = intArrayOf(
        1111477113, -992133688, 1473778860, 375450969,
        -609015625, -868707743, 116490302, -485290901
    )
    private val N19_IPAD_STATE = intArrayOf(
        -1100425056, 1232260235, -77447366, 1907523938,
        -17112574, -1198344489, 1629559989, 1202800814
    )
    private val N19_OPAD_STATE = intArrayOf(
        703355784, -408237008, -403073632, -33083909,
        495542960, 55850971, -1146518687, 1268325923
    )

    // ------------------------------------------------------------------
    // SHA-256 with midstate continuation
    // ------------------------------------------------------------------

    private val K = intArrayOf(
        1116352408, 1899447441, -1245643825, -373957723, 961987163, 1508970993, -1841331548, -1424204075,
        -670586216, 310598401, 607225278, 1426881987, 1925078388, -2132889090, -1680079193, -1046744716,
        -459576895, -272742522, 264347078, 604807628, 770255983, 1249150122, 1555081692, 1996064986,
        -1740746414, -1473132947, -1341970488, -1084653625, -958395405, -710438585, 113926993, 338241895,
        666307205, 773529912, 1294757372, 1396182291, 1695183700, 1986661051, -2117940946, -1838011259,
        -1564481375, -1474664885, -1035236496, -949202525, -778901479, -694614492, -200395387, 275423344,
        430227734, 506948616, 659060556, 883997877, 958139571, 1322822218, 1537002063, 1747873779,
        1955562222, 2024104815, -2067236844, -1933114872, -1866530822, -1538233109, -1090935817, -965641998
    )

    private fun rotr(x: Int, n: Int): Int = (x ushr n) or (x shl (32 - n))

    /** One SHA-256 compression step over [block] (16 words, big-endian). */
    private fun compress(state: IntArray, block: ByteArray) {
        val w = IntArray(64)
        for (i in 0 until 16) {
            w[i] = ((block[i * 4].toInt() and 0xff) shl 24) or
                ((block[i * 4 + 1].toInt() and 0xff) shl 16) or
                ((block[i * 4 + 2].toInt() and 0xff) shl 8) or
                (block[i * 4 + 3].toInt() and 0xff)
        }
        for (i in 16 until 64) {
            val s0 = rotr(w[i - 15], 7) xor rotr(w[i - 15], 18) xor (w[i - 15] ushr 3)
            val s1 = rotr(w[i - 2], 17) xor rotr(w[i - 2], 19) xor (w[i - 2] ushr 10)
            w[i] = w[i - 16] + s0 + w[i - 7] + s1
        }
        var a = state[0]; var b = state[1]; var c = state[2]; var d = state[3]
        var e = state[4]; var f = state[5]; var g = state[6]; var h = state[7]
        for (i in 0 until 64) {
            val s1 = rotr(e, 6) xor rotr(e, 11) xor rotr(e, 25)
            val ch = (e and f) xor (e.inv() and g)
            val t1 = h + s1 + ch + K[i] + w[i]
            val s0 = rotr(a, 2) xor rotr(a, 13) xor rotr(a, 22)
            val maj = (a and b) xor (a and c) xor (b and c)
            val t2 = s0 + maj
            h = g; g = f; f = e; e = d + t1
            d = c; c = b; b = a; a = t1 + t2
        }
        state[0] += a; state[1] += b; state[2] += c; state[3] += d
        state[4] += e; state[5] += f; state[6] += g; state[7] += h
    }

    /**
     * Finishes a SHA-256 that already processed exactly one 64-byte block
     * (the midstate) over [data]. The length field covers both blocks.
     */
    internal fun finishHmacState(midstate: IntArray, data: ByteArray): ByteArray {
        val padded = java.io.ByteArrayOutputStream()
        padded.write(data)
        padded.write(0x80)
        while (padded.size() % 64 != 56) padded.write(0)
        val totalBits = (64L + data.size) * 8
        for (shift in 56 downTo 0 step 8) {
            padded.write(((totalBits ushr shift) and 0xff).toInt())
        }
        val bytes = padded.toByteArray()
        val state = midstate.copyOf()
        var off = 0
        while (off < bytes.size) {
            compress(state, bytes.copyOfRange(off, off + 64))
            off += 64
        }
        val out = ByteArray(32)
        for (i in 0 until 8) {
            out[i * 4] = (state[i] ushr 24).toByte()
            out[i * 4 + 1] = (state[i] ushr 16).toByte()
            out[i * 4 + 2] = (state[i] ushr 8).toByte()
            out[i * 4 + 3] = state[i].toByte()
        }
        return out
    }

    /** HKDF-SHA256 expand, single output block (counter byte 1 appended). */
    private fun hkdfExpandOne(salt: ByteArray, ikm: ByteArray, info: ByteArray): ByteArray {
        val prk = Crypto.hmacSha256(salt, ikm)
        return Crypto.hmacSha256(prk, info + byteArrayOf(1))
    }

    /**
     * The native two-round HMAC: the fixed key blocks are represented by
     * their precomputed SHA-256 midstates.
     */
    private fun deriveNative(
        domain: Byte,
        ipadState: IntArray,
        opadState: IntArray,
        prefix: ByteArray,
        salt: ByteArray,
        info: ByteArray
    ): ByteArray {
        val material = ByteArray(1 + CERTIFICATE_DIGEST.size + prefix.size)
        material[0] = domain
        System.arraycopy(CERTIFICATE_DIGEST, 0, material, 1, CERTIFICATE_DIGEST.size)
        System.arraycopy(prefix, 0, material, 1 + CERTIFICATE_DIGEST.size, prefix.size)
        val inner = finishHmacState(ipadState, material)
        val ikm = finishHmacState(opadState, inner)
        return hkdfExpandOne(salt, ikm, info)
    }

    /** HCX4 envelope key + n11 (container 10) key derivation. */
    fun deriveKey(prefix: ByteArray, salt: ByteArray, info: ByteArray): ByteArray =
        deriveNative(0xe9.toByte(), V4_IPAD_STATE, V4_OPAD_STATE, prefix, salt, info)

    /** n15 (container 12) session key. */
    fun deriveV5Key(aad: ByteArray, salt: ByteArray): ByteArray =
        deriveNative(0xf1.toByte(), V5_IPAD_STATE, V5_OPAD_STATE, aad, salt, "hc-config-content-v12".toByteArray())

    /** n19 (container 14) session key. */
    fun deriveN19Key(aad: ByteArray, salt: ByteArray): ByteArray =
        deriveNative(0xf1.toByte(), N19_IPAD_STATE, N19_OPAD_STATE, aad, salt, "hc-config-content-v14".toByteArray())

    /** Per-section key for n15/n19 sessions. */
    fun deriveV5PartKey(sessionKey: ByteArray, sectionAad: ByteArray): ByteArray =
        hkdfExpandOne("hc-config-part-v12".toByteArray(), sessionKey, sectionAad)
}
