package com.risproject.sniff.sniff

/**
 * Pure-Kotlin ChaCha20 primitives (no provider dependency) needed by the
 * HTTP Custom HCX1/HCCFG formats.
 *
 * The implementation follows RFC 8439 for the 12-byte nonce variant and
 * draft-irtf-cfrg-xchacha for the 24-byte (XChaCha) variant. Only the raw
 * keystream XOR is exposed because every use here is unauthenticated
 * encryption: HTTP Custom strips the last 16 bytes of each blob before
 * decrypting and never verifies a Poly1305 tag on this layer.
 */
object ChaCha {

    private fun rotl(v: Int, n: Int): Int = (v shl n) or (v ushr (32 - n))

    private fun quarterRound(s: IntArray, a: Int, b: Int, c: Int, d: Int) {
        s[a] += s[b]; s[d] = rotl(s[d] xor s[a], 16)
        s[c] += s[d]; s[b] = rotl(s[b] xor s[c], 12)
        s[a] += s[b]; s[d] = rotl(s[d] xor s[a], 8)
        s[c] += s[d]; s[b] = rotl(s[b] xor s[c], 7)
    }

    private fun littleEndian(b: ByteArray, o: Int): Int =
        (b[o].toInt() and 0xff) or
            ((b[o + 1].toInt() and 0xff) shl 8) or
            ((b[o + 2].toInt() and 0xff) shl 16) or
            ((b[o + 3].toInt() and 0xff) shl 24)

    private fun storeLe(out: ByteArray, off: Int, word: Int) {
        out[off] = (word and 0xff).toByte()
        out[off + 1] = ((word ushr 8) and 0xff).toByte()
        out[off + 2] = ((word ushr 16) and 0xff).toByte()
        out[off + 3] = ((word ushr 24) and 0xff).toByte()
    }

    /** One RFC 8439 block: 32-bit counter in state[12], 12-byte nonce. */
    private fun block(key: ByteArray, nonce: ByteArray, counter: Int, out: ByteArray, outOff: Int) {
        val state = IntArray(16)
        state[0] = 0x61707865
        state[1] = 0x3320646e
        state[2] = 0x79622d32
        state[3] = 0x6b206574
        for (i in 0 until 8) state[4 + i] = littleEndian(key, i * 4)
        state[12] = counter
        for (i in 0 until 3) state[13 + i] = littleEndian(nonce, i * 4)
        chachaBlocks(state, out, outOff)
    }

    /** One ORIGINAL ChaCha20 block: 64-bit counter over state[12..13], 8-byte nonce. */
    private fun blockLegacy(key: ByteArray, nonce8: ByteArray, counter: Long, out: ByteArray, outOff: Int) {
        val state = IntArray(16)
        state[0] = 0x61707865
        state[1] = 0x3320646e
        state[2] = 0x79622d32
        state[3] = 0x6b206574
        for (i in 0 until 8) state[4 + i] = littleEndian(key, i * 4)
        state[12] = (counter and 0xffffffffL).toInt()
        state[13] = (counter ushr 32).toInt()
        state[14] = littleEndian(nonce8, 0)
        state[15] = littleEndian(nonce8, 4)
        chachaBlocks(state, out, outOff)
    }

    /** The common 20-round core shared by both layouts. */
    private fun chachaBlocks(state: IntArray, out: ByteArray, outOff: Int) {
        val working = state.copyOf()
        repeat(10) {
            quarterRound(working, 0, 4, 8, 12)
            quarterRound(working, 1, 5, 9, 13)
            quarterRound(working, 2, 6, 10, 14)
            quarterRound(working, 3, 7, 11, 15)
            quarterRound(working, 0, 5, 10, 15)
            quarterRound(working, 1, 6, 11, 12)
            quarterRound(working, 2, 7, 8, 13)
            quarterRound(working, 3, 4, 9, 14)
        }
        for (i in 0 until 16) {
            storeLe(out, outOff + i * 4, working[i] + state[i])
        }
    }

    /**
     * ChaCha20 keystream XOR. [nonce] must be 12 bytes (RFC 8439 layout) and
     * [initialCounter] is usually 1 (Go's chacha20 with SetCounter(1)).
     */
    fun xor(key: ByteArray, nonce: ByteArray, initialCounter: Int, data: ByteArray): ByteArray {
        require(key.size == 32) { "ChaCha20 key must be 32 bytes" }
        require(nonce.size == 12) { "ChaCha20 nonce must be 12 bytes" }
        val out = ByteArray(data.size)
        var counter = initialCounter
        var off = 0
        val ks = ByteArray(64)
        while (off < data.size) {
            block(key, nonce, counter, ks, 0)
            val n = minOf(64, data.size - off)
            for (i in 0 until n) {
                out[off + i] = (data[off + i].toInt() xor ks[i].toInt()).toByte()
            }
            off += n
            // Int overflow wraps, matching the 32-bit ChaCha counter semantics.
            counter++
        }
        return out
    }

    /**
     * HChaCha20 (draft-irtf-cfrg-xchacha section 2.2): derives a 32-byte
     * subkey from a 32-byte key and a 16-byte nonce.
     */
    fun hChaCha20(key: ByteArray, nonce16: ByteArray): ByteArray {
        require(key.size == 32) { "HChaCha20 key must be 32 bytes" }
        require(nonce16.size == 16) { "HChaCha20 nonce must be 16 bytes" }
        val state = IntArray(16)
        state[0] = 0x61707865
        state[1] = 0x3320646e
        state[2] = 0x79622d32
        state[3] = 0x6b206574
        for (i in 0 until 8) state[4 + i] = littleEndian(key, i * 4)
        for (i in 0 until 4) state[12 + i] = littleEndian(nonce16, i * 4)
        repeat(10) {
            quarterRound(state, 0, 4, 8, 12)
            quarterRound(state, 1, 5, 9, 13)
            quarterRound(state, 2, 6, 10, 14)
            quarterRound(state, 3, 7, 11, 15)
            quarterRound(state, 0, 5, 10, 15)
            quarterRound(state, 1, 6, 11, 12)
            quarterRound(state, 2, 7, 8, 13)
            quarterRound(state, 3, 4, 9, 14)
        }
        val words = intArrayOf(state[0], state[1], state[2], state[3], state[12], state[13], state[14], state[15])
        val out = ByteArray(32)
        for (i in words.indices) storeLe(out, i * 4, words[i])
        return out
    }

    /**
     * XChaCha20 keystream XOR with a 24-byte nonce, RFC 8439 counter starting
     * at 1. Matches Go's chacha20.NewUnauthenticatedCipher(key, nonce24) with
     * SetCounter(1).
     */
    fun xChaCha20Xor(key: ByteArray, nonce24: ByteArray, data: ByteArray): ByteArray {
        require(nonce24.size == 24) { "XChaCha20 nonce must be 24 bytes" }
        val subkey = hChaCha20(key, nonce24.copyOfRange(0, 16))
        val nonce12 = ByteArray(12)
        System.arraycopy(nonce24, 16, nonce12, 4, 8)
        return xor(subkey, nonce12, 1, data)
    }

    /**
     * ORIGINAL (pre-RFC8439) ChaCha20 keystream with an 8-byte nonce and a
     * 64-bit counter — the variant HTTP Custom's legacy container uses.
     * [byteOffset] seeks into the keystream (64 skips the first block,
     * matching PyCryptodome's ChaCha20(8-byte nonce).seek(64)).
     */
    fun legacyXor(key: ByteArray, nonce8: ByteArray, byteOffset: Long, data: ByteArray): ByteArray {
        require(key.size == 32) { "ChaCha20 key must be 32 bytes" }
        require(nonce8.size == 8) { "legacy ChaCha20 nonce must be 8 bytes" }
        val out = ByteArray(data.size)
        var blockIndex = byteOffset / 64
        var skip = (byteOffset % 64).toInt()
        var off = 0
        val ks = ByteArray(64)
        while (off < data.size) {
            blockLegacy(key, nonce8, blockIndex, ks, 0)
            var i = skip
            while (i < 64 && off < data.size) {
                out[off] = (data[off].toInt() xor ks[i].toInt()).toByte()
                off++; i++
            }
            skip = 0
            blockIndex++
        }
        return out
    }

    /**
     * XChaCha20-Poly1305 AEAD open (draft-irtf-cfrg-xchacha): HChaCha20
     * subkey, IETF nonce 0000||nonce[16..24], Poly1305 tag verified. The
     * HTTP Custom HCX4/HCCFG envelopes authenticate their data with this.
     */
    fun xChaCha20Poly1305Open(
        key: ByteArray,
        nonce24: ByteArray,
        ciphertextWithTag: ByteArray,
        aad: ByteArray
    ): ByteArray {
        require(nonce24.size == 24) { "XChaCha20 nonce must be 24 bytes" }
        val subkey = hChaCha20(key, nonce24.copyOfRange(0, 16))
        val nonce12 = ByteArray(12)
        System.arraycopy(nonce24, 16, nonce12, 4, 8)
        val aead = org.bouncycastle.crypto.modes.ChaCha20Poly1305()
        aead.init(
            false,
            org.bouncycastle.crypto.params.AEADParameters(
                org.bouncycastle.crypto.params.KeyParameter(subkey), 128, nonce12, aad
            )
        )
        val out = ByteArray(aead.getOutputSize(ciphertextWithTag.size))
        var off = aead.processBytes(ciphertextWithTag, 0, ciphertextWithTag.size, out, 0)
        off += aead.doFinal(out, off)
        return out.copyOfRange(0, off)
    }
}
