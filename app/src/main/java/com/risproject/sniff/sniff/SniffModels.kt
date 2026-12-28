package com.risproject.sniff.sniff

/** Result of sniffing one config file, ready to be rendered by the UI. */
data class SniffOutcome(
    val ok: Boolean,
    val formatName: String,
    val fileName: String,
    val sizeBytes: Int,
    val keyInfo: String? = null,
    val summary: List<Pair<String, String>> = emptyList(),
    val prettyJson: String? = null,
    val message: String? = null,
    val rawPreview: String? = null,
    /** Teks config polos (fallback tanpa enkripsi) — sumber ekstraksi akun. */
    val plainText: String? = null,
    /** Semua akun tunnel (vmess://, user:pass@host:port, ...) menyatu siap salin. */
    val accounts: List<String> = emptyList()
)

class DecryptionException(message: String, cause: Throwable? = null) : Exception(message, cause)
