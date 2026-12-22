package com.risproject.sniff.sniff

/** Result of sniffing one config file, ready to be rendered by the UI. */
data class SniffOutcome(
    val ok: Boolean,
    val formatName: String,
    val fileName: String,
    val sizeBytes: Long,
    val keyInfo: String? = null,
    val summary: List<Pair<String, String>> = emptyList(),
    val prettyJson: String? = null,
    val message: String? = null,
    val rawPreview: String? = null
)

class DecryptionException(message: String, cause: Throwable? = null) : Exception(message, cause)
