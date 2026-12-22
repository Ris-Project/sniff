package com.risproject.sniff.sniff

import com.google.gson.JsonParser

/**
 * Dispatches a sniffed file to the right decryptor. The extension selects the
 * order; unknown extensions simply try every sniffer until one succeeds.
 */
object SniffEngine {

    private val HC = HttpCustomSniffer()
    private val DARK = DarkTunnelSniffer()
    private val ZIV = ZivSniffer()
    private val NM = NetModSniffer()

    /** Keys shown in the summary card, in the order they appear. */
    private val INTERESTING = Regex(
        "(?i)payload|proxy|sni|host|address|server|port|user|pass|uuid|expire|expired|note|banned|auth|type|protocol"
    )

    fun sniff(bytes: ByteArray, fileName: String): SniffOutcome {
        val ext = fileName.substringAfterLast('.', "").lowercase()
        val order = when (ext) {
            "hc" -> listOf("hc", "dark", "nm", "ziv")
            "dark" -> listOf("dark", "hc", "nm", "ziv")
            "ziv" -> listOf("ziv", "dark", "hc", "nm")
            "nm" -> listOf("nm", "hc", "dark", "ziv")
            else -> listOf("nm", "hc", "dark", "ziv")
        }

        var lastMessage = "Format file tidak didukung."
        for (which in order) {
            try {
                return when (which) {
                    "hc" -> HC.sniff(bytes, fileName)
                    "dark" -> DARK.sniff(bytes, fileName)
                    "ziv" -> ZIV.sniff(bytes, fileName)
                    else -> NM.sniff(bytes, fileName)
                }
            } catch (e: DecryptionException) {
                lastMessage = e.message ?: lastMessage
            } catch (e: Exception) {
                lastMessage = e.message ?: lastMessage
            }
        }
        return SniffOutcome(
            ok = false,
            formatName = "Tidak dikenali",
            fileName = fileName,
            sizeBytes = bytes.size,
            message = lastMessage,
            rawPreview = Crypto.rawPreview(bytes)
        )
    }

    /**
     * Flattens a JSON document into ordered rows and keeps only the keys that
     * look interesting (payload, host, port, user, password, ...).
     */
    fun interestingRows(json: String, limit: Int = 14): List<Pair<String, String>> {
        val rows = flattenJson(json)
        return rows.filter { (key, value) -> value.isNotBlank() && INTERESTING.containsMatchIn(key) }
            .let { if (it.size > limit) it.take(limit) else it }
    }

    private fun flattenJson(json: String): List<Pair<String, String>> {
        return try {
            flatten(JsonParser.parseString(json), "")
        } catch (_: Exception) {
            emptyList()
        }
    }

    private fun flatten(element: com.google.gson.JsonElement, prefix: String): List<Pair<String, String>> {
        return when {
            element.isJsonObject -> element.asJsonObject.entrySet().flatMap { (key, child) ->
                val path = if (prefix.isEmpty()) key else "$prefix.$key"
                flatten(child, path)
            }
            element.isJsonArray -> element.asJsonArray.mapIndexed { index, child ->
                flatten(child, "$prefix[$index]")
            }.flatten()
            element.isJsonNull -> emptyList()
            else -> listOf(prefix to element.asJsonPrimitive.asString)
        }
    }
}
