package com.risproject.sniff.sniff

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.util.zip.GZIPInputStream

/**
 * sing-box profile export (.bpf) sniffer.
 *
 * The container is not encrypted: byte 0 is the message type (0x03 profile),
 * byte 1 the container version, and the rest is a gzip stream holding a
 * length-prefixed profile name, profile type, and the sing-box JSON (plus
 * remote subscription metadata for remote profiles).
 */
class BpfSniffer {

    companion object {
        private const val MAX_INFLATED = 4 shl 20
        private const val MAX_FIELD_LEN = 1 shl 20
        private const val MAX_UVARINT_BYTES = 10
    }

    fun sniff(bytes: ByteArray, fileName: String): SniffOutcome {
        if (bytes.size < 3) throw DecryptionException("File .bpf terlalu pendek")
        if ((bytes[0].toInt() and 0xff) != 0x03) {
            throw DecryptionException("File .bpf bukan tipe profile content (0x03)")
        }
        val version = bytes[1].toInt() and 0xff

        val inflated = try {
            Crypto.gunzip(bytes.copyOfRange(2, bytes.size), MAX_INFLATED)
        } catch (e: DecryptionException) {
            throw e
        } catch (_: Exception) {
            throw DecryptionException("Isi .bpf bukan stream gzip yang valid")
        }

        var pos = 0
        fun uvarint(): Int {
            var shift = 0
            var value = 0L
            var count = 0
            while (true) {
                if (pos >= inflated.size) throw DecryptionException("Uvarint .bpf terpotong")
                if (count++ >= MAX_UVARINT_BYTES) throw DecryptionException("Uvarint .bpf tidak valid")
                val b = inflated[pos++].toInt() and 0xff
                value = value or ((b and 0x7f).toLong() shl shift)
                if (b and 0x80 == 0) break
                shift += 7
            }
            if (value < 0 || value > MAX_FIELD_LEN) throw DecryptionException("Panjang field .bpf tidak wajar")
            return value.toInt()
        }

        fun take(n: Int): ByteArray {
            if (n < 0 || pos + n > inflated.size) throw DecryptionException("Field .bpf terpotong")
            val out = inflated.copyOfRange(pos, pos + n)
            pos += n
            return out
        }

        fun int32be(): Int {
            val b = take(4)
            return ((b[0].toInt() and 0xff) shl 24) or ((b[1].toInt() and 0xff) shl 16) or
                ((b[2].toInt() and 0xff) shl 8) or (b[3].toInt() and 0xff)
        }

        val name = String(take(uvarint()), Charsets.UTF_8)
        val type = int32be()
        val configLength = uvarint()
        val config = String(take(configLength), Charsets.UTF_8)

        val typeLabel = when (type) {
            0 -> "local"
            1 -> "iCloud"
            2 -> "remote"
            else -> type.toString()
        }

        val pretty = linkedMapOf<String, Any?>(
            "format" to "sing-box profile export (.bpf)",
            "containerVersion" to version,
            "name" to name,
            "profileType" to typeLabel
        )

        if (type == 2) {
            val sourceLength = uvarint()
            val source = String(take(sourceLength), Charsets.UTF_8)
            pretty["subscriptionUrl"] = source
            var autoUpdate = false
            if (pos < inflated.size) {
                autoUpdate = inflated[pos++].toInt() != 0
            }
            if (version >= 1 && pos + 4 <= inflated.size) {
                pretty["autoUpdateIntervalMinutes"] = int32be()
            }
            if (pos + 8 <= inflated.size) {
                var ts = 0L
                for (i in 0 until 8) {
                    ts = (ts shl 8) or (inflated[pos + i].toLong() and 0xff)
                }
                pos += 8
                pretty["lastUpdatedEpoch"] = ts
            }
            pretty["autoUpdate"] = autoUpdate
        }

        pretty["config"] = try {
            com.google.gson.JsonParser.parseString(config)
        } catch (_: Exception) {
            config
        }

        val json = com.google.gson.GsonBuilder().setPrettyPrinting().disableHtmlEscaping()
            .create().toJson(pretty)

        val summary = mutableListOf<Pair<String, String>>()
        summary.add("name" to name)
        summary.add("type" to typeLabel)
        SniffEngine.interestingRows(config).take(40).forEach { summary.add(it) }

        return SniffOutcome(
            ok = true,
            formatName = "sing-box profile (.bpf)",
            fileName = fileName,
            sizeBytes = bytes.size,
            keyInfo = "Container gzip + varint (tanpa enkripsi)",
            summary = summary,
            prettyJson = json
        )
    }
}
