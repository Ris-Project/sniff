package com.risproject.sniff.sniff

/**
 * Registry format yang didukung — mengikuti daftar referensi grup
 * @fzstoresniffconfig / @fzdecrypter_bot: 28 format file + 13 kelompok
 * skema URI. File teks yang format enkripsinya belum dipecahkan tetap dibuka
 * lewat jalur teks/base64 (semua field tampil) dengan nama aplikasi sesuai
 * daftar, mis. config.ktr → "KPN Tunnel Revolution (.ktr)".
 */
object FileFormats {

    /** Ekstensi file → nama aplikasi (termasuk alias .dt untuk Dark Tunnel). */
    val FILE_FORMATS: Map<String, String> = linkedMapOf(
        "hc" to "HTTP Custom",
        "ktr" to "KPN Tunnel Revolution",
        "nad" to "NadiaVPN",
        "xveon" to "XVEON",
        "xvn" to "XVEON",
        "v2box" to "V2Box",
        "npvs" to "NPVS",
        "npvt" to "NPVT",
        "1ftnl" to "1FTunnel",
        "tls" to "TLS Tunnel",
        "hat" to "HA Tunnel",
        "ssc" to "SSC Custom",
        "sip" to "SocksIP",
        "dark" to "Dark Tunnel",
        "dt" to "Dark Tunnel",
        "ehi" to "HTTP Injector",
        "tnl" to "Open Tunnel",
        "v2" to "eV2ray",
        "nm" to "NetMod",
        "ziv" to "Zivpn",
        "sa" to "Surya Tunnel",
        "st" to "Surya Tunnel",
        "rr" to "RustRay",
        "nx" to "NxVPN",
        "nv" to "NusaVpn",
        "pkconfig" to "Pesawat Kertas",
        "cld" to "Cloud Custom",
        "kozel" to "KOZEL VPN",
        "lwk" to "LUWAKLIEUK",
        "ct" to "Drack VPN / Draksystem",
        "idl" to "IDL VPN"
    )

    /** Skema link/URI → nama aplikasi. */
    private val SCHEME_FORMATS: List<Pair<Regex, String>> = listOf(
        Regex("^v2box$") to "V2Box",
        Regex("^(nad|nadia_sec_v2|nadia_sec_pw2)$") to "NadiaVPN",
        Regex("^(xveontunnel|xveon|xvn|xvn1)$") to "XVEON",
        Regex("^tls$") to "TLS Tunnel",
        Regex("^1ftunnel$") to "1FTunnel",
        Regex("^zivpn$") to "Zivpn",
        Regex("^(dark|dtunnel|dt|darktunnel)$") to "Dark Tunnel",
        Regex("^npvt-ssh$") to "NPVT",
        Regex("^nm-[a-z0-9_-]+$") to "NetMod",
        Regex("^(svpn4|surya[a-z0-9_-]*)$") to "Surya Tunnel",
        Regex("^nxvpn$") to "NxVPN",
        Regex("^nv$") to "NusaVpn",
        Regex("^klmpk$") to "KLMPK VPN"
    )

    /** Nama aplikasi untuk ekstensi (null bila bukan format daftar referensi). */
    fun appForExt(ext: String): String? {
        val key = ext.trim().lowercase().removePrefix(".")
        return FILE_FORMATS[key]
    }

    /** Label hasil, mis. "KPN Tunnel Revolution (.ktr)". */
    fun fileLabelForExt(ext: String): String? {
        val app = appForExt(ext) ?: return null
        return "$app (.${ext.trim().lowercase().removePrefix(".")})"
    }

    /**
     * Nama aplikasi untuk sebuah skema link (berbasis "://" atau titik dua:
     * NADIA_SEC_V2:, xvn1:, svpn4:).
     */
    fun appForLink(scheme: String): String? {
        val s = scheme.trim().lowercase().removeSuffix("://").removeSuffix(":").removeSuffix("/")
        for ((regex, app) in SCHEME_FORMATS) {
            if (regex.matches(s)) return app
        }
        return null
    }
}
