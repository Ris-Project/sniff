/**
 * Registry format yang didukung — mengikuti daftar referensi grup
 * @fzstoresniffconfig / @fzdecrypter_bot:
 * 28 format file + 13 kelompok skema URI/teks. File teks yang format enkripsinya
 * belum diketahui tetap dibuka lewat jalur teks/base64 (semua field tampil),
 * dengan nama aplikasi sesuai daftar.
 */

/** Ekstensi file → nama aplikasi (termasuk alias .dt untuk Dark Tunnel). */
export const FILE_FORMATS = new Map([
  ["hc", "HTTP Custom"],
  ["ktr", "KPN Tunnel Revolution"],
  ["nad", "NadiaVPN"],
  ["xveon", "XVEON"],
  ["xvn", "XVEON"],
  ["v2box", "V2Box"],
  ["npvs", "NPVS"],
  ["npvt", "NPVT"],
  ["1ftnl", "1FTunnel"],
  ["tls", "TLS Tunnel"],
  ["hat", "HA Tunnel"],
  ["ssc", "SSC Custom"],
  ["sip", "SocksIP"],
  ["dark", "Dark Tunnel"],
  ["dt", "Dark Tunnel"],
  ["ehi", "HTTP Injector"],
  ["tnl", "Open Tunnel"],
  ["v2", "eV2ray"],
  ["nm", "NetMod"],
  ["ziv", "Zivpn"],
  ["sa", "Surya Tunnel"],
  ["st", "Surya Tunnel"],
  ["rr", "RustRay"],
  ["nx", "NxVPN"],
  ["nv", "NusaVpn"],
  ["pkconfig", "Pesawat Kertas"],
  ["cld", "Cloud Custom"],
  ["kozel", "KOZEL VPN"],
  ["lwk", "LUWAKLIEUK"],
  ["ct", "Drack VPN / Draksystem"],
  ["idl", "IDL VPN"],
]);

/** Skema link/URI → nama aplikasi (dipakai juga untuk teks kirim via bot). */
export const SCHEME_FORMATS = [
  // [regex scheme (case-insensitive, tanpa "://"), nama app]
  [/^v2box$/, "V2Box"],
  [/^(nad|nadia_sec_v2|nadia_sec_pw2)$/, "NadiaVPN"],
  [/^(xveontunnel|xveon|xvn|xvn1)$/, "XVEON"],
  [/^tls$/, "TLS Tunnel"],
  [/^1ftunnel$/, "1FTunnel"],
  [/^zivpn$/, "Zivpn"],
  [/^(dark|dtunnel|dt)$/, "Dark Tunnel"],
  [/^npvt-ssh$/, "NPVT"],
  [/^nm-[a-z0-9_-]+$/, "NetMod"],
  [/^(svpn4|surya[a-z0-9_-]*)$/, "Surya Tunnel"],
  [/^nxvpn$/, "NxVPN"],
  [/^nv$/, "NusaVpn"],
  [/^klmpk$/, "KLMPK VPN"],
];

/** Nama aplikasi untuk ekstensi (null bila bukan format daftar referensi). */
export function appForExt(ext) {
  const key = String(ext || "").toLowerCase().replace(/^\./, "");
  return FILE_FORMATS.get(key) || null;
}

export function fileLabelForExt(ext) {
  const app = appForExt(ext);
  if (app === null) return null;
  return `${app} (.${String(ext).toLowerCase().replace(/^\./, "")})`;
}

/**
 * Nama aplikasi untuk sebuah link. Skema berbasis "://" atau titik dua
 * (NADIA_SEC_V2:, xvn1:, svpn4:).
 */
export function appForLink(scheme) {
  const s = String(scheme || "").toLowerCase().replace(/:\/?\/?$/, "");
  for (const [re, app] of SCHEME_FORMATS) {
    if (re.test(s)) return app;
  }
  return null;
}

/** Daftar lengkap untuk perintah /format (persis mengikuti referensi). */
export function formatListText() {
  return [
    "<b>📁 Format File yang Didukung</b>",
    "1. .hc dan .hc.txt (HTTP Custom berbagai versi termasuk build 942, 934, 899, dan versi sebelumnya)",
    "2. .ktr dan .ktr.txt (KPN Tunnel Revolution)",
    "3. .nad dan .nad.txt (NadiaVPN file, termasuk yang memakai password)",
    "4. .xveon, .xveon.txt, .xvn, dan .xvn.txt (XVEON, termasuk yang memakai password)",
    "5. .v2box dan .v2box.txt (V2Box file, termasuk yang memakai password)",
    "6. .npvs dan .npvs.txt (NPVS versi 1 dan versi 5, termasuk yang memakai password)",
    "7. .npvt dan .npvt.txt (NPVT dan format teks NPVT-SSH)",
    "8. .1ftnl dan .1ftnl.txt (1FTunnel semua versi termasuk build 149, termasuk yang memakai password)",
    "9. .tls dan .tls.txt (TLS Tunnel)",
    "10. .hat dan .hat.txt (HA Tunnel)",
    "11. .ssc dan .ssc.txt (SSC Custom)",
    "12. .sip dan .sip.txt (SocksIP)",
    "13. .dark dan .dt (Dark Tunnel)",
    "14. .ehi (HTTP Injector)",
    "15. .tnl (Open Tunnel)",
    "16. .v2 (eV2ray)",
    "17. .nm (NetMod)",
    "18. .ziv (Zivpn)",
    "19. .sa, .sa.txt, .st, dan .st.txt (Surya Tunnel)",
    "20. .rr dan .rr.txt (RustRay)",
    "21. .nx dan .nx.txt (NxVPN)",
    "22. .nv dan .nv.txt (NusaVpn)",
    "23. .pkconfig dan .pkconfig.txt (Pesawat Kertas)",
    "24. .cld dan .cld.txt (Cloud Custom)",
    "25. .kozel dan .kozel.txt (KOZEL VPN)",
    "26. .lwk (LUWAKLIEUK, termasuk yang memakai password)",
    "27. .ct (Drack VPN / Draksystem)",
    "28. .idl (IDL VPN)",
    "",
    "<b>🔗 Format Link atau Teks URI yang Didukung</b>",
    "1. v2box:// (termasuk yang memakai password)",
    "2. nad://, NADIA_SEC_V2:, dan NADIA_SEC_PW2: (NadiaVPN, termasuk yang memakai password)",
    "3. xveontunnel://, xveon://, xvn://, dan xvn1: (XVEON, termasuk yang memakai password)",
    "4. tls:// (TLS Tunnel)",
    "5. 1ftunnel:// (1FTunnel semua versi termasuk build 149)",
    "6. zivpn:// (Zivpn)",
    "7. dark://, dtunnel://, dt://, atau link URI berawalan dark (Dark Tunnel)",
    "8. npvt-ssh:// (NPVT-SSH)",
    "9. nm-vmess://, nm-vless://, nm-dns://, nm-trojan://, nm-ssh://, nm-ssr://, nm-xray-json://, dan format nm- lainnya (NetMod)",
    "10. svpn4: dan surya...:// (Surya Tunnel)",
    "11. nxvpn:// (NxVPN)",
    "12. nv:// (NusaVpn)",
    "13. klmpk:// (KLMPK VPN)",
    "",
    "<b>⚙️ Perintah Tambahan di Bot</b>",
    "1. /start untuk memulai bot",
    "2. /format untuk melihat daftar format yang didukung",
    "3. /batal untuk membatalkan sesi input password config",
    "4. /bc untuk broadcast pengumuman ke grup yang tersimpan (khusus admin)",
  ].join("\n");
}
