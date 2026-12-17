# Sizing

Angka di bawah diukur di Debian 12, dnsdist 2.1.4, unbound 1.17.1, daftar
Trust Positif 10.472.018 domain (Desember 2026).

## Hasil uji

| Item | Hasil |
|---|---|
| Update daftar (unduh 235 MB + validasi + bangun CDB) | ±30 detik |
| Ukuran CDB Trust Positif | ±600 MB disk |
| Puncak RAM proses saring saat update | ±1,1 GB (dikembalikan ke OS setelah selesai) |
| RAM saring saat diam | ±10 MB |
| RAM dnsdist | ±60 MB (CDB dibaca lewat page cache) |
| Throughput, 4 vCPU, dnsperf di mesin yang sama | 19.375 QPS, 0% hilang, latensi rata-rata 5 ms |

## Dampak dashboard v2

Diukur di VM 4 vCPU dengan ±170 QPS trafik pelanggan asli.

| Ukuran | v1 | v2 |
|---|---|---|
| CPU saring | 0,9% satu core (rata-rata 4,8 jam) | 0,67% satu core (jendela 60 detik, 2 menit setelah start) |
| RSS saring | 118 MB setelah 4,8 jam | 152 MB 2 menit setelah start |
| Disk tambahan | – | `metrics.bin` 403 KB (tetap, riwayat 7 hari) |

Riwayat metrik di memori kecil: ring 10 detik (360 titik) dan ring menit
(10.080 titik) totalnya di bawah 1 MB. RSS tepat setelah start lebih tinggi
karena alokasi saat membangun ulang daftar; tidak bertambah karena metrik.
Collector memanggil API dnsdist sekali tiap 10 detik.

## Dampak DNSSEC, DoH/DoT dan SafeSearch

Diukur di VM 4 vCPU, 4 GB dengan ±110 QPS trafik pelanggan asli,
DNSSEC aktif, DoH/DoT aktif (sertifikat Let's Encrypt), SafeSearch dengan
semua layanan tapi tanpa subnet. Proses baru jalan ±2,5 menit.

| Proses | CPU (satu core) | RSS |
|---|---|---|
| saring | 0,2–0,5% | 27 MB |
| dnsdist | 8,2–8,5% | 268 MB, 172 MB di antaranya halaman CDB bersama (page cache) |
| unbound | 6,0% | 191 MB |

Aturan SafeSearch memakai `QNameSetRule` lebih dulu, jadi `LuaRule` hanya
jalan untuk nama kandidat SafeSearch (domain Google, YouTube, Bing,
DuckDuckGo); query lain tidak menyentuh Lua. Pool `safesearch` punya packet
cache sendiri (20.000 entri). Saat DNSSEC aktif unbound memvalidasi tiap
jawaban; cache membuat biaya ini kecil setelah hangat. Sertifikat
diperbarui otomatis 30 hari sebelum habis; dnsdist memuat ulang sertifikat
tanpa restart.

## Rekomendasi

| Pelanggan | vCPU | RAM | Disk |
|---|---|---|---|
| sampai ±5.000 | 2 | 2 GB | 10 GB |
| sampai ±20.000 | 4 | 4 GB | 20 GB |
| lebih dari itu | 8+ | 8 GB+, `tuning.cache_entries` dinaikkan | 20 GB |

RAM lebih membuat lookup daftar blokir tetap di page cache (lebih cepat).
Saat update, disk perlu ruang kosong sekitar dua kali ukuran CDB (file baru
dibangun sebelum yang lama diganti).

Satu rumah tangga rata-rata 1–5 query/detik saat jam sibuk; 20.000 QPS cukup
untuk ±5.000–10.000 pelanggan dengan ruang cadangan. Untuk redundansi,
jalankan dua server saring dan beri pelanggan keduanya sebagai DNS primer
dan sekunder.
