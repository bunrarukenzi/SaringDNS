# saring

Resolver DNS untuk ISP Indonesia yang memfilter domain dari daftar
**Trust Positif Komdigi**, lengkap dengan dashboard admin dan halaman blokir
bermerek ISP sendiri.

*English summary below.*

## Tampilan

Semua screenshot memakai data contoh, bukan trafik pelanggan asli.

![Ringkasan resolver: query per detik, persentase diblokir, cache hit, latensi, status DNSSEC, dan grafik trafik 24 jam](docs/img/ringkasan.png)

<table>
<tr>
<td width="50%"><img src="docs/img/log.png" alt="Log query live: waktu, IP klien, domain, tipe, dan hasil"><br><b>Log query</b> live, bisa disaring per IP klien dan domain</td>
<td width="50%"><img src="docs/img/trustpositif.png" alt="Halaman Trust Positif: jumlah domain aktif dan riwayat update"><br><b>Trust Positif</b>: jumlah domain aktif dan riwayat update otomatis</td>
</tr>
<tr>
<td><img src="docs/img/safesearch.png" alt="Pengaturan SafeSearch per subnet untuk Google, YouTube, Bing, dan DuckDuckGo"><br><b>SafeSearch</b> per subnet: Google, YouTube, Bing, DuckDuckGo</td>
<td><img src="docs/img/doh.png" alt="Status DNS terenkripsi (DoH dan DoT) beserta cara pakai di Android, browser, dan iPhone"><br><b>DNS terenkripsi</b> (DoH/DoT) dengan sertifikat Let's Encrypt otomatis</td>
</tr>
</table>

![Halaman blokir yang dilihat pelanggan saat membuka situs yang diblokir](docs/img/blokir.png)

## Cara kerja

```
pelanggan ──53──▶ dnsdist ──(lolos)──▶ unbound (127.0.0.1:5300) ──▶ internet
                    │
                    ├─ cek whitelist / blokir tambahan / Trust Positif (file CDB)
                    └─ diblokir ──▶ jawab IP block page (A/AAAA), NODATA untuk tipe lain

saring (satu binary Go)
  ├─ unduh daftar Trust Positif tiap 6 jam, validasi, bangun CDB baru secara atomik
  ├─ dashboard HTTPS :9443 (status, cek domain, whitelist, DNS lokal, ACL, log)
  └─ block page :80/:443 "Situs ini diblokir"
```

- **dnsdist** (repo resmi PowerDNS, seri 2.1) melayani query dan membaca daftar
  blokir dari file CDB, jadi 10 juta+ domain tidak dimuat ke RAM.
- **unbound** melakukan rekursi dengan validasi DNSSEC.
- **saring** mengelola semuanya. Kalau saring mati, DNS tetap jalan dengan
  daftar terakhir.

Daftar baru ditolak dan daftar lama tetap aktif bila: unduhan gagal, isinya
bukan daftar domain (misalnya halaman HTML), jumlahnya di bawah
`min_domains`, atau turun lebih dari `max_drop_percent` dibanding daftar
aktif. Penurunan drastis bisa disetujui dari dashboard.

## Kebutuhan

- Debian 12 (bookworm) atau 13 (trixie), amd64 atau arm64
- Minimal 2 vCPU, 2 GB RAM, 5 GB disk (lihat [docs/sizing.md](docs/sizing.md))
- Akses keluar ke `trustpositif.komdigi.go.id` dan `repo.powerdns.com`
- Port 53 belum dipakai program lain (bind9, dnsmasq)

## Instalasi

```sh
tar xzf saring-<versi>-linux-amd64.tar.gz
cd saring-<versi>
sudo sh install.sh
```

Installer akan menanyakan nama ISP, IP block page, prefix publik pelanggan,
dan password admin. Untuk otomatisasi:

```sh
sudo SARING_ISP_NAME="ISP Saya" SARING_BLOCK_IPV4=203.0.113.10 \
     SARING_ACL_EXTRA="203.0.113.0/24 2001:db8::/32" \
     sh install.sh --noninteractive
```

Tanpa `SARING_ADMIN_PASSWORD`, password acak dicetak sekali di akhir instalasi.

Installer aman dijalankan ulang (untuk upgrade binary): config dan password
lama tidak ditimpa.

## Pemakaian

| Perintah | Fungsi |
|---|---|
| `saring update [--force\|--accept]` | unduh daftar sekarang; `--accept` setujui daftar yang tertahan |
| `saring check <domain> [--client <ip>]` | lihat status blokir sebuah domain, dan SafeSearch untuk klien itu |
| `saring list <whitelist\|custom> [add\|remove <entri>]` | kelola whitelist / blokir tambahan |
| `saring reset-password [--generate]` | ganti password admin dashboard |
| `saring render-config` | tulis ulang config dnsdist/unbound dari `/etc/saring/saring.yaml` |

Whitelist: `contoh.com` hanya nama itu, `*.contoh.com` nama itu dan semua
subdomain. Whitelist selalu menang atas daftar blokir.

Setelah mengubah `/etc/saring/saring.yaml` manual:

```sh
sudo saring render-config && sudo systemctl restart dnsdist unbound saring
```

ACL yang diubah dari dashboard langsung aktif tanpa restart.

## Mode blokir

| `block.mode` | Jawaban untuk domain terblokir |
|---|---|
| `page` (default) | A/AAAA ke IP block page saring |
| `external` | CNAME ke `block.external_cname` (landing page lain) |
| `nxdomain` | NXDOMAIN, tanpa halaman |

Block page HTTPS memakai sertifikat self-signed, jadi browser akan
menampilkan peringatan untuk situs HTTPS yang diblokir. Itu wajar: tidak ada
ISP yang bisa memiliki sertifikat sah untuk domain orang lain.

## DNSSEC

unbound memvalidasi DNSSEC untuk semua jawaban (trust anchor otomatis dari
paket Debian). Kartu DNSSEC di Ringkasan menunjukkan berapa jawaban
tervalidasi dan berapa yang gagal validasi. `dnssec.enabled: false`
mematikan validasi; pakai hanya untuk troubleshooting.

## DNS terenkripsi (DoH dan DoT)

1. Buat nama host yang mengarah ke IP publik server, mis. `dns.contoh.id`.
2. Buka 80/tcp dari internet (Let's Encrypt memverifikasi lewat HTTP-01),
   443/tcp dan 853/tcp untuk pelanggan.
3. Isi `encrypted.hostname` di `/etc/saring/saring.yaml`, lalu
   `sudo systemctl restart saring`.

saring meminta sertifikat, menulis config dnsdist, dan merestart dnsdist
sekali. Perpanjangan (sisa < 30 hari) berjalan otomatis tanpa restart.
Untuk uji coba pertama, isi `encrypted.acme_directory` dengan direktori
staging Let's Encrypt (lihat contoh config) agar tidak kena batas
penerbitan. Saat DoH aktif, port 443 dipakai DoH dan halaman blokir hanya
tersedia lewat HTTP. Status dan cara setting perangkat ada di dashboard,
menu DNS terenkripsi.

## SafeSearch

Menu SafeSearch di dashboard memaksa mode aman Google, YouTube (moderat
atau ketat), Bing, dan DuckDuckGo untuk subnet yang dipilih, berlaku
langsung tanpa restart. Default tidak ada subnet yang kena. Domain yang
diblokir tetap diblokir, dan whitelist tidak melepas SafeSearch.

## Keamanan

- Jangan buka port 53 ke seluruh internet. Isi `acl` hanya dengan prefix
  pelanggan; resolver terbuka akan dipakai untuk serangan amplifikasi.
- Batasi dashboard (`dashboard.allow`) ke jaringan admin.
- Rate limit default 500 query/detik per IP klien (`rate_limit_qps`). Router
  pelanggan yang meneruskan DNS banyak rumah (RT/RW-net) memakai satu IP, jadi
  jangan pasang terlalu rendah.

## Uninstall

```sh
sudo sh uninstall.sh          # hapus saring, simpan config dan data
sudo sh uninstall.sh --purge  # hapus juga /etc/saring dan /var/lib/saring
```

## Pengembangan

```sh
make test         # go vet + go test -race
make dist         # tarball rilis di dist/
make integration  # uji end-to-end di host yang sudah ter-install (root)
```

---

## English summary

saring is a DNS resolver for Indonesian ISPs that filters domains on the
Komdigi **Trust Positif** blocklist. dnsdist answers queries and looks up the
blocklist in CDB files, unbound recurses with DNSSEC validation, and a single
Go binary downloads and validates the list every 6 hours, swaps it in
atomically, and serves an admin dashboard (HTTPS :9443) and a branded block
page (:80/:443). Install on Debian 12/13 with `sudo sh install.sh`. A bad
download (failed, HTML instead of a list, too small, or a sudden drop) never
replaces the active list.

## Lisensi

MIT, lihat [LICENSE](LICENSE). Perangkat lunak dan data pihak ketiga: [NOTICE.md](NOTICE.md).
