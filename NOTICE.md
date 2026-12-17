# Notice

saring dirilis dengan lisensi MIT, lihat [LICENSE](LICENSE).

## Data pihak ketiga

- Daftar domain Trust Positif diunduh langsung dari server Komdigi saat
  runtime. Daftar itu tidak disertakan dalam repositori ini.
- Repositori ini tidak memuat logo atau merek Komdigi. Halaman blokir hanya
  menautkan ke situs resmi Trust Positif.

## Perangkat lunak pihak ketiga

Dipasang oleh installer dari repositori resminya, tidak didistribusikan
ulang:

- dnsdist (PowerDNS), GPLv2
- Unbound (NLnet Labs), BSD-3-Clause

Disertakan di binary (embed):

- uPlot 1.6.32 (Leon Sorokin), MIT — `internal/web/static/uplot.min.js`
  (sha256 `19c8d4c6ad88929a79f4ae49d6f7161566dfd0ba3d15cc495e974f787eb78f1f`)
  dan `uplot.min.css` (sha256
  `df630c6a8d6f8eeaff264b50f73ce5b114f646ffd9a0bb74f049b0a00135fa04`), dari
  `https://registry.npmjs.org/uplot/-/uplot-1.6.32.tgz` (integritas npm
  sha512 terverifikasi). Teks lisensi: `internal/web/static/uplot.LICENSE`.

Dependensi Go (lihat `go.mod`):

- github.com/colinmarc/cdb (MIT)
- github.com/dnstap/golang-dnstap (Apache-2.0)
- github.com/farsightsec/golang-framestream (Apache-2.0)
- github.com/miekg/dns (BSD-3-Clause)
- golang.org/x/crypto, golang.org/x/term (BSD-3-Clause)
- google.golang.org/protobuf (BSD-3-Clause)
- gopkg.in/yaml.v3 (MIT / Apache-2.0)
