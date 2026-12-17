#!/bin/sh
# Uji integrasi di host yang sudah menjalankan install.sh (butuh root).
# Menambah entri uji ke daftar custom/whitelist lalu menghapusnya lagi.
set -u
CFG=/etc/saring/saring.yaml
S="saring -c $CFG"
BIP=$(sed -n 's/^[[:space:]]*ipv4: *"\{0,1\}\([^"]*\)"\{0,1\} *$/\1/p' $CFG | head -1)
pass=0; fail=0
ok() { pass=$((pass+1)); echo "OK   $*"; }
bad() { fail=$((fail+1)); echo "FAIL $*"; }
ans() { dig +time=8 +tries=2 @127.0.0.1 "$1" "$2" +short | head -1; }
rc() { dig +time=8 +tries=2 @127.0.0.1 "$1" "$2" | sed -n 's/.*status: \([A-Z]*\).*/\1/p'; }
noans() { [ -z "$(dig +time=8 +tries=2 @127.0.0.1 "$1" "$2" +short)" ] && [ "$(rc "$1" "$2")" = NOERROR ]; }

for s in unbound dnsdist saring; do systemctl is-active -q $s && ok "service $s jalan" || bad "service $s mati"; done

[ "$(rc example.org A)" = NOERROR ] && [ -n "$(ans example.org A)" ] && ok "resolve normal example.org" || bad "resolve example.org"
[ "$(rc dnssec-failed.org A)" = SERVFAIL ] && ok "DNSSEC: dnssec-failed.org SERVFAIL" || bad "DNSSEC validasi"
sudo unbound-control stats_noreset | grep -q '^num.answer.bogus=' && ok "DNSSEC: statistik bogus tersedia" || bad "DNSSEC: extended-statistics mati"
dig +time=8 -b 127.0.0.2 @127.0.0.1 -p 5300 www.bing.com +short | grep -q strict.bing.com && ok "SafeSearch: view unbound untuk 127.0.0.2" || bad "SafeSearch: view unbound untuk 127.0.0.2"
dig +time=8 @127.0.0.1 -p 5300 www.bing.com +short | grep -q strict.bing.com && bad "SafeSearch bocor ke klien lain" || ok "SafeSearch: klien lain tidak terpengaruh"
if [ -f /var/lib/saring/acme/cert.pem ]; then
  [ -n "$(dig +time=8 +tls @127.0.0.1 detik.com +short | head -1)" ] && ok "DoT menjawab" || bad "DoT"
  [ -n "$(dig +time=8 +https @127.0.0.1 detik.com +short | head -1)" ] && ok "DoH menjawab" || bad "DoH"
fi

T=saring-uji-blokir.test
$S list custom add "$T"
$S list whitelist add "boleh.$T"
echo "     tunggu dnsdist memuat ulang CDB (maks 70 detik)..."
i=0; while [ $i -lt 35 ] && [ "$(ans $T A)" != "$BIP" ]; do sleep 2; i=$((i+1)); done
[ "$(ans $T A)" = "$BIP" ] && ok "A domain diblokir -> $BIP" || bad "A domain diblokir (dapat '$(ans $T A)')"
[ "$(ans sub.$T A)" = "$BIP" ] && ok "subdomain ikut diblokir" || bad "subdomain"
noans $T HTTPS && ok "HTTPS (type 65) -> NODATA" || bad "HTTPS NODATA"
noans $T MX && ok "MX -> NODATA" || bad "MX NODATA"
i=0; while [ $i -lt 35 ] && [ "$(ans boleh.$T A)" = "$BIP" ]; do sleep 2; i=$((i+1)); done
[ "$(rc boleh.$T A)" = NXDOMAIN ] && ok "whitelist exact lolos ke resolver" || bad "whitelist (status $(rc boleh.$T A))"
[ "$(ans x.boleh.$T A)" = "$BIP" ] && ok "whitelist exact tidak membuka subdomain" || bad "whitelist exact bocor ke subdomain"
$S check "$T" | grep -q "diblokir: custom" && ok "saring check" || bad "saring check"

code=$(curl -sk -o /dev/null -w '%{http_code}' https://127.0.0.1:9443/login)
[ "$code" = 200 ] && ok "dashboard https :9443/login" || bad "dashboard ($code)"
curl -s -H "Host: $T" http://127.0.0.1/ | grep -q "Situs ini diblokir" && ok "block page :80" || bad "block page"
for p in /api/metrics /api/summary /api/stream; do
  code=$(curl -sk -o /dev/null -w '%{http_code}' "https://127.0.0.1:9443$p")
  [ "$code" = 401 ] && ok "dashboard $p butuh login" || bad "dashboard $p tanpa login ($code)"
done
# metrics.bin ditulis tiap menit; tunggu sampai 70 s untuk saring yang baru start.
MB=/var/lib/saring/metrics.bin; i=0
while [ $i -lt 35 ] && ! { [ -f $MB ] && [ $(( $(date +%s) - $(stat -c %Y $MB) )) -le 70 ]; }; do sleep 2; i=$((i+1)); done
[ -f $MB ] && [ $(( $(date +%s) - $(stat -c %Y $MB) )) -le 70 ] && ok "metrics.bin diperbarui" || bad "metrics.bin tidak diperbarui"

$S list custom remove "$T"
$S list whitelist remove "boleh.$T"

echo
echo "lulus $pass, gagal $fail"
[ $fail -eq 0 ]
