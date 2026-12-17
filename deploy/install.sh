#!/bin/sh
# Installer saring untuk Debian 12/13. Jalankan sebagai root dari folder rilis
# yang berisi binary `saring`, atau beri --binary /path/saring.
# Mode tanpa tanya: --noninteractive dengan variabel lingkungan:
#   SARING_ISP_NAME, SARING_BLOCK_IPV4, SARING_BLOCK_IPV6, SARING_ACL_EXTRA
#   (dipisah spasi), SARING_CONTACT_WA, SARING_CONTACT_EMAIL,
#   SARING_ADMIN_PASSWORD (kosong = dibuat acak dan dicetak), SARING_SOURCE_URL.
# Aman dijalankan ulang: config dan password yang sudah ada tidak ditimpa.
set -eu

DIR=$(cd "$(dirname "$0")" && pwd)
BIN="$DIR/saring"
NONINT=0
SKIP_UPDATE=0
while [ $# -gt 0 ]; do
	case "$1" in
	--binary) BIN=$2; shift ;;
	--noninteractive) NONINT=1 ;;
	--skip-update) SKIP_UPDATE=1 ;;
	*) echo "opsi tidak dikenal: $1" >&2; exit 2 ;;
	esac
	shift
done

say() { printf '\n==> %s\n' "$*"; }
die() { printf 'GAGAL: %s\n' "$*" >&2; exit 1; }
ask() { # ask VAR "pertanyaan" default
	eval "cur=\${$1:-}"
	if [ -n "$cur" ] || [ $NONINT -eq 1 ]; then
		[ -n "$cur" ] || eval "$1=\$3"
		return
	fi
	printf '%s [%s]: ' "$2" "$3"
	read -r ans || ans=""
	[ -n "$ans" ] || ans=$3
	eval "$1=\$ans"
}

[ "$(id -u)" -eq 0 ] || die "jalankan sebagai root"
[ -x "$BIN" ] || die "binary saring tidak ditemukan di $BIN"
. /etc/os-release
case "${VERSION_CODENAME:-}" in
bookworm | trixie) ;;
*) die "hanya Debian 12 (bookworm) dan 13 (trixie) yang didukung, ini: ${PRETTY_NAME:-?}" ;;
esac
case "$(dpkg --print-architecture)" in amd64 | arm64) ;; *) die "arsitektur tidak didukung" ;; esac

say "Cek port 53"
if ss -lnup 'sport = :53' | grep -v -e dnsdist -e systemd-resolve -e unbound -e '^State' | grep -q .; then
	ss -lnup 'sport = :53' >&2
	die "port 53 dipakai program lain (bind9/dnsmasq?). Hentikan dulu."
fi

say "Pasang dnsdist (repo PowerDNS) dan unbound"
export DEBIAN_FRONTEND=noninteractive
apt-get -qq update
apt-get -qq -y install ca-certificates curl gnupg >/dev/null
install -d /etc/apt/keyrings
curl -fsSL https://repo.powerdns.com/FD380FBB-pub.asc -o /etc/apt/keyrings/dnsdist-21-pub.asc
echo "deb [signed-by=/etc/apt/keyrings/dnsdist-21-pub.asc] http://repo.powerdns.com/debian ${VERSION_CODENAME}-dnsdist-21 main" >/etc/apt/sources.list.d/pdns.list
printf 'Package: dnsdist*\nPin: origin repo.powerdns.com\nPin-Priority: 600\n' >/etc/apt/preferences.d/dnsdist
apt-get -qq update
apt-get -qq -y install dnsdist unbound dns-root-data >/dev/null

say "Pasang binary dan unit systemd"
install -m 0755 "$BIN" /usr/local/bin/saring
install -m 0644 "$DIR/systemd/saring.service" /etc/systemd/system/saring.service 2>/dev/null ||
	install -m 0644 "$DIR/saring.service" /etc/systemd/system/saring.service
install -d -m 0755 /etc/saring
install -d -m 0750 -g _dnsdist /var/lib/saring
install -d -m 0750 -g _dnsdist /var/lib/saring/acme

if [ ! -f /etc/saring/saring.yaml ]; then
	say "Buat /etc/saring/saring.yaml"
	DEF_IP=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}')
	ask SARING_ISP_NAME "Nama ISP" "ISP Saya"
	ask SARING_BLOCK_IPV4 "IP block page (IPv4 server ini)" "${DEF_IP:-192.0.2.10}"
	ask SARING_BLOCK_IPV6 "IP block page IPv6 (kosong = tidak ada)" ""
	ask SARING_ACL_EXTRA "Prefix publik pelanggan tambahan (pisah spasi, kosong = tidak ada)" ""
	ask SARING_CONTACT_WA "Nomor WhatsApp CS (opsional)" ""
	ask SARING_CONTACT_EMAIL "Email CS (opsional)" ""
	ask SARING_SOURCE_URL "URL daftar Trust Positif" "https://trustpositif.komdigi.go.id/assets/db/domains_isp"
	q() { printf '"%s"' "$(printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g')"; }
	{
		echo "isp:"
		echo "  name: $(q "$SARING_ISP_NAME")"
		echo "  contact_wa: $(q "$SARING_CONTACT_WA")"
		echo "  contact_email: $(q "$SARING_CONTACT_EMAIL")"
		echo "block:"
		echo "  mode: page"
		echo "  ipv4: $(q "$SARING_BLOCK_IPV4")"
		echo "  ipv6: $(q "$SARING_BLOCK_IPV6")"
		echo "acl:"
		for c in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 100.64.0.0/10 127.0.0.0/8 ::1/128 fc00::/7 $SARING_ACL_EXTRA; do
			echo "  - $(q "$c")"
		done
		echo "update:"
		echo "  source_url: $(q "$SARING_SOURCE_URL")"
	} >/etc/saring/saring.yaml.new
	chmod 0640 /etc/saring/saring.yaml.new
	mv /etc/saring/saring.yaml.new /etc/saring/saring.yaml
else
	say "Config lama dipakai: /etc/saring/saring.yaml"
fi
saring -c /etc/saring/saring.yaml render-config >/dev/null 2>&1 || saring -c /etc/saring/saring.yaml render-config

say "Atur izin file"
touch /etc/dnsdist/dnsdist.conf
chown root:_dnsdist /etc/dnsdist/dnsdist.conf /var/lib/saring
chmod 0640 /etc/dnsdist/dnsdist.conf
chmod 0750 /var/lib/saring
chmod 0644 /var/lib/saring/*.cdb
chmod 0600 /var/lib/saring/secrets.json

if ! grep -q '"password_hash": "\$argon2id' /var/lib/saring/state.json 2>/dev/null; then
	say "Set password admin dashboard"
	if [ -n "${SARING_ADMIN_PASSWORD:-}" ]; then
		printf '%s\n' "$SARING_ADMIN_PASSWORD" | saring -c /etc/saring/saring.yaml reset-password 2>/dev/null
	elif [ $NONINT -eq 0 ] && [ -t 0 ]; then
		saring -c /etc/saring/saring.yaml reset-password
	else
		PW=$(saring -c /etc/saring/saring.yaml reset-password --generate 2>/dev/null)
		echo "Password admin (simpan sekarang, tidak ditampilkan lagi): $PW"
	fi
fi

say "Lepas port 53 dari systemd-resolved"
if systemctl is-active -q systemd-resolved; then
	install -d /etc/systemd/resolved.conf.d
	printf '[Resolve]\nDNSStubListener=no\n' >/etc/systemd/resolved.conf.d/saring.conf
	systemctl restart systemd-resolved
	if [ "$(readlink /etc/resolv.conf)" = "../run/systemd/resolve/stub-resolv.conf" ] || [ "$(readlink /etc/resolv.conf)" = "/run/systemd/resolve/stub-resolv.conf" ]; then
		ln -sf /run/systemd/resolve/resolv.conf /etc/resolv.conf
	fi
fi

say "Jalankan unbound, dnsdist, saring"
systemctl daemon-reload
systemctl enable -q unbound dnsdist saring
systemctl restart unbound
systemctl restart dnsdist
systemctl restart saring
sleep 2
for s in unbound dnsdist saring; do
	systemctl is-active -q "$s" || { journalctl -u "$s" -n 20 --no-pager >&2; die "$s tidak jalan"; }
done

if [ $SKIP_UPDATE -eq 0 ]; then
	say "Unduh daftar Trust Positif pertama (bisa ±1 menit)"
	saring -c /etc/saring/saring.yaml update || echo "PERINGATAN: update pertama gagal; saring akan mencoba lagi otomatis." >&2
	chmod 0644 /var/lib/saring/*.cdb
fi

say "Selesai"
echo "Dashboard : https://$(sed -n 's/^[[:space:]]*ipv4: *"\{0,1\}\([^"]*\)"\{0,1\} *$/\1/p' /etc/saring/saring.yaml | head -1):9443/"
echo "Uji       : dig @127.0.0.1 example.com"
echo "Jangan buka port 53 ke internet; hanya untuk prefix pelanggan di acl."
echo "DoH/DoT (opsional, encrypted.hostname): buka 80/tcp dari internet (Let's Encrypt), 443/tcp dan 853/tcp untuk pelanggan."
