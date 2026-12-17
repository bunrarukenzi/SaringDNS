#!/bin/sh
# Hapus saring. Paket dnsdist/unbound dibiarkan. --purge juga menghapus
# /etc/saring, /var/lib/saring, dan config dnsdist/unbound buatan saring.
set -eu
[ "$(id -u)" -eq 0 ] || { echo "jalankan sebagai root" >&2; exit 1; }
PURGE=0
[ "${1:-}" = "--purge" ] && PURGE=1
systemctl disable --now saring 2>/dev/null || true
rm -f /etc/systemd/system/saring.service /usr/local/bin/saring
systemctl daemon-reload
if [ $PURGE -eq 1 ]; then
	systemctl stop dnsdist 2>/dev/null || true
	rm -rf /etc/saring /var/lib/saring
	rm -f /etc/unbound/unbound.conf.d/saring.conf /etc/unbound/unbound.conf.d/saring-local.conf
	[ -f /etc/dnsdist/dnsdist.conf-dist ] && cp /etc/dnsdist/dnsdist.conf-dist /etc/dnsdist/dnsdist.conf
	rm -f /etc/systemd/resolved.conf.d/saring.conf
	systemctl restart systemd-resolved 2>/dev/null || true
	systemctl restart unbound 2>/dev/null || true
fi
echo "saring dihapus."
