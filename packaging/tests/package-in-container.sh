#!/bin/sh
# Runs inside a clean container: install the previous package, upgrade to the
# current one, run the rehearsal as the service user, remove, purge.
# Environment: KIND (deb or rpm), V (version), PREV (previous version),
# LAB (host:port of the lab database, default 127.0.0.1:5432).
# Mounts: /dist, /dist-previous, /tests, /smoke.
set -eu
LAB=${LAB:-127.0.0.1:5432}
case "$(uname -m)" in x86_64) A=amd64 RA=x86_64 ;; *) A=arm64 RA=aarch64 ;; esac
file() { # file VERSION: name of the package for that version
	core=${1%%-*}
	pre=${1#*-}
	if [ "$KIND" = deb ]; then echo "datactl_${core}~${pre}-1_$A.deb"; else echo "datactl-${core}-0.${pre}.$RA.rpm"; fi
}
install_pkg() {
	if [ "$KIND" = deb ]; then dpkg -i "$1" >/dev/null; else rpm -U "$1" >/dev/null 2>&1 || rpm -i "$1" >/dev/null; fi
}

echo "== install the previous build"
install_pkg "/dist-previous/$(file "$PREV")"
datactl version
echo "== upgrade"
install_pkg "/dist/$(file "$V")"
datactl version | grep -q "$V"
id datactl >/dev/null
test -d /var/lib/datactl && test -d /etc/datactl

echo "== rehearsal as the service user"
DATA=/var/lib/datactl KEYS=/tmp/datactl-rehearsal sh /tests/rehearse-host.sh /smoke "$LAB" datactl

echo "== remove keeps data, purge deletes"
if [ "$KIND" = deb ]; then
	dpkg -r datactl
	test -d /var/lib/datactl && test -d /etc/datactl && id datactl >/dev/null
	dpkg -P datactl
else
	rpm -e datactl
	test -d /var/lib/datactl && test -d /etc/datactl && id datactl >/dev/null
	rm -rf /var/lib/datactl /etc/datactl
	userdel datactl && userdel datactl-backup && chown -R root:root /var/lib/datactl-backup && chmod 0700 /var/lib/datactl-backup
fi
test ! -e /var/lib/datactl && test ! -e /etc/datactl
test -d /var/lib/datactl-backup   # backups survive a purge
test "$(stat -c %U:%a /var/lib/datactl-backup)" = root:700
if id datactl >/dev/null 2>&1; then exit 1; fi
echo "package rehearsal finished"
