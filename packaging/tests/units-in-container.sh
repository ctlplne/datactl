#!/bin/sh
# Checks, in a container without systemd, which systemctl calls the package
# scripts make. A fake systemctl on PATH records them. A unit that was enabled
# must be stopped and disabled when the package is removed, and must be left
# alone when the package is upgraded.
# Environment: KIND (deb or rpm), V, PREV. Mounts: /dist, /dist-previous.
set -eu
case "$(uname -m)" in x86_64) A=amd64 RA=x86_64 ;; *) A=arm64 RA=aarch64 ;; esac
file() {
	core=${1%%-*}
	pre=${1#*-}
	if [ "$KIND" = deb ]; then echo "datactl_${core}~${pre}-1_$A.deb"; else echo "datactl-${core}-0.${pre}.$RA.rpm"; fi
}
install_pkg() { if [ "$KIND" = deb ]; then dpkg -i "$1" >/dev/null; else rpm -U "$1" >/dev/null 2>&1 || rpm -i "$1" >/dev/null; fi; }

mkdir -p /run/systemd/system /fake
LOG=/fake/calls
cat >/usr/bin/systemctl <<'EOF'
#!/bin/sh
echo "$*" >>/fake/calls
EOF
chmod +x /usr/bin/systemctl

: >"$LOG"
install_pkg "/dist-previous/$(file "$PREV")"
echo "== upgrade with enabled units"
: >"$LOG"
install_pkg "/dist/$(file "$V")"
if grep -E '^(stop|disable) ' "$LOG"; then echo "FAIL: an upgrade stopped or disabled a unit"; exit 1; fi
grep -q '^daemon-reload' "$LOG" || { echo "FAIL: no daemon-reload after the upgrade"; exit 1; }
grep -q '^try-restart datactl.service' "$LOG" || { echo "FAIL: running services are not restarted on upgrade"; exit 1; }
echo "ok   upgrade keeps units enabled and restarts running ones"

echo "== removal"
: >"$LOG"
if [ "$KIND" = deb ]; then dpkg -r datactl >/dev/null; else rpm -e datactl >/dev/null 2>&1; fi
for u in datactl.service datactl-server.service datactl-gateway.service datactl-worker.service datactl-backup.timer; do
	grep -q "^stop $u" "$LOG" || { echo "FAIL: $u was not stopped"; exit 1; }
	grep -q "^disable $u" "$LOG" || { echo "FAIL: $u was not disabled"; exit 1; }
done
echo "ok   removal stops and disables every unit, the backup timer too"
