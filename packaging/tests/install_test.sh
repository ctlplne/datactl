#!/bin/sh
# Tests install.sh against a release directory that datactl-dist built.
#
#   packaging/tests/install_test.sh DIST_DIR
#
# DIST_DIR must hold the release files for the platform this runs on. Every
# case runs in a scratch directory; nothing outside it is touched. The script
# prints one line per case and exits 1 if any case failed.
# shellcheck disable=SC2015,SC2012,SC2016
set -u

DIST=${1:?usage: install_test.sh DIST_DIR}
case "$DIST" in /*) ;; *) DIST=$(cd "$DIST" && pwd) ;; esac

WORK=$(mktemp -d "${TMPDIR:-/tmp}/datactl-install-test.XXXXXX")
trap 'rm -rf -- "${WORK:?}"' EXIT
PASS=0
FAIL=0

ok() {
	PASS=$((PASS + 1))
	printf 'ok   %s\n' "$1"
}
bad() {
	FAIL=$((FAIL + 1))
	printf 'FAIL %s\n' "$1"
	[ -z "${2:-}" ] || printf '%s\n' "$2" | sed 's/^/       /'
}

# copy_dist NAME: a writable copy of the release that a case may damage.
copy_dist() {
	mkdir -p "$WORK/$1"
	cp -R "$DIST"/. "$WORK/$1/"
	chmod -R u+w "$WORK/$1"
}

INSTALL=$DIST/install.sh
VERSION=$(sed -n "s/^VERSION='\(.*\)'/\1/p" "$INSTALL")
OS=$(uname -s | tr '[:upper:]' '[:lower:]')
case "$(uname -m)" in x86_64 | amd64) ARCH=amd64 ;; *) ARCH=arm64 ;; esac
ARCHIVE=datactl_${VERSION}_${OS}_$ARCH.tar.gz
[ -f "$DIST/$ARCHIVE" ] || {
	echo "no $ARCHIVE in $DIST; build a release for this platform first" >&2
	exit 2
}

# A snapshot of a directory tree: names, sizes, modes. Empty when it does not exist.
snapshot() {
	if [ -e "$1" ]; then
		(cd "$1" && find . -print | sort | while IFS= read -r p; do printf '%s %s\n' "$p" "$(wc -c <"$p" 2>/dev/null)"; done)
	fi
}

# ---------------------------------------------------------------- dry run
P=$WORK/p-dry
out=$(sh "$INSTALL" --from "$DIST" --prefix "$P" --dry-run 2>&1)
rc=$?
if [ $rc -eq 0 ] && [ ! -e "$P" ] && printf '%s' "$out" | grep -q 'Nothing was installed'; then ok "dry run changes nothing and says so"; else bad "dry run changes nothing" "rc=$rc $(ls -A "$P" 2>&1 | head -3)"; fi
leftover=$(find "${TMPDIR:-/tmp}" -maxdepth 1 -name 'datactl-install.*' 2>/dev/null | head -1)
[ -z "$leftover" ] && ok "dry run leaves no temporary files" || bad "dry run leaves no temporary files" "$leftover"

# ---------------------------------------------------------------- explains first
printf '%s' "$out" | grep -q 'What it does not do' && printf '%s' "$out" | grep -q 'To remove it again' && ok "explains before it changes anything (steps, what it does not do, how to remove)" || bad "explains before it changes anything" "$out"

# ---------------------------------------------------------------- unknown platform
mkdir -p "$WORK/shim"
for spec in "FreeBSD x86_64" "Linux riscv64"; do
	name=${spec% *}
	machine=${spec#* }
	printf '#!/bin/sh\nif [ "$1" = "-s" ]; then echo %s; else echo %s; fi\n' "$name" "$machine" >"$WORK/shim/uname"
	chmod +x "$WORK/shim/uname"
	out=$(PATH="$WORK/shim:$PATH" sh "$INSTALL" --from "$DIST" --prefix "$WORK/p-plat" --yes 2>&1)
	rc=$?
	if [ $rc -ne 0 ] && printf '%s' "$out" | grep -q 'not supported' && [ ! -e "$WORK/p-plat" ]; then ok "refuses $name $machine with a clear message"; else bad "refuses $name $machine" "rc=$rc $out"; fi
done
rm -f "$WORK/shim/uname"

# ---------------------------------------------------------------- happy path
P=$WORK/p-ok
out=$(sh "$INSTALL" --from "$DIST" --prefix "$P" --yes 2>&1)
rc=$?
if [ $rc -eq 0 ] && [ -x "$P/bin/datactl" ] && [ -x "$P/bin/datactl-verify-release" ] && [ -f "$P/share/datactl/install-manifest" ] && [ -f "$P/share/doc/datactl/legal/licensing.md" ]; then ok "installs from a directory"; else bad "installs from a directory" "rc=$rc $out"; fi
printf '%s' "$out" | grep -q 'Signature of the manifest: valid' && printf '%s' "$out" | grep -q 'Checksum of .*: valid' && ok "verifies signature and checksum before unpacking" || bad "verifies signature and checksum" "$out"
if "$P/bin/datactl-verify-release" --help >/dev/null 2>&1 || [ $? -ne 126 ]; then ok "the installed programs run on this computer"; else bad "the installed programs run"; fi
[ ! -e "$P/LICENSE" ] && ok "no LICENSE text was invented" || bad "no LICENSE text was invented"

# ---------------------------------------------------------------- second run
before=$(snapshot "$P")
sum_before=$(cat "$P/share/datactl/install-manifest")
out=$(sh "$INSTALL" --from "$DIST" --prefix "$P" --yes 2>&1)
rc=$?
after=$(snapshot "$P")
if [ $rc -eq 0 ] && [ "$before" = "$after" ] && [ "$sum_before" = "$(cat "$P/share/datactl/install-manifest")" ] && printf '%s' "$out" | grep -q 'already installed'; then ok "a second run changes nothing"; else bad "a second run changes nothing" "rc=$rc $out"; fi

# ---------------------------------------------------------------- tampered archive
copy_dist tamper
size=$(wc -c <"$WORK/tamper/$ARCHIVE" | tr -d ' ')
# A constant replacement may already be the byte at the midpoint.
offset=$((size / 2))
octet=$(od -An -tu1 -j "$offset" -N 1 "$DIST/$ARCHIVE" | tr -d '[:space:]')
case "$octet" in
	88) replacement=Y ;;
	'' | *[!0-9]*) bad "read the byte to change"; exit 1 ;;
	*) replacement=X ;;
esac
printf '%s' "$replacement" | dd of="$WORK/tamper/$ARCHIVE" bs=1 seek="$offset" conv=notrunc 2>/dev/null || exit 1
cmp -s "$DIST/$ARCHIVE" "$WORK/tamper/$ARCHIVE"
if [ $? -ne 1 ] || [ "$(wc -c <"$WORK/tamper/$ARCHIVE" | tr -d ' ')" != "$size" ]; then
	bad "create a different archive of exactly the signed size"
	exit 1
fi
out=$(sh "$WORK/tamper/install.sh" --from "$WORK/tamper" --prefix "$WORK/p-tamper" --yes 2>&1)
rc=$?
if [ $rc -ne 0 ] && [ ! -e "$WORK/p-tamper" ] && printf '%s' "$out" | grep -q 'SHA-256'; then ok "a tampered archive is refused and nothing is written"; else bad "a tampered archive is refused" "rc=$rc $out"; fi

# ---------------------------------------------------------------- truncated archive
copy_dist trunc
size=$(wc -c <"$WORK/trunc/$ARCHIVE" | tr -d ' ')
head -c $((size / 2)) "$DIST/$ARCHIVE" >"$WORK/trunc/$ARCHIVE"
out=$(sh "$WORK/trunc/install.sh" --from "$WORK/trunc" --prefix "$WORK/p-trunc" --yes 2>&1)
rc=$?
if [ $rc -ne 0 ] && [ ! -e "$WORK/p-trunc" ] && printf '%s' "$out" | grep -q 'truncated'; then ok "a truncated download is refused"; else bad "a truncated download is refused" "rc=$rc $out"; fi

# ---------------------------------------------------------------- missing files
for missing in "$ARCHIVE" "datactl_${VERSION}_manifest.txt" "datactl_${VERSION}_manifest.txt.sig" "datactl-verify-release_${VERSION}_${OS}_$ARCH"; do
	copy_dist miss
	rm -f "$WORK/miss/$missing"
	out=$(sh "$WORK/miss/install.sh" --from "$WORK/miss" --prefix "$WORK/p-miss" --yes 2>&1)
	rc=$?
	if [ $rc -ne 0 ] && [ ! -e "$WORK/p-miss" ] && printf '%s' "$out" | grep -q 'has no file'; then ok "a missing file is refused: ${missing%%_*}…${missing##*_}"; else bad "a missing file is refused: $missing" "rc=$rc $out"; fi
	rm -rf "${WORK:?}/miss"
done

# ---------------------------------------------------------------- tampered manifest
copy_dist manifest
sed 's/^artifact: \([0-9a-f]*\) \([0-9]*\) /artifact: \1 1 /' "$DIST/datactl_${VERSION}_manifest.txt" >"$WORK/manifest/datactl_${VERSION}_manifest.txt"
out=$(sh "$WORK/manifest/install.sh" --from "$WORK/manifest" --prefix "$WORK/p-manifest" --yes 2>&1)
rc=$?
if [ $rc -ne 0 ] && [ ! -e "$WORK/p-manifest" ] && printf '%s' "$out" | grep -q 'signature is not valid'; then ok "a changed manifest fails the signature"; else bad "a changed manifest fails the signature" "rc=$rc $out"; fi

# ---------------------------------------------------------------- wrong key
copy_dist key
key=$(sed -n "s/^PINNED_KEY='\(.*\)'/\1/p" "$INSTALL")
other=$(printf '%s' "$key" | awk '{ p = "ed25519:release-manifest:"; r = substr($0, length(p) + 1); c = substr(r, 1, 1); print p ((c == "A") ? "B" : "A") substr(r, 2) }')
sed "s|^PINNED_KEY='.*'|PINNED_KEY='$other'|" "$INSTALL" >"$WORK/key/install.sh"
out=$(sh "$WORK/key/install.sh" --from "$WORK/key" --prefix "$WORK/p-key" --yes 2>&1)
rc=$?
if [ $rc -ne 0 ] && [ ! -e "$WORK/p-key" ] && printf '%s' "$out" | grep -qi 'signature'; then ok "a wrong pinned key refuses the release"; else bad "a wrong pinned key refuses the release" "rc=$rc $out"; fi

# ---------------------------------------------------------------- replaced checker is never run
copy_dist checker
marker=$WORK/checker-was-run
printf '#!/bin/sh\ntouch %s\nexit 0\n' "$marker" >"$WORK/checker/datactl-verify-release_${VERSION}_${OS}_$ARCH"
out=$(sh "$WORK/checker/install.sh" --from "$WORK/checker" --prefix "$WORK/p-checker" --yes 2>&1)
rc=$?
if [ $rc -ne 0 ] && [ ! -e "$marker" ] && [ ! -e "$WORK/p-checker" ] && printf '%s' "$out" | grep -q 'pins'; then ok "a replaced signature checker is not run"; else bad "a replaced signature checker is not run" "rc=$rc marker=$([ -e "$marker" ] && echo present) $out"; fi

# ---------------------------------------------------------------- upgrade removes files the new version dropped
P=$WORK/p-up
sh "$INSTALL" --from "$DIST" --prefix "$P" --yes >/dev/null 2>&1
printf 'version 0.0.0-old\nfile bin/old-program\nfile bin/datactl\n' >"$P/share/datactl/install-manifest"
touch "$P/bin/old-program"
out=$(sh "$INSTALL" --from "$DIST" --prefix "$P" --yes 2>&1)
rc=$?
if [ $rc -eq 0 ] && [ ! -e "$P/bin/old-program" ] && [ -x "$P/bin/datactl" ]; then ok "an upgrade removes files that the new version no longer has"; else bad "an upgrade removes dropped files" "rc=$rc $out"; fi

# ---------------------------------------------------------------- uninstall
P=$WORK/p-un
DATA=$WORK/data-un
sh "$INSTALL" --from "$DIST" --prefix "$P" --yes >/dev/null 2>&1
mkdir -p "$DATA/postgres" && echo key >"$DATA/root.key"
snap=$(snapshot "$P")
out=$(sh "$INSTALL" --uninstall --prefix "$P" --data-dir "$DATA" 2>&1)
rc=$?
if [ $rc -eq 2 ] && [ "$snap" = "$(snapshot "$P")" ] && printf '%s' "$out" | grep -q -- '--keep-data' && printf '%s' "$out" | grep -q -- '--delete-everything'; then ok "uninstall asks which of keep-data and delete-everything, and changes nothing"; else bad "uninstall asks first" "rc=$rc $out"; fi
out=$(sh "$INSTALL" --uninstall --keep-data --dry-run --prefix "$P" --data-dir "$DATA" 2>&1)
rc=$?
if [ $rc -eq 0 ] && [ "$snap" = "$(snapshot "$P")" ] && printf '%s' "$out" | grep -q 'Dry run' && printf '%s' "$out" | grep -q 'What stays at other systems'; then ok "uninstall --dry-run lists what would go and changes nothing"; else bad "uninstall --dry-run" "rc=$rc $out"; fi
out=$(sh "$INSTALL" --uninstall --keep-data --yes --prefix "$P" --data-dir "$DATA" 2>&1)
rc=$?
if [ $rc -eq 0 ] && [ ! -e "$P/bin/datactl" ] && [ ! -e "$P/share/datactl/install-manifest" ] && [ -f "$DATA/root.key" ]; then ok "uninstall --keep-data removes the program and keeps the data"; else bad "uninstall --keep-data" "rc=$rc $out"; fi
printf '%s' "$out" | grep -q 'accounts, roles, users and access keys' && ok "uninstall lists what remains at providers" || bad "uninstall lists what remains at providers" "$out"
[ -z "$(find "$P" -type f 2>/dev/null)" ] && ok "uninstall leaves no file of the installation behind" || bad "uninstall leaves no file behind" "$(find "$P" -type f)"

sh "$INSTALL" --from "$DIST" --prefix "$P" --yes >/dev/null 2>&1
out=$(sh "$INSTALL" --uninstall --delete-everything --yes --prefix "$P" --data-dir "$DATA" 2>&1)
rc=$?
if [ $rc -eq 0 ] && [ ! -e "$DATA" ] && [ ! -e "$P/bin/datactl" ] && printf '%s' "$out" | grep -q 'root key'; then ok "uninstall --delete-everything removes program and data and names the root key"; else bad "uninstall --delete-everything" "rc=$rc $out"; fi

sh "$INSTALL" --from "$DIST" --prefix "$P" --yes >/dev/null 2>&1
mkdir -p "$WORK/not-data" && echo precious >"$WORK/not-data/notes.txt"
out=$(sh "$INSTALL" --uninstall --delete-everything --yes --prefix "$P" --data-dir "$WORK/not-data" 2>&1)
rc=$?
if [ $rc -ne 0 ] && [ -f "$WORK/not-data/notes.txt" ] && [ -x "$P/bin/datactl" ]; then ok "uninstall refuses to delete a directory that is not a datactl data directory"; else bad "uninstall refuses to delete a foreign directory" "rc=$rc $out"; fi

sleep 300 &
SLEEPER=$!
mkdir -p "$WORK/live/postgres/data" && echo key >"$WORK/live/root.key" && printf '%s\n' "$SLEEPER" >"$WORK/live/postgres/data/postmaster.pid"
out=$(sh "$INSTALL" --uninstall --delete-everything --yes --prefix "$P" --data-dir "$WORK/live" 2>&1)
rc=$?
kill "$SLEEPER" 2>/dev/null
if [ $rc -ne 0 ] && [ -f "$WORK/live/root.key" ] && printf '%s' "$out" | grep -q 'still running'; then ok "uninstall refuses to delete data of a running datactl"; else bad "uninstall refuses while running" "rc=$rc $out"; fi

# ---------------------------------------------------------------- bad usage
out=$(sh "$INSTALL" --bogus 2>&1)
rc=$?
[ $rc -eq 2 ] && ok "an unknown option is a usage error" || bad "an unknown option is a usage error" "rc=$rc $out"
out=$(sh "$INSTALL" --prefix relative/path --from "$DIST" 2>&1)
rc=$?
[ $rc -ne 0 ] && printf '%s' "$out" | grep -q absolute && ok "a relative prefix is refused" || bad "a relative prefix is refused" "rc=$rc $out"

printf '\n%s passed, %s failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
