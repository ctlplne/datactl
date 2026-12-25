#!/bin/sh
# Builds the release for linux/amd64 on this runner, with a key that exists only here, and
# checks every file that does not depend on the key against the checksums that the
# build-compare job published as a job output. Nothing is uploaded anywhere.
#
#   rebuild-check.sh VERSION OUT EXPECTED_FILE [PREVIOUS_VERSION PREVIOUS_OUT]
set -eu
VERSION=${1:?version}
OUT=${2:?output directory}
EXPECTED=${3:?file with "sha256  name" lines}
KEY=$(mktemp -d)/rehearsal.key
go run ./packaging/cmd/datactl-dist keygen --out "$KEY" >/dev/null
go run ./packaging/cmd/datactl-dist build --version "$VERSION" --targets linux/amd64 --key "$KEY" --trust-root rehearsal --out "$OUT"
if [ -n "${4:-}" ]; then
	go run ./packaging/cmd/datactl-dist build --version "$4" --targets linux/amd64 --key "$KEY" --trust-root rehearsal --out "${5:?previous output directory}"
fi
bad=0
checked=0
while read -r sum name; do
	[ -f "$OUT/$name" ] || continue
	got=$(sha256sum "$OUT/$name" | cut -d' ' -f1)
	checked=$((checked + 1))
	if [ "$got" != "$sum" ]; then
		echo "DIFFERENT from the compared builds: $name"
		bad=1
	fi
done <"$EXPECTED"
[ "$checked" -ge 6 ] || { echo "only $checked files could be compared"; exit 1; }
[ "$bad" -eq 0 ] || exit 1
echo "$checked files are the same bytes as in the two compared builds"
