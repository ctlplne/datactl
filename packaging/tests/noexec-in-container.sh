#!/bin/sh
# Needs a container with --cap-add SYS_ADMIN. A temporary directory that is
# mounted noexec must give a message about TMPDIR, not "signature invalid".
# Mount: /dist (the release directory).
set -eu
mkdir -p /mnt/noexec
mount -t tmpfs -o noexec,size=200m tmpfs /mnt/noexec
rc=0
out=$(TMPDIR=/mnt/noexec sh /dist/install.sh --from /dist --prefix /tmp/prefix --yes 2>&1) || rc=$?
printf '%s\n' "$out" | tail -4
[ "$rc" -ne 0 ] || { echo "FAIL: it installed from a noexec directory"; exit 1; }
printf '%s' "$out" | grep -q 'TMPDIR' || { echo "FAIL: no advice about TMPDIR"; exit 1; }
if printf '%s' "$out" | grep -q 'signature is not valid'; then echo "FAIL: it blamed the signature"; exit 1; fi
test ! -e /tmp/prefix
# With a directory that allows programs it works.
mkdir -p /tmp/ok
TMPDIR=/tmp/ok sh /dist/install.sh --from /dist --prefix /tmp/prefix --yes >/dev/null
test -x /tmp/prefix/bin/datactl
echo "ok   noexec temporary directory is told apart from a bad signature"
