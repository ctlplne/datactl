#!/bin/sh
# One rehearsal on a host where datactl is installed: start with the bundled
# PostgreSQL, claim the first administrator, add a lab source, scan, back up,
# run a drill, remove the data, restore on a clean data directory, release the
# hold over the API and see the findings again.
#
#   rehearse-host.sh SMOKE_PROGRAM LAB_HOST:PORT [RUN_AS_USER]
#
# Run it as root (then RUN_AS_USER is the service user) or as the user that runs
# datactl. It uses the data directory DATA (default /var/lib/datactl) and the
# loopback address 127.0.0.1:8470. The lab database must be reachable.
set -eu
SMOKE=${1:?smoke program}
LAB=${2:?lab host:port}
RUN_AS=${3:-}
DATA=${DATA:-/var/lib/datactl}
KEYS=${KEYS:-/tmp/datactl-rehearsal}
URL=http://127.0.0.1:8470

as() {
	if [ -n "$RUN_AS" ]; then runuser -u "$RUN_AS" -- env HOME="$DATA" "$@"; else "$@"; fi
}
ready() {
	i=0
	while ! datactl healthcheck --url "$URL/readyz" >/dev/null 2>&1; do
		i=$((i + 1))
		[ "$i" -lt 120 ] || {
			echo "datactl did not become ready" >&2
			tail -20 "$KEYS/start.log" >&2
			exit 1
		}
		sleep 1
	done
}
start() {
	as datactl start --data "$DATA" >"$KEYS/start.log" 2>&1 &
	DPID=$!
	ready
}
stop() {
	# No pkill in minimal images: find the program in /proc.
	for p in /proc/[0-9]*; do
		if [ "$(cat "$p/comm" 2>/dev/null)" = datactl ]; then kill -TERM "${p#/proc/}" 2>/dev/null || true; fi
	done
	wait "$DPID" 2>/dev/null || true
	i=0
	while datactl healthcheck --url "$URL/readyz" >/dev/null 2>&1 && [ "$i" -lt 60 ]; do
		i=$((i + 1))
		sleep 1
	done
	sleep 2
}

mkdir -p "$KEYS"
[ -z "$RUN_AS" ] || chown "$RUN_AS" "$KEYS"
START=$(date +%s)
start
echo "ready after $(($(date +%s) - START)) s"
sed -n 's/.*Setup code: *//p' "$KEYS/start.log" | tail -1 >"$KEYS/code"
"$SMOKE" --url "$URL" --code-file "$KEYS/code" --state "$KEYS/state.json" --lab-host "$LAB"

# The root key exists after the first start; make the keys now.
as mkdir -p "$KEYS/keys" "$KEYS/backups"
as datactl backup new-key --out "$KEYS/keys" --root-key-file "$DATA/root.key" >/dev/null
as datactl backup create --data "$DATA" --to "$KEYS/backups" --recovery-key "$KEYS/keys/recovery.pub"
FILE=$(find "$KEYS/backups" -name '*.dbk' | head -1)
as datactl backup check "$FILE" --key "$KEYS/keys/recovery.key" --signer "$KEYS/keys/signer.pub"
as datactl backup drill "$FILE" --key "$KEYS/keys/recovery.key" --signer "$KEYS/keys/signer.pub"

stop
rm -rf -- "${DATA:?}"/*
as datactl restore "$FILE" --key "$KEYS/keys/recovery.key" --signer "$KEYS/keys/signer.pub" --data "$DATA"
start
"$SMOKE" --url "$URL" --state "$KEYS/state.json" --release
stop
echo "rehearsal finished"
