#!/bin/sh
# datactl installer for the release @VERSION@.
#
# Installs the program from a release archive after checking its signature and
# checksum. It runs nothing that it fetched until the signature checker's own
# hash matched the one pinned here, and it unpacks nothing until the archive
# matched the signed manifest. Read it before you run it; it is meant to be read.
#
#   install.sh --from DIR            install from a directory you copied (no network)
#   install.sh --url URL             download from URL (the directory with the release files)
#   install.sh --dry-run ...         show what would happen, change nothing
#   install.sh --uninstall --keep-data | --delete-everything
#
# Trust: the public key below is pinned in this file. If you got this file from
# somewhere you do not trust, nothing it checks means anything. Compare the
# fingerprint with the one the datactl operator gave you over another path.
set -eu

VERSION='@VERSION@'
TRUST_ROOT='@TRUST_ROOT@'
PINNED_KEY='@PINNED_KEY@'
KEY_FINGERPRINT='@KEY_FINGERPRINT@'
DEFAULT_URL='@DEFAULT_URL@'
# SHA-256 of the small program that checks signatures, per platform. It is the
# only thing that is run before the signature is checked, and only if its hash
# is the one written here.
VERIFIER_SHA256_linux_amd64='@VERIFIER_SHA256_linux_amd64@'
VERIFIER_SHA256_linux_arm64='@VERIFIER_SHA256_linux_arm64@'
VERIFIER_SHA256_darwin_amd64='@VERIFIER_SHA256_darwin_amd64@'
VERIFIER_SHA256_darwin_arm64='@VERIFIER_SHA256_darwin_arm64@'

MODE=install
FROM=''
URL=''
PREFIX=''
DRY=0
YES=0
KEEP=''
DATA_DIR=''
TMP=''

say() { printf '%s\n' "$*"; }
err() { printf 'install.sh: %s\n' "$*" >&2; }
die() {
	err "$*"
	exit 1
}
usage_error() {
	err "$*"
	err "Run 'install.sh --help' for the options."
	exit 2
}

cleanup() {
	if [ -n "$TMP" ] && [ -d "$TMP" ]; then
		rm -rf -- "${TMP:?}"
	fi
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT TERM HUP

usage() {
	cat <<EOF
datactl installer, release $VERSION

Install:
  install.sh --from DIR [--prefix DIR] [--dry-run] [--yes]
  install.sh --url URL  [--prefix DIR] [--dry-run] [--yes]

  --from DIR   directory with the release files (the archive, the manifest and
               its signature, and the signature checker). Nothing is downloaded.
  --url URL    address of that directory on a web server. Needs curl or wget.
  --prefix DIR where to install (default: /usr/local as root, \$HOME/.local otherwise)
  --dry-run    check everything that can be checked without changing anything and
               say what would be done
  --yes        do not ask before installing or deleting

Remove:
  install.sh --uninstall --keep-data          remove the program, keep your data
  install.sh --uninstall --delete-everything  remove the program and your data
  --data-dir DIR  where your data is (default: \$XDG_DATA_HOME/datactl or ~/.local/share/datactl)

Release $VERSION, trust root: $TRUST_ROOT, key fingerprint: $KEY_FINGERPRINT
EOF
}

while [ $# -gt 0 ]; do
	case "$1" in
	--from)
		[ $# -ge 2 ] || usage_error "--from needs a directory"
		FROM=$2
		shift
		;;
	--url)
		[ $# -ge 2 ] || usage_error "--url needs an address"
		URL=$2
		shift
		;;
	--prefix)
		[ $# -ge 2 ] || usage_error "--prefix needs a directory"
		PREFIX=$2
		shift
		;;
	--data-dir)
		[ $# -ge 2 ] || usage_error "--data-dir needs a directory"
		DATA_DIR=$2
		shift
		;;
	--dry-run) DRY=1 ;;
	--yes | -y) YES=1 ;;
	--uninstall) MODE=uninstall ;;
	--keep-data) KEEP=keep ;;
	--delete-everything) KEEP=delete ;;
	-h | --help)
		usage
		exit 0
		;;
	*) usage_error "unknown option $1" ;;
	esac
	shift
done

if [ -z "$PREFIX" ]; then
	if [ "$(id -u)" -eq 0 ]; then
		PREFIX=/usr/local
	elif [ -n "${HOME:-}" ]; then
		PREFIX=$HOME/.local
	else
		die "HOME is not set; give --prefix"
	fi
fi
case "$PREFIX" in
/*) ;;
*) die "--prefix must be an absolute path, not $PREFIX" ;;
esac
if [ "$PREFIX" = / ]; then
	die "--prefix / is not allowed; choose a directory such as /usr/local"
fi

if [ -z "$DATA_DIR" ]; then
	if [ -n "${XDG_DATA_HOME:-}" ]; then
		DATA_DIR=$XDG_DATA_HOME/datactl
	elif [ -n "${HOME:-}" ]; then
		DATA_DIR=$HOME/.local/share/datactl
	fi
fi

INSTALLED_MANIFEST=$PREFIX/share/datactl/install-manifest

# ---------------------------------------------------------------- uninstall

confirm() {
	# confirm "question": true when --yes or the person types yes
	[ "$YES" -eq 1 ] && return 0
	if [ ! -t 0 ]; then
		err "this needs your confirmation and there is no terminal; run it again with --yes"
		return 1
	fi
	printf '%s [type yes]: ' "$1"
	read -r answer || return 1
	[ "$answer" = yes ]
}

looks_like_data_dir() {
	# A data directory has at least one of the files that datactl creates.
	for f in root.key lock setup-code postgres owner.password; do
		[ -e "$1/$f" ] && return 0
	done
	return 1
}

database_running() {
	pidfile=$1/postgres/data/postmaster.pid
	[ -f "$pidfile" ] || return 1
	pid=$(sed -n 1p "$pidfile")
	case "$pid" in
	'' | *[!0-9]*) return 1 ;;
	esac
	kill -0 "$pid" 2>/dev/null
}

providers_note() {
	cat <<'EOF'

What stays at other systems
  datactl never changes a system it is connected to unless you approved a change.
  Removing the program does not undo anything at those systems either. Check:
    - accounts, roles, users and access keys that you created for datactl to read
      a source (database users, cloud roles, directory accounts, API tokens)
    - the separate account for approved changes, if you set one up
    - webhooks, notification channels and mail addresses that point at datactl
    - allow-list entries and firewall rules that name this computer
  Remove or disable them at each provider. The console lists your sources
  (Sources) and changes (Changes); look there before you delete your data.
EOF
}

do_uninstall() {
	if [ -z "$KEEP" ]; then
		cat >&2 <<EOF
install.sh: say what should happen to your data.

  install.sh --uninstall --keep-data           remove the program, keep your data
  install.sh --uninstall --delete-everything   remove the program and your data

Nothing was changed.
EOF
		exit 2
	fi
	if [ ! -f "$INSTALLED_MANIFEST" ]; then
		die "no installation found below $PREFIX (missing $INSTALLED_MANIFEST). If you installed somewhere else, give --prefix"
	fi
	say "datactl $(sed -n 's/^version //p' "$INSTALLED_MANIFEST") is installed below $PREFIX."
	say ""
	say "Files that will be removed:"
	sed -n 's/^file //p' "$INSTALLED_MANIFEST" | while IFS= read -r f; do say "  $PREFIX/$f"; done
	if [ "$KEEP" = delete ]; then
		if [ -z "$DATA_DIR" ]; then
			die "cannot tell where your data is; give --data-dir"
		fi
		say ""
		if [ -d "$DATA_DIR" ]; then
			if [ -L "$DATA_DIR" ]; then
				die "$DATA_DIR is a symbolic link; refusing to delete through it. Give the real directory with --data-dir"
			fi
			looks_like_data_dir "$DATA_DIR" || die "$DATA_DIR does not look like a datactl data directory (none of root.key, lock, setup-code, postgres); refusing to delete it"
			if database_running "$DATA_DIR"; then
				die "datactl is still running with $DATA_DIR. Stop it (Ctrl-C in its terminal, or systemctl stop) and run this again"
			fi
			say "Your data, which will be DELETED and cannot be recovered:"
			say "  $DATA_DIR  ($(du -sk "$DATA_DIR" 2>/dev/null | cut -f1) KiB: database, keys, state)"
			say "  This includes the root key: without it nobody can open the stored credentials in a plain copy of the database."
			say "  A backup made by 'datactl backup create' holds its own copy and opens with the recovery key."
			say "  After deleting, you still need: the recovery key and a backup file. Without both, nothing of this installation comes back."
			say "  Before you delete anything, read docs/operators/leaving.md: the complete export and the report of what stays at other systems."
		else
			say "No data directory at $DATA_DIR. Nothing to delete there."
		fi
	else
		say ""
		say "Your data stays: ${DATA_DIR:-where you put it}"
		say "  Install again later and run 'datactl start' to continue where you stopped."
	fi
	if [ "$DRY" -eq 1 ]; then
		providers_note
		say ""
		say "Dry run: nothing was changed."
		exit 0
	fi
	confirm "Go ahead?" || die "stopped; nothing was changed"
	sed -n 's/^file //p' "$INSTALLED_MANIFEST" | while IFS= read -r f; do
		rm -f -- "${PREFIX:?}/${f:?}"
	done
	rm -f -- "${INSTALLED_MANIFEST:?}"
	# Remove directories that the installation emptied. Others are not touched.
	for d in share/datactl/etc share/datactl/systemd share/datactl share/doc/datactl/operators/sources share/doc/datactl/operators share/doc/datactl/legal share/doc/datactl/architecture share/doc/datactl; do
		rmdir "${PREFIX:?}/$d" 2>/dev/null || true
	done
	if [ "$KEEP" = delete ] && [ -d "$DATA_DIR" ]; then
		rm -rf -- "${DATA_DIR:?}"
		say "Deleted $DATA_DIR."
	fi
	say "Removed the program."
	providers_note
	exit 0
}

if [ "$MODE" = uninstall ]; then
	do_uninstall
fi
[ -z "$KEEP" ] || usage_error "--keep-data and --delete-everything belong to --uninstall"

# ------------------------------------------------------------------ install

OS=$(uname -s)
ARCH=$(uname -m)
case "$OS" in
Linux) OS=linux ;;
Darwin) OS=darwin ;;
*) die "$OS is not supported. datactl is built for Linux and macOS (amd64 and arm64). On Windows use the container image or WSL." ;;
esac
case "$ARCH" in
x86_64 | amd64) ARCH=amd64 ;;
aarch64 | arm64) ARCH=arm64 ;;
*) die "the processor type $ARCH is not supported. datactl is built for amd64 and arm64." ;;
esac
PLATFORM=${OS}_$ARCH
case "$PLATFORM" in
linux_amd64) VERIFIER_SHA256=$VERIFIER_SHA256_linux_amd64 ;;
linux_arm64) VERIFIER_SHA256=$VERIFIER_SHA256_linux_arm64 ;;
darwin_amd64) VERIFIER_SHA256=$VERIFIER_SHA256_darwin_amd64 ;;
darwin_arm64) VERIFIER_SHA256=$VERIFIER_SHA256_darwin_arm64 ;;
esac

ARCHIVE=datactl_${VERSION}_$PLATFORM.tar.gz
MANIFEST=datactl_${VERSION}_manifest.txt
SIG=$MANIFEST.sig
VERIFIER=datactl-verify-release_${VERSION}_$PLATFORM

if [ -n "$FROM" ] && [ -n "$URL" ]; then
	usage_error "give --from or --url, not both"
fi
if [ -z "$FROM" ] && [ -z "$URL" ]; then
	URL=$DEFAULT_URL
	[ -n "$URL" ] || usage_error "give --from DIR (a directory with the release files) or --url URL"
fi
if [ -n "$FROM" ] && [ ! -d "$FROM" ]; then
	die "$FROM is not a directory"
fi

# sha256 prints the hex SHA-256 of a file with whatever this system has.
sha256() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$1" | cut -d' ' -f1
	elif command -v shasum >/dev/null 2>&1; then
		shasum -a 256 "$1" | cut -d' ' -f1
	elif command -v openssl >/dev/null 2>&1; then
		openssl dgst -sha256 "$1" | sed 's/^.*= //'
	else
		die "no tool to compute SHA-256 found (sha256sum, shasum or openssl)"
	fi
}

fetch() {
	# fetch NAME DEST: copy from the directory or download from the address
	if [ -n "$FROM" ]; then
		[ -f "$FROM/$1" ] || die "$FROM has no file $1"
		cp -- "$FROM/$1" "$2"
	elif command -v curl >/dev/null 2>&1; then
		curl --fail --silent --show-error --location --max-time 1800 --output "$2" "${URL%/}/$1" || die "could not download ${URL%/}/$1"
	elif command -v wget >/dev/null 2>&1; then
		wget --quiet --output-document="$2" "${URL%/}/$1" || die "could not download ${URL%/}/$1"
	else
		die "need curl or wget to download, or use --from with a directory"
	fi
}

if [ -n "$FROM" ]; then verb=reads; else verb=downloads; fi
cat <<EOF
datactl $VERSION for $OS/$ARCH
Trust root: $TRUST_ROOT  (key fingerprint $KEY_FINGERPRINT)

What this does, in this order:
  1. $verb $MANIFEST, its signature and the signature checker $VERIFIER
  2. runs the checker only if its SHA-256 is the one pinned in this script
  3. the checker verifies the manifest signature with the pinned key
  4. $verb $ARCHIVE and checks its SHA-256 and size against the signed manifest
  5. only then unpacks it and copies files below $PREFIX
What it does not do: it opens no port, starts no service, creates no user, needs no
network after the download, and sends nothing anywhere.
EOF
if [ "$TRUST_ROOT" = rehearsal ]; then
	cat <<'EOF'

  *** REHEARSAL BUILD. It is signed with a throwaway key that exists only to
  *** practise the release steps. It is not a release. Do not use it in production.
EOF
fi

if [ "$DRY" -eq 0 ] && [ -f "$INSTALLED_MANIFEST" ] && [ "$(sed -n 's/^version //p' "$INSTALLED_MANIFEST")" = "$VERSION" ]; then
	say ""
	say "datactl $VERSION is already installed below $PREFIX. Nothing to do."
	exit 0
fi

[ -n "$VERIFIER_SHA256" ] || die "this installer has no pinned checker for $PLATFORM"

if [ "$DRY" -eq 1 ] && [ -z "$FROM" ]; then
	say ""
	say "Dry run: would download from ${URL%/}/ :"
	say "  $MANIFEST  $SIG  $VERIFIER  $ARCHIVE"
	say "and install below $PREFIX the files bin/datactl, bin/datactl-verify, bin/datactl-verify-release,"
	say "share/datactl/*, share/doc/datactl/*. Nothing was downloaded or changed."
	exit 0
fi

TMP=$(mktemp -d "${TMPDIR:-/tmp}/datactl-install.XXXXXX")
fetch "$MANIFEST" "$TMP/$MANIFEST"
fetch "$SIG" "$TMP/$SIG"
fetch "$VERIFIER" "$TMP/verify-release"
got=$(sha256 "$TMP/verify-release")
if [ "$got" != "$VERIFIER_SHA256" ]; then
	die "the signature checker $VERIFIER has SHA-256 $got, but this installer pins $VERIFIER_SHA256. Nothing was run. The download is damaged or has been replaced."
fi
chmod 0755 "$TMP/verify-release"
rc=0
"$TMP/verify-release" --key "$PINNED_KEY" --manifest "$TMP/$MANIFEST" --sig "$TMP/$SIG" --signature-only >"$TMP/verify.out" 2>"$TMP/verify.err" || rc=$?
if [ "$rc" -eq 126 ] || [ "$rc" -eq 127 ]; then
	# The shell could not start the program: this is not a verdict on the signature.
	cat "$TMP/verify.err" >&2
	die "the signature checker could not be started (exit $rc). The directory $TMP is probably mounted noexec. Create a directory where programs may run and run this again with it, for example: mkdir -p \"\$HOME/tmp\" && TMPDIR=\"\$HOME/tmp\" sh $0 ... Nothing was installed."
fi
if [ "$rc" -ne 0 ]; then
	cat "$TMP/verify.err" >&2
	die "the manifest signature is not valid for the pinned key. Nothing was installed."
fi
say ""
say "Signature of the manifest: valid."

line=$(grep "^artifact: [0-9a-f]* [0-9]* $ARCHIVE\$" "$TMP/$MANIFEST" || true)
[ -n "$line" ] || die "the signed manifest does not list $ARCHIVE; there is no release for $OS/$ARCH"
want_sum=$(printf '%s\n' "$line" | cut -d' ' -f2)
want_size=$(printf '%s\n' "$line" | cut -d' ' -f3)

# Disk: the archive, its unpacked copy and the installed copy.
need_kb=$(((want_size / 1024) * 3 + 1024))
probe=$PREFIX
while [ ! -d "$probe" ]; do probe=$(dirname "$probe"); done
free_kb=$(df -Pk "$probe" | awk 'NR==2 {print $4}')
say "Disk: about $((need_kb / 1024)) MiB needed while installing, $((free_kb / 1024)) MiB free at $probe."
if [ "$free_kb" -lt "$need_kb" ]; then
	die "not enough disk space at $probe"
fi
if [ "$DRY" -eq 0 ] && [ ! -w "$probe" ]; then
	die "$probe is not writable by you. Run this as root, or choose --prefix in a directory you own."
fi

say "Will install below $PREFIX:"
say "  $PREFIX/bin/datactl  $PREFIX/bin/datactl-verify  $PREFIX/bin/datactl-verify-release"
say "  $PREFIX/share/datactl/      (bundled PostgreSQL archive, sample configuration, software bill of materials)"
say "  $PREFIX/share/doc/datactl/  (documentation and licence terms as shipped)"
say "To remove it again: $0 --uninstall --keep-data"

if [ "$DRY" -eq 1 ]; then
	say ""
	say "Dry run: the signed manifest checks out and lists $ARCHIVE. Nothing was installed."
	exit 0
fi
confirm "Install?" || die "stopped; nothing was changed"

fetch "$ARCHIVE" "$TMP/$ARCHIVE"
got_size=$(wc -c <"$TMP/$ARCHIVE" | tr -d ' ')
if [ "$got_size" != "$want_size" ]; then
	die "$ARCHIVE has $got_size bytes, the signed manifest says $want_size (truncated download?). Nothing was installed."
fi
got=$(sha256 "$TMP/$ARCHIVE")
if [ "$got" != "$want_sum" ]; then
	die "$ARCHIVE has SHA-256 $got, the signed manifest says $want_sum. Nothing was installed."
fi
say "Checksum of $ARCHIVE: valid."

# The archive is now exactly what the release signed. Still refuse paths that leave the directory.
if tar -tzf "$TMP/$ARCHIVE" | grep -E '(^/|(^|/)\.\.(/|$))' >/dev/null; then
	die "the archive contains paths that leave its directory; refusing to unpack it"
fi
mkdir "$TMP/unpacked"
tar -xzf "$TMP/$ARCHIVE" -C "$TMP/unpacked"
top="$TMP/unpacked/datactl_${VERSION}_$PLATFORM"
[ -x "$top/bin/datactl" ] || die "the archive has no bin/datactl"

new_list=$TMP/new-files
(cd "$top" && find bin share -type f | sort) >"$new_list"
echo "share/datactl/install-manifest" >>"$new_list"

# Files of an older installation that this version no longer has are removed
# after the new ones are in place.
old_list=$TMP/old-files
if [ -f "$INSTALLED_MANIFEST" ]; then
	sed -n 's/^file //p' "$INSTALLED_MANIFEST" >"$old_list"
else
	: >"$old_list"
fi

while IFS= read -r f; do
	[ "$f" = share/datactl/install-manifest ] && continue
	dest=$PREFIX/$f
	mkdir -p "$(dirname "$dest")"
	cp -- "$top/$f" "$dest.new.$$"
	if [ -x "$top/$f" ]; then chmod 0755 "$dest.new.$$"; else chmod 0644 "$dest.new.$$"; fi
	mv -f -- "$dest.new.$$" "$dest"
done <"$new_list"
while IFS= read -r f; do
	grep -qxF "$f" "$new_list" || rm -f -- "${PREFIX:?}/${f:?}"
done <"$old_list"
{
	printf 'version %s\n' "$VERSION"
	printf 'trust-root %s\n' "$TRUST_ROOT"
	sed 's/^/file /' "$new_list"
} >"$INSTALLED_MANIFEST.new.$$"
mv -f -- "$INSTALLED_MANIFEST.new.$$" "$INSTALLED_MANIFEST"
chmod 0644 "$INSTALLED_MANIFEST"

cat <<EOF

datactl $VERSION is installed below $PREFIX.

Next:
  $PREFIX/bin/datactl start    run everything on this computer with a private database.
                               Open the address it prints and use the one-time setup
                               code it prints to create the first administrator. Stop with Ctrl-C.
  Your data goes to: ${DATA_DIR:-the data directory}
EOF
if [ "$(id -u)" -eq 0 ]; then
	say "  Note: run 'datactl start' as a normal user, not as root; the bundled PostgreSQL refuses to run as root."
	say "  For a service that runs all the time, use the deb or rpm package instead."
fi
case ":$PATH:" in
*":$PREFIX/bin:"*) ;;
*) say "  Note: $PREFIX/bin is not in your PATH; use the full path above or add it." ;;
esac
cat <<EOF
Remove the program, keep your data:   $0 --uninstall --keep-data
Remove the program and your data:     $0 --uninstall --delete-everything
EOF
