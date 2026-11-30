#!/bin/sh
# Dyatel client installer — native static binary, no root, Linux only.
#
#   curl -fsSL https://raw.githubusercontent.com/DanyaNADAMU/Dyatel/main/scripts/install-client.sh \
#     | sh -s -- --api https://dyatel.example.com --token dyatel_...
#
# Supported: Linux amd64/arm64 (Debian, Ubuntu, Arch, CachyOS). The binary is
# installed into ~/.local/bin by default; nothing here needs sudo.
#
# Flags consumed by this script (everything from the first unknown flag on is
# passed to `dyatelctl setup`):
#   --version vX.Y.Z   release to install (default: the latest release)
#   --binary PATH      install a local binary instead of downloading (offline)
#   --bin-dir DIR      install directory (default: $HOME/.local/bin)
#   --no-setup         install only; do not run `dyatelctl setup`
#   --port N           pin the tunnel transport port of the new host
#                      (6666 wireguard, 7777 amneziawg; default: dynamic)
#
# Without --token, `setup` signs in through Authentik's device grant: it
# prints a short code that is approved on another device. Only a read-only
# token bound to that machine's host ends up on disk.
#
# Re-running is the documented update path: the binary is replaced atomically
# after the release checksum is verified.

set -eu

REPO="DanyaNADAMU/Dyatel"
VERSION="${DYATEL_VERSION:-}"
BIN_DIR="${DYATEL_BIN_DIR:-$HOME/.local/bin}"
LOCAL_BINARY=""
RUN_SETUP=1
SETUP_PORT=
BASE_URL="${DYATEL_RELEASE_BASE:-https://github.com/$REPO/releases}"

log() { printf '%s\n' "$*" >&2; }
die() { log "dyatel installer: $*"; exit 1; }

usage() {
    cat >&2 <<'USAGE'
Dyatel client installer (Linux amd64/arm64, no root)
  --version vX.Y.Z   release to install (default: latest)
  --binary PATH      install a local binary instead of downloading
  --bin-dir DIR      install directory (default: $HOME/.local/bin)
  --no-setup         install only
  --port N           pin the tunnel transport port (6666 wg / 7777 awg)
Without --token, setup prints a code and waits for approval in Authentik.
Anything else is passed to `dyatelctl setup`, for example:
  --api https://dyatel.example.com
  --api https://dyatel.example.com --token dyatel_...   (non-interactive)
When the script is piped into sh, the `--` in `sh -s -- --api …` belongs to
the shell, not to this script: it must not be repeated here.
USAGE
    exit 0
}

while [ $# -gt 0 ]; do
    case "$1" in
        --version) [ $# -ge 2 ] || die "--version needs a tag"; VERSION="$2"; shift 2 ;;
        --version=*) VERSION="${1#*=}"; shift ;;
        --binary) [ $# -ge 2 ] || die "--binary needs a path"; LOCAL_BINARY="$2"; shift 2 ;;
        --binary=*) LOCAL_BINARY="${1#*=}"; shift ;;
        --bin-dir) [ $# -ge 2 ] || die "--bin-dir needs a path"; BIN_DIR="$2"; shift 2 ;;
        --bin-dir=*) BIN_DIR="${1#*=}"; shift ;;
        --no-setup) RUN_SETUP=0; shift ;;
        --port) [ $# -ge 2 ] || die "--port needs a number"; SETUP_PORT="$2"; shift 2 ;;
        --port=*) SETUP_PORT="${1#*=}"; shift ;;
        -h|--help) usage ;;
        *) break ;;
    esac
done

arch() {
    case "$(uname -m)" in
        x86_64|amd64) echo amd64 ;;
        aarch64|arm64) echo arm64 ;;
        *) die "unsupported architecture: $(uname -m) (need x86_64 or aarch64)" ;;
    esac
}

[ "$(uname -s)" = "Linux" ] || die "only Linux is supported (Debian, Ubuntu, Arch, CachyOS)"

fetch() { # URL DEST
    url="$1"; dest="$2"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL --retry 3 -o "$dest" "$url"
    elif command -v wget >/dev/null 2>&1; then
        wget -q -O "$dest" "$url"
    else
        die "curl or wget is required"
    fi
}

latest_tag() {
    if command -v curl >/dev/null 2>&1; then
        body=$(curl -fsSL --retry 3 "https://api.github.com/repos/$REPO/releases/latest") \
            || die "cannot query the latest release; pass --version"
    else
        body=$(wget -q -O - "https://api.github.com/repos/$REPO/releases/latest") \
            || die "cannot query the latest release; pass --version"
    fi
    printf '%s\n' "$body" | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n1
}

os_arch="$(arch)"
tmpdir="$(mktemp -d)"
trap 'rm -rf "$tmpdir"' 0 INT TERM

if [ -n "$LOCAL_BINARY" ]; then
    [ -f "$LOCAL_BINARY" ] || die "no such file: $LOCAL_BINARY"
    src="$LOCAL_BINARY"
    log "using local binary: $src"
else
    [ -n "$VERSION" ] || VERSION="$(latest_tag)"
    case "$VERSION" in
        v[0-9]*) ;;
        *) die "bad release tag: $VERSION (want vX.Y.Z)" ;;
    esac
    asset="dyatelctl-$VERSION-linux-$os_arch"
    log "downloading $VERSION for linux/$os_arch"
    fetch "$BASE_URL/download/$VERSION/$asset" "$tmpdir/$asset" \
        || die "download failed: $BASE_URL/download/$VERSION/$asset"
    fetch "$BASE_URL/download/$VERSION/SHA256SUMS" "$tmpdir/SHA256SUMS" \
        || die "download failed: $BASE_URL/download/$VERSION/SHA256SUMS"
    want="$(awk -v f="$asset" '$2 == f || $2 == "./" f { print $1 }' "$tmpdir/SHA256SUMS")"
    [ -n "$want" ] || die "no checksum for $asset in SHA256SUMS"
    got="$(sha256sum "$tmpdir/$asset" | awk '{print $1}')"
    [ "$want" = "$got" ] || die "checksum mismatch for $asset (want $want, got $got)"
    log "checksum ok: $got"
    src="$tmpdir/$asset"
fi

pick_bin_dir() {
    want="$BIN_DIR"
    for d in "$want" "$HOME/.local/bin" "$HOME/bin" "$HOME/.config/dyatel/bin"; do
        if mkdir -p "$d" 2>/dev/null && [ -w "$d" ]; then
            [ "$d" = "$want" ] || log "note: $want is not writable; using $d"
            BIN_DIR="$d"
            return 0
        fi
    done
    die "no writable install directory (tried $want, ~/.local/bin, ~/bin, ~/.config/dyatel/bin)"
}
pick_bin_dir
target="$BIN_DIR/dyatelctl"
if [ -f "$target" ] && cmp -s "$src" "$target"; then
    log "already up to date: $target"
else
    newfile="$(mktemp "$BIN_DIR/.dyatelctl.XXXXXX")"
    cp "$src" "$newfile"
    chmod 0755 "$newfile"
    mv -f "$newfile" "$target"
    log "installed: $target"
fi

case ":$PATH:" in
    *":$BIN_DIR:"*) ;;
    *) log "note: add $BIN_DIR to PATH, e.g. echo 'export PATH=\"$BIN_DIR:\$PATH\"' >> ~/.profile" ;;
esac

if [ "$RUN_SETUP" -eq 0 ] || [ $# -eq 0 ]; then
    log "next: dyatelctl setup --api https://<server>   (signs in with a device code; or --token/--config)"
    exit 0
fi

# A --port that shows up among the setup arguments (the common shape is
# `--api https://… --port 7777`, and this script's own loop stops at the first
# setup flag) is rewritten in place. Rotate the list: shift from the front,
# append the rewrite to the back, n iterations for n original arguments.
n=$#
i=0
while [ $i -lt $n ]; do
    a=$1; shift; i=$((i + 1))
    case "$a" in
        --port) [ $i -lt $n ] || die "--port needs a number"; p=$1; shift; i=$((i + 1)); set -- "$@" --preferred-port "$p" ;;
        --port=*) set -- "$@" --preferred-port "${a#*=}" ;;
        *) set -- "$@" "$a" ;;
    esac
done

if [ -n "$SETUP_PORT" ]; then
    exec "$target" setup --exec "$target" --preferred-port "$SETUP_PORT" "$@"
fi
exec "$target" setup --exec "$target" "$@"