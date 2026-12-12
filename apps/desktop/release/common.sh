# shellcheck shell=bash
# Shared helpers for the desktop release scripts (package.sh, sign.sh, setup-keys.sh,
# notarize-macos.sh). Source it; do not run it. Modelled on ReachMyDevice's deploy/release.

# shellcheck disable=SC2034  # the variables are for the scripts that source this file
set -euo pipefail

REL_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DESKTOP_DIR="$(cd "$REL_DIR/.." && pwd)"
REPO_ROOT="$(cd "$DESKTOP_DIR/../.." && pwd)"
DIST_DIR="${RTCI_CHAT_DIST_DIR:-$REPO_ROOT/dist/desktop}"
GH_REPO="${RTCI_CHAT_GH_REPO:-Brainwires/rtci-chat}"

# The minisign (rsign2) secret key on a machine that signs (never in the repository), and the
# public key committed next to this file once setup-keys.sh has made the pair.
MINISIGN_KEY="${RTCI_CHAT_MINISIGN_KEY:-$HOME/.rtci-chat/minisign.key}"
MINISIGN_PUB="$REL_DIR/rtci-chat-minisign.pub"
SIGN_COMMENT="RTCI Chat desktop release"

log()  { printf '==> %s\n' "$*"; }
warn() { printf 'WARNING: %s\n' "$*" >&2; }
die()  { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

require_cmd() {
  command -v "$1" >/dev/null 2>&1 || die "required command not found: $1${2:+ ($2)}"
}

# The release version: $1 (a tag such as v0.2.0 or a bare 0.2.0), else $RTCI_CHAT_VERSION, else
# the root workspace's version. A leading "v" is dropped.
resolve_version() {
  local v="${1:-${RTCI_CHAT_VERSION:-}}"
  if [[ -z "$v" ]]; then
    v="$(sed -n '/^\[workspace.package\]/,/^\[/{s/^version = "\(.*\)"/\1/p;}' "$REPO_ROOT/Cargo.toml" | head -n1)"
  fi
  v="${v#v}"
  [[ "$v" =~ ^[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$ ]] || die "not a version: '$v'"
  printf '%s' "$v"
}

sha256_line() { # FILE (prints "<hash>  <basename>")
  local f="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    (cd "$(dirname "$f")" && sha256sum -- "$(basename "$f")")
  else
    (cd "$(dirname "$f")" && shasum -a 256 -- "$(basename "$f")")
  fi
}

# SHA256SUMS over every artifact in DIR (not over signatures or itself).
write_checksums() { # DIR
  local dir="$1" f
  : > "$dir/SHA256SUMS"
  for f in "$dir"/*; do
    case "$f" in */SHA256SUMS|*.minisig) continue ;; esac
    [[ -f "$f" ]] && sha256_line "$f" >> "$dir/SHA256SUMS"
  done
  log "SHA256SUMS: $(wc -l < "$dir/SHA256SUMS" | tr -d ' ') files"
}

# A detached minisign signature (<file>.minisig) with rsign2, the pure-Rust minisign.
# The trusted comment names the file, so a signature cannot be passed off for another file name.
sign_file() { # FILE KEYFILE
  rsign sign -W -s "$2" -x "$1.minisig" -c "$SIGN_COMMENT" \
    -t "file:$(basename "$1") $SIGN_COMMENT" "$1" >/dev/null
}
