#!/usr/bin/env bash
set -euo pipefail

# Reproducible Build Script for RTCI Chat
# Builds artifacts in Docker and verifies reproducibility.
#
# Usage:
#   ./scripts/reproducible-build.sh          # Build once, output checksums
#   ./scripts/reproducible-build.sh --verify  # Build twice, compare checksums

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
DIST_DIR="$PROJECT_DIR/dist"
IMAGE_NAME="rtci-chat-reproducible-build"

echo "=== RTCI Chat Reproducible Build ==="
echo "Project: $PROJECT_DIR"
echo ""

# Removes a directory the export container filled. Its files belong to the container's user
# (root), which the invoking user may not be able to delete; then a container deletes them.
clean_dir() {
    rm -rf "$1" 2>/dev/null && return 0
    docker run --rm -v "$(dirname "$1"):/parent" debian:bookworm-slim \
        rm -rf "/parent/$(basename "$1")"
    rm -rf "$1"
}

# Clean dist directory
clean_dir "$DIST_DIR"
mkdir -p "$DIST_DIR"

# Build Docker image
echo "Building Docker image..."
docker build \
    -f "$PROJECT_DIR/Dockerfile.release" \
    -t "$IMAGE_NAME" \
    --no-cache \
    "$PROJECT_DIR"

# Extract artifacts
echo "Extracting artifacts..."
docker run --rm -v "$DIST_DIR:/out" "$IMAGE_NAME"

echo ""
echo "=== Build Checksums ==="
cat "$DIST_DIR/SHA256SUMS"
echo ""

if [ "${1:-}" = "--verify" ]; then
    echo "=== Verification Build ==="
    echo "Building again to verify reproducibility..."

    VERIFY_DIR="$PROJECT_DIR/dist-verify"
    clean_dir "$VERIFY_DIR"
    mkdir -p "$VERIFY_DIR"

    # Rebuild
    docker build \
        -f "$PROJECT_DIR/Dockerfile.release" \
        -t "${IMAGE_NAME}-verify" \
        --no-cache \
        "$PROJECT_DIR"

    docker run --rm -v "$VERIFY_DIR:/out" "${IMAGE_NAME}-verify"

    echo ""
    echo "=== Comparing Checksums ==="
    if diff "$DIST_DIR/SHA256SUMS" "$VERIFY_DIR/SHA256SUMS" > /dev/null 2>&1; then
        echo "PASS: Both builds produced identical checksums."
        echo ""
        cat "$DIST_DIR/SHA256SUMS"
    else
        echo "FAIL: Checksums differ between builds!"
        echo ""
        echo "Build 1:"
        cat "$DIST_DIR/SHA256SUMS"
        echo ""
        echo "Build 2:"
        cat "$VERIFY_DIR/SHA256SUMS"
        echo ""
        echo "=== Where the differing files differ ==="
        # Portable: no gawk-only functions (Ubuntu's awk is mawk), no GNU-only stat flags. Hex
        # values from readelf are converted with bash's printf.
        diff <(sort "$DIST_DIR/SHA256SUMS") <(sort "$VERIFY_DIR/SHA256SUMS") | sed -n 's/^< [0-9a-f]*  //p' |
        while read -r f; do
            a="$DIST_DIR/$f"; b="$VERIFY_DIR/$f"
            echo "--- $f: $(cmp -l "$a" "$b" 2>/dev/null | wc -l | tr -d ' ') differing bytes, sizes $(wc -c < "$a" | tr -d ' ') / $(wc -c < "$b" | tr -d ' ')"
            if readelf -h "$a" >/dev/null 2>&1; then
                # Section table as "name offset size" in decimal. Located by field position after
                # the name, as `[ 1]` splits into two fields and `[12]` into one.
                secs=$(readelf -SW "$a" | awk '{ for (i = 1; i <= NF; i++) if ($i ~ /^\./) { print $i, $(i+3), $(i+4); break } }' |
                    while read -r name off size; do
                        printf '%s %d %d\n' "$name" "0x$off" "0x$size"
                    done)
                # Per-section hashes: which sections differ (.text, .rodata, .note.gnu.build-id, ...).
                echo "$secs" | while read -r sec _ _; do
                    ha=$(objcopy -O binary --only-section="$sec" "$a" /dev/stdout 2>/dev/null | sha256sum | cut -c1-12)
                    hb=$(objcopy -O binary --only-section="$sec" "$b" /dev/stdout 2>/dev/null | sha256sum | cut -c1-12)
                    [ "$ha" != "$hb" ] && echo "    section $sec differs ($ha / $hb)"
                done
                # Symbols (demangled) whose size differs, or that only one build has. Only when the
                # binary keeps a symbol table: the release profile strips it.
                if readelf -SW "$a" | grep -q '\.symtab'; then
                    diff <(nm -S -C --defined-only "$a" 2>/dev/null | awk '{ $1=""; print }' | sort) \
                         <(nm -S -C --defined-only "$b" 2>/dev/null | awk '{ $1=""; print }' | sort) |
                        grep '^[<>]' | head -60
                fi
                # The bytes around the first differing offsets outside the build id, both builds,
                # each with the section it falls in: a short value that differs shows here even
                # when no symbol or long string does.
                cmp -l "$a" "$b" 2>/dev/null | awk '{ print $1 - 1 }' |
                    awk -v secs="$(echo "$secs" | tr '\n' ';')" '
                        BEGIN { n = split(secs, l, ";"); for (i = 1; i <= n; i++) { split(l[i], x, " "); nm[i] = x[1]; so[i] = x[2] + 0; ss[i] = x[3] + 0 } }
                        { s = "?"; for (i = 1; i <= n; i++) if ($1 >= so[i] && $1 < so[i] + ss[i]) { s = nm[i]; break }
                          if (s == ".note.gnu.build-id") next
                          if (count == 0 || $1 > last + 64) { print $1, s, $1 - so[i]; count++ }
                          last = $1 }' |
                    head -6 | while read -r off sec rel; do
                        echo "    offset $off ($sec + $rel):"
                        start=$((off >= 48 ? off - 48 : 0))
                        xxd -s "$start" -l 112 "$a" | sed 's/^/      1 /'
                        xxd -s "$start" -l 112 "$b" | sed 's/^/      2 /'
                    done
                # Strings only one build has: paths, hash-seeded names, embedded times.
                diff <(strings -n 8 "$a" | sort -u) <(strings -n 8 "$b" | sort -u) | grep '^[<>]' | head -40
            fi
        done
        exit 1
    fi

    # Clean up verification artifacts
    clean_dir "$VERIFY_DIR"
    docker rmi "${IMAGE_NAME}-verify" 2>/dev/null || true
fi

echo ""
echo "Artifacts in: $DIST_DIR/"
echo "Done."
