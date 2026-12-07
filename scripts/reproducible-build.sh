#!/usr/bin/env bash
set -euo pipefail

# Reproducible Build Script for ParolNet
# Builds artifacts in Docker and verifies reproducibility.
#
# Usage:
#   ./scripts/reproducible-build.sh          # Build once, output checksums
#   ./scripts/reproducible-build.sh --verify  # Build twice, compare checksums

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
DIST_DIR="$PROJECT_DIR/dist"
IMAGE_NAME="parolnet-reproducible-build"

echo "=== ParolNet Reproducible Build ==="
echo "Project: $PROJECT_DIR"
echo ""

# Clean dist directory
rm -rf "$DIST_DIR"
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
    rm -rf "$VERIFY_DIR"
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
        diff <(sort "$DIST_DIR/SHA256SUMS") <(sort "$VERIFY_DIR/SHA256SUMS") | sed -n 's/^< [0-9a-f]*  //p' |
        while read -r f; do
            a="$DIST_DIR/$f"; b="$VERIFY_DIR/$f"
            echo "--- $f: $(cmp -l "$a" "$b" 2>/dev/null | wc -l) differing bytes, sizes $(stat -c %s "$a") / $(stat -c %s "$b")"
            if readelf -h "$a" >/dev/null 2>&1; then
                # Per-section hashes: which sections differ (.text, .rodata, .note.gnu.build-id, ...).
                for sec in $(readelf -SW "$a" | sed -n 's/^ *\[ *[0-9]*\] \([^ ]*\).*/\1/p' | grep '^\.'); do
                    ha=$(objcopy -O binary --only-section="$sec" "$a" /dev/stdout 2>/dev/null | sha256sum | cut -c1-12)
                    hb=$(objcopy -O binary --only-section="$sec" "$b" /dev/stdout 2>/dev/null | sha256sum | cut -c1-12)
                    [ "$ha" != "$hb" ] && echo "    section $sec differs ($ha / $hb)"
                done
                # Symbols (demangled) whose size differs, or that only one build has: names the
                # functions or statics that come out differently.
                diff <(nm -S -C --defined-only "$a" 2>/dev/null | awk '{ $1=""; print }' | sort) \
                     <(nm -S -C --defined-only "$b" 2>/dev/null | awk '{ $1=""; print }' | sort) |
                    grep '^[<>]' | head -60
                # The bytes around the first differing offsets (outside the build id), both builds:
                # a short value that differs shows here even when no symbol or long string does.
                bid=$(readelf -SW "$a" | awk '$2==".note.gnu.build-id" {print strtonum("0x"$5)" "strtonum("0x"$6)}')
                cmp -l "$a" "$b" 2>/dev/null | awk -v bid="$bid" 'BEGIN{split(bid,x," ")} {o=$1-1; if (o<x[1] || o>=x[1]+x[2]) print o}' |
                    awk 'NR==1 || $1>last+64 {print; last=$1}' | head -6 | while read -r off; do
                        echo "    offset $off:"
                        xxd -s $((off - 48)) -l 112 "$a" | sed 's/^/      1 /'
                        xxd -s $((off - 48)) -l 112 "$b" | sed 's/^/      2 /'
                    done
                # Strings only one build has: paths, hash-seeded names, embedded times.
                diff <(strings -n 8 "$a" | sort -u) <(strings -n 8 "$b" | sort -u) | grep '^[<>]' | head -40
            fi
        done
        exit 1
    fi

    # Clean up verification artifacts
    rm -rf "$VERIFY_DIR"
    docker rmi "${IMAGE_NAME}-verify" 2>/dev/null || true
fi

echo ""
echo "Artifacts in: $DIST_DIR/"
echo "Done."
