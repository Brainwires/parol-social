#!/usr/bin/env bash
# Deploy the relay image from this checkout and prove that what runs is this commit
# (production-readiness S12). Run it on the host, from the checkout docker-compose.yml lives in:
#
#   scripts/deploy.sh                 # pull, build, restart, check
#   SERVICE=relay-secondary HEALTH_URL=http://127.0.0.1:1412/health scripts/deploy.sh
#
# Steps:
#   1. refuse a checkout with local changes to tracked files (the image would not be the commit)
#   2. git pull --ff-only
#   3. write build-manifest.sha256: the commit and the SHA-256 of every tracked file the image is
#      built from. The Dockerfile's source-check stage fails the build when the context differs
#      from it, so a stale build context or a stale cached layer cannot slip through
#   4. docker compose build with BUILD_COMMIT / BUILD_VERSION / BUILD_DATE, then up -d
#   5. poll /health until it answers, and fail unless its `commit` is the commit just built
#
# 2026-12-07: `docker compose build` reused a stale image after a same-size Cargo.lock edit and
# nothing said so. With this script that build fails at the source check, and a container that
# was not replaced fails step 5.
#
# Environment:
#   SERVICE      compose service to deploy (default rtci-chat)
#   HEALTH_URL   its /health through nginx on the host (default http://127.0.0.1:1411/health)
#   HEALTH_WAIT  seconds to wait for /health (default 180)
#   NO_PULL=1    deploy the checked-out commit without `git pull` (a rollback: check out the
#                commit first)
set -euo pipefail

SERVICE="${SERVICE:-rtci-chat}"
HEALTH_URL="${HEALTH_URL:-http://127.0.0.1:1411/health}"
HEALTH_WAIT="${HEALTH_WAIT:-180}"
MANIFEST=build-manifest.sha256
# What the Dockerfile copies from the context into the relay and the web app.
SOURCES=(rust-toolchain.toml Cargo.toml Cargo.lock .cargo crates xtask web server)

die() {
  echo >&2
  echo "DEPLOY FAILED: $*" >&2
  echo >&2
  exit 1
}

cd "$(git rev-parse --show-toplevel)"
[ -f docker-compose.yml ] || die "no docker-compose.yml in $(pwd)"

if ! git diff --quiet HEAD --; then
  git status --short --untracked-files=no >&2
  die "the checkout has local changes to tracked files; commit, stash or discard them first"
fi

if [ "${NO_PULL:-0}" != 1 ]; then
  git pull --ff-only
fi

BUILD_COMMIT="$(git rev-parse HEAD)"
BUILD_VERSION="$(sed -n '/^\[workspace.package\]/,/^\[/{s/^version = "\(.*\)"/\1/p;}' Cargo.toml | head -n1)"
BUILD_DATE="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
export BUILD_COMMIT BUILD_VERSION BUILD_DATE
echo "Deploying $SERVICE at commit $BUILD_COMMIT (version ${BUILD_VERSION:-unknown}, $BUILD_DATE)"

trap 'rm -f "$MANIFEST"' EXIT
{
  echo "# commit $BUILD_COMMIT"
  git ls-files -z -- "${SOURCES[@]}" | xargs -0 sha256sum
} > "$MANIFEST"
echo "Manifest: $(($(wc -l < "$MANIFEST") - 1)) files"

# The shell's BUILD_* win over any value in .env.
docker compose build "$SERVICE"
docker compose up -d "$SERVICE"

echo "Waiting for $HEALTH_URL ..."
health=""
for _ in $(seq 1 "$HEALTH_WAIT"); do
  if out="$(curl -fsS --max-time 5 "$HEALTH_URL" 2>/dev/null)"; then
    health="$out"
    running="$(printf '%s' "$health" | sed -n 's/.*"commit":"\([^"]*\)".*/\1/p')"
    # Until the new container answers, the old one may still be up: keep polling while the
    # commit differs, and judge only at the end.
    [ "$running" = "$BUILD_COMMIT" ] && break
  fi
  sleep 1
done

running="$(printf '%s' "$health" | sed -n 's/.*"commit":"\([^"]*\)".*/\1/p')"
if [ -z "$health" ]; then
  docker compose logs --tail 50 "$SERVICE" >&2 || true
  die "$HEALTH_URL did not answer within ${HEALTH_WAIT}s"
fi
if [ "$running" != "$BUILD_COMMIT" ]; then
  echo "/health: $health" >&2
  docker compose ps "$SERVICE" >&2 || true
  die "the running relay reports commit '${running:-none}', not $BUILD_COMMIT. The new image is not what is running"
fi

echo "/health: $health"
docker compose logs --tail 40 "$SERVICE" | grep 'Build' || true
echo "OK: $SERVICE runs commit $BUILD_COMMIT"
