# syntax=docker/dockerfile:1
#
# RTCI Chat relay image: the relay binary behind nginx, which also serves the landing page (/)
# and the web app (/pwa/). Everything is built from source here; nothing has to be prebuilt on
# the host. `docker compose up -d --build` is the whole deployment.
#
# Stages:
#   source-check   checks the build context against build-manifest.sha256 when there is one
#                  (scripts/deploy.sh writes it; see below)
#   relay-builder  the relay binary (musl, static)
#   web-tools      Rust (from rust-toolchain.toml) + the wasm32 target, wasm-pack and Denext
#   web            the wasm core (web/scripts/build-wasm.ts) and the static export (web/out)
#   (final)        nginxinc/nginx-unprivileged:alpine with the relay, the nginx configs, the
#                  landing pages, web/out; runs as the image's unprivileged user (uid 101)
#
# The Rust stages copy only the Rust workspace, so a change under web/ does not rebuild Rust,
# and the web app's dependencies are fetched in a layer of their own before its sources.

# ── Stage 0: what is being built ─────────────────────────────────────────────────────────────
# scripts/deploy.sh (and CI's image job) write build-manifest.sha256 into the context: a
# `# commit <sha>` line and the SHA-256 of every tracked file the image is built from. This stage
# fails the build when the manifest names another commit than BUILD_COMMIT, or when any file in
# the context differs from what the commit holds. That catches a build that reuses a stale
# context or stale layers (2026-12-07: `docker compose build` reused an image after a same-size
# Cargo.lock edit, and the COPY step showed CACHED). Without a manifest (a plain `docker build`)
# nothing is checked and the image records that. The result is one small file the final stage
# copies, so the check is part of every build that has a manifest.
FROM rust:1.92-alpine AS source-check
ARG BUILD_COMMIT=""
WORKDIR /src
COPY . .
RUN set -eu; \
    out=/build-source.txt; \
    if [ ! -f build-manifest.sha256 ]; then \
      echo "source: unverified (no build-manifest.sha256)" > "$out"; \
    else \
      want="$(sed -n 's/^# commit //p' build-manifest.sha256)"; \
      if [ -z "$BUILD_COMMIT" ] || [ "$want" != "$BUILD_COMMIT" ]; then \
        echo "ERROR: build-manifest.sha256 is for commit '$want' but BUILD_COMMIT is '$BUILD_COMMIT'" >&2; \
        exit 1; \
      fi; \
      grep -v '^#' build-manifest.sha256 > /tmp/manifest; \
      if ! sha256sum -c /tmp/manifest > /tmp/check 2>&1; then \
        echo "ERROR: the build context is not commit $BUILD_COMMIT; these files differ:" >&2; \
        grep -v ': OK$' /tmp/check >&2; \
        exit 1; \
      fi; \
      echo "source: commit $BUILD_COMMIT, $(wc -l < /tmp/manifest) files verified" > "$out"; \
    fi; \
    cat "$out"

# ── Stage 1: the relay binary ────────────────────────────────────────────────────────────────
FROM rust:1.92-alpine AS relay-builder
RUN apk add --no-cache musl-dev pkgconfig
WORKDIR /build
COPY rust-toolchain.toml Cargo.toml Cargo.lock ./
COPY .cargo .cargo
COPY crates crates
COPY xtask xtask
# Cache mounts keep the registry and the incremental target dir between local builds; the
# binary is copied out of the cached target dir in the same step.
RUN --mount=type=cache,id=pn-relay-cargo-registry,target=/usr/local/cargo/registry \
    --mount=type=cache,id=pn-relay-cargo-git,target=/usr/local/cargo/git \
    --mount=type=cache,id=pn-relay-target,target=/build/target \
    cargo build --release --locked -p rtci-chat-relay-server --features analytics \
    && cp target/release/rtci-chat-relay /rtci-chat-relay

# ── Stage 2: the web toolchain ───────────────────────────────────────────────────────────────
# Debian (glibc), not Alpine: Denext ships prebuilt binaries for *-unknown-linux-gnu only
# (its install script has no musl target).
FROM rust:1.92-bookworm AS web-tools
ARG TARGETARCH
# Versions: wasm-pack is the release CI installs (rustwasm's installer pins v0.13.1); Denext is
# the version web/deno.lock resolves (jsr:@denext/denext 4.21.0), and `denext runtime install`
# installs the runtime release that Denext version bundles.
ARG WASM_PACK_VERSION=0.13.1
ARG DENEXT_VERSION=v4.21.0
ENV DENEXT_INSTALL=/opt/denext \
    DENO_DIR=/opt/deno-cache \
    PATH=/opt/denext/bin:$PATH
RUN set -eu; \
    case "$TARGETARCH" in \
      amd64) arch=x86_64 ;; \
      arm64) arch=aarch64 ;; \
      *) echo "unsupported architecture: $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    name="wasm-pack-v${WASM_PACK_VERSION}-${arch}-unknown-linux-musl"; \
    curl -fsSL "https://github.com/rustwasm/wasm-pack/releases/download/v${WASM_PACK_VERSION}/${name}.tar.gz" \
      | tar xz -C /tmp; \
    install -m 0755 "/tmp/${name}/wasm-pack" /usr/local/bin/wasm-pack; \
    rm -rf "/tmp/${name}"; \
    wasm-pack --version
RUN set -eu; \
    curl -fsSL https://denext.dev/install.sh \
      | DENEXT_VERSION="$DENEXT_VERSION" DENEXT_NO_RUNTIME=1 DENEXT_MODIFY_PATH=0 sh; \
    denext runtime install; \
    denext --version
WORKDIR /src
# The toolchain rust-toolchain.toml names, with its wasm32 target.
COPY rust-toolchain.toml ./
RUN rustup toolchain install && rustup target list --installed

# ── Stage 3: the web app ─────────────────────────────────────────────────────────────────────
FROM web-tools AS web
# The web app's dependencies (JSR), in their own layer: only deno.json / deno.lock invalidate it.
COPY web/deno.json web/deno.lock web/
RUN cd web && denext deno install --frozen

# The wasm core. Its inputs are the Rust workspace and the build script, not the app's sources.
# AUTHORITY_PUBKEYS (comma-separated 64-char hex Ed25519 keys) and AUTHORITY_THRESHOLD reach
# crates/rtci-chat-wasm/build.rs through the environment; empty keys mean the dev placeholder
# keys.
COPY Cargo.toml Cargo.lock ./
COPY .cargo .cargo
COPY crates crates
COPY xtask xtask
COPY web/scripts/build-wasm.ts web/scripts/build-wasm.ts
ARG AUTHORITY_PUBKEYS=""
ARG AUTHORITY_THRESHOLD=2
RUN --mount=type=cache,id=pn-web-cargo-registry,target=/usr/local/cargo/registry \
    --mount=type=cache,id=pn-web-cargo-git,target=/usr/local/cargo/git \
    --mount=type=cache,id=pn-web-target,target=/src/target \
    --mount=type=cache,id=pn-web-wasm-pack,target=/root/.cache/.wasm-pack \
    cd web \
    && AUTHORITY_PUBKEYS="$AUTHORITY_PUBKEYS" AUTHORITY_THRESHOLD="$AUTHORITY_THRESHOLD" \
       denext task build-wasm

# The app itself: the production export (tokens, `denext export`, scripts/postexport.ts).
COPY web/ web/
RUN cd web && denext task build

# ── Stage 4: runtime (nginx + relay) ─────────────────────────────────────────────────────────
# No TURN server: the default relay profile is signaling-only (RCP-001 §10.5) and carries no
# user traffic. Relay-profile operators who want TURN run their own TURN server and set
# SIGNALING_ONLY=0, TURN_SECRET and TURN_URIS (see ops/turn.md).
#
# Non-root, read-only (production-readiness S1): the unprivileged nginx image runs as its
# `nginx` user (uid 101) and listens on 8080. The relay runs as the same user. Everything
# written at runtime: nginx's pid file and client/proxy/fastcgi/uwsgi/scgi temp directories
# (under /tmp, the image's nginx.conf), the active nginx config (/etc/nginx/conf.d, written by
# the entrypoint), the abuse log (/var/log/nginx/rtci-chat/access.log; on stdout when that
# directory is not writable), and the relay's /data (relay.key, relay-authority.cbor). nginx's
# error log is the image's symlink to stderr. docker-compose.yml and CI mount the root
# filesystem read-only with tmpfs on /tmp, /etc/nginx/conf.d and (CI) the log directory;
# production's log directory and /data are host directories owned by uid 101.
FROM nginxinc/nginx-unprivileged:alpine
USER root

# Nginx configs (both profiles) kept outside conf.d, which may be a tmpfs: the entrypoint
# copies the one the profile needs to /etc/nginx/conf.d/default.conf at startup. Both include
# the shared security headers.
COPY server/nginx.conf /etc/nginx/rtci-chat-signaling.conf
COPY server/nginx.relay.conf /etc/nginx/rtci-chat-relay.conf
COPY server/nginx-security-headers.conf /etc/nginx/snippets/rtci-chat-security-headers.conf
# Abuse log directory and the (possibly empty) fail2ban ban list directory that the nginx
# configs include (ops/fail2ban.md); /data for the relay's identity; conf.d for the active
# config. All writable by the runtime user, for a run without the compose file's mounts.
RUN mkdir -p /var/log/nginx/rtci-chat /etc/nginx/banned /data \
 && cp /etc/nginx/rtci-chat-signaling.conf /etc/nginx/conf.d/default.conf \
 && chown -R 101:101 /var/log/nginx/rtci-chat /etc/nginx/conf.d /data \
 && chmod 0700 /data
# File descriptors: the relay caps sockets at 5000 (RELAY_MAX_CONNS) and the stock
# worker_connections (1024) would refuse accepts long before that (production-readiness S2).
# docker-compose.yml raises the container's nofile limit to match.
RUN sed -i 's/worker_connections  *[0-9]*;/worker_connections  8192;/' /etc/nginx/nginx.conf \
 && sed -i '1i worker_rlimit_nofile 65536;' /etc/nginx/nginx.conf

# Static files: the landing pages, and the web app's export (web/out only).
COPY server/index.html server/index.css server/index.js server/install.html server/install.css \
     server/privacy.html server/privacy.css \
     /usr/share/nginx/html/
COPY --from=web /src/web/out/ /usr/share/nginx/html/pwa/

# Build metadata, baked into the image's environment, printed by the entrypoint at startup and
# reported by /health (`commit`, `built`). scripts/deploy.sh passes all three and checks /health
# after the deploy. (The web app's About screen shows the wasm core's crate version; it reads
# no build metadata.) /etc/rtci-chat/build-source says whether the source-check stage verified
# the context against the commit.
COPY --from=source-check /build-source.txt /etc/rtci-chat/build-source
ARG BUILD_DATE=""
ARG BUILD_COMMIT=""
ARG BUILD_VERSION=""
ARG DEV_MODE=false
ENV RTCI_CHAT_BUILD_DATE="$BUILD_DATE" \
    RTCI_CHAT_BUILD_COMMIT="$BUILD_COMMIT" \
    RTCI_CHAT_BUILD_VERSION="$BUILD_VERSION" \
    RTCI_CHAT_DEV_MODE="$DEV_MODE"

# Relay binary
COPY --from=relay-builder /rtci-chat-relay /usr/local/bin/rtci-chat-relay

# Entrypoint script
COPY server/entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

EXPOSE 8080

# The relay behind nginx: a relay that is gone makes /health a 502 and the container
# unhealthy (B2). The entrypoint also exits when either process dies, which is what makes
# `restart: unless-stopped` restart it; this is the visible state.
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD wget -qO- http://127.0.0.1:8080/health >/dev/null || exit 1

# RELAY_PUBLIC_NAMES (comma-separated host or host:port, no port = 443) is the name clients dial
# this relay under. A client signs its registration for the name it dialed and the relay refuses
# any other (RCP-001 §10.7). It has no default here on purpose: without it the relay registers
# only clients that dialed a loopback address (a local `docker run -p 1411:80`), and a public
# deployment has to say what it is called: `-e RELAY_PUBLIC_NAMES=relay.example.org`, or the
# `environment:` entry in docker-compose.yml.

# Persistent relay identity — mount this as a volume to keep the Ed25519
# signing key stable across container restarts. On first boot the relay
# generates /data/relay.key (mode 0600); subsequent boots load it. The
# directory must be writable by uid 101 (a bind mount: `chown 101:101` it on
# the host; a named volume takes the image's ownership).
# RELAY_KEY_FILE may override the path; RELAY_SECRET_KEY (hex) wins over both
# and never touches disk (useful for CI / one-shot runs).
VOLUME /data

USER 101
CMD ["/entrypoint.sh"]
