# RTCI Chat Startup Guide

How to build and run your own RTCI Chat network from source.

**Current code status:** this guide describes the relay/PWA network that exists today plus some operational concepts from the protocol design. Before using this for real-world risk, read [IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md).

---

## 1. What is RTCI Chat?

RTCI Chat is encrypted messaging infrastructure under active development. The current PWA sends encrypted payloads through a WebSocket relay and optional WebRTC data channels. The protocol design includes 3-hop onion relay circuits so no single relay can know both sides of a conversation, but that full routing path is not yet wired into normal PWA chat.

No tracking. No phone numbers. No registration. No names. Your identity is a cryptographic key that exists only on your device.

A relay in its default, signaling-only profile offers no TURN server, and the apps never take one
from a relay. A user who needs TURN (two strict NATs, or hiding their IP from contacts) runs their
own and enters it in the app's settings: see [TURN-SELF-HOST.md](TURN-SELF-HOST.md).

---

## 2. What You Need

**On your computer (for building):**

- Rust toolchain -- install from [https://rustup.rs](https://rustup.rs)
- `wasm-pack` -- install with: `curl https://rustwasm.github.io/wasm-pack/installer/init.sh -sSf | sh`
- Node.js (required by wasm-pack)
- the `denext` CLI, to build the web app: `curl -fsSL https://denext.dev/install.sh | sh`

**People:**

- 2 or 3 trusted people. Each one will hold one authority key.
- **These people must be on DIFFERENT machines.** Never put two authority keys on the same computer.
- **Never put authority keys on relay servers or in the PWA.**

**Servers (for relays):**

- 1 or more servers that can accept incoming connections. A VPS, a dedicated server, or even a home computer behind a router with port forwarding.

**For hosting the app:**

- Any way to serve static files over HTTPS for full PWA behavior. A USB stick or ZIP copy can be used for inspection or limited local use, but Service Worker installation requires HTTPS or `localhost`.

---

## 3. Generate Authority Keys

First, build the authority CLI tool:

```bash
cargo build --release -p rtci-chat-authority-cli
```

Then generate 3 keypairs:

```bash
./target/release/rtci-chat-authority init-network --count 3 --output-dir ./keys
```

This creates 6 files in `./keys/`:

| File | What it is | Who gets it |
|------|-----------|-------------|
| `authority-1.key` | Private key for authority 1 | Person 1 (KEEP SECRET) |
| `authority-1.pub` | Public key for authority 1 | Everyone (safe to share) |
| `authority-2.key` | Private key for authority 2 | Person 2 (KEEP SECRET) |
| `authority-2.pub` | Public key for authority 2 | Everyone (safe to share) |
| `authority-3.key` | Private key for authority 3 | Person 3 (KEEP SECRET) |
| `authority-3.pub` | Public key for authority 3 | Everyone (safe to share) |

The command prints output like this:

```
Authority 1: a1b2c3d4...  (64 hex characters)
Authority 2: e5f6a7b8...
Authority 3: c9d0e1f2...

Network ID: 1234abcd...
Authority count: 3

AUTHORITY_PUBKEYS=a1b2c3d4...,e5f6a7b8...,c9d0e1f2...

IMPORTANT: Distribute private key files to separate trusted people.
Each authority-N.key file should be held by a different operator.
Private keys must NEVER be placed on relay servers or in the PWA.
```

**Save the `AUTHORITY_PUBKEYS=...` line.** You need it for the next steps.

Give each `.key` file to a DIFFERENT trusted person. They must store it safely and never share it. The `.pub` files are public -- you can share them freely.

---

## 4. Build the PWA

The PWA (Progressive Web App, the web app in `web/`) is what your users will open in their browser. Building it bakes the authority public keys into its wasm core. Users who download this app can ONLY connect to relays endorsed by your authorities.

```bash
cd web
denext runtime install
AUTHORITY_PUBKEYS=KEY1,KEY2,KEY3 AUTHORITY_THRESHOLD=2 denext task build-wasm
denext task build
```

Replace `KEY1,KEY2,KEY3` with the actual hex public keys from the previous step (the `AUTHORITY_PUBKEYS` value, without the `AUTHORITY_PUBKEYS=` prefix). Empty keys mean the dev placeholder keys. The relay image (section 5, Option B) takes the same two values as build arguments and builds the app itself.

**Output:** Static files in `web/out`, to be served under `/pwa/`. This includes HTML, JavaScript, and a WASM binary. The app has no list of bootstrap relays: it uses the relay at the origin it was served from, and a person can name another in its settings.

---

## 5. Deploy Relay Servers

### Option A: Run the binary directly

Build the relay server:

```bash
cargo build --release -p rtci-chat-relay-server
```

Run it:

```bash
RELAY_PORT=9000 RELAY_PUBLIC_NAMES=relay.example.com ./target/release/rtci-chat-relay
```

`RELAY_PUBLIC_NAMES` is the host (and port, when it is not 443) that clients will dial this relay
under. A client signs its registration for the name it dialed and the relay refuses any other, so
a relay without it accepts only clients on the same machine (`localhost`, `127.0.0.1`).

### Option B: Run with Docker

A Dockerfile is included at the repository root. It builds the relay server and bundles it with Nginx to serve the PWA. The container runs as an unprivileged user (uid 101, the unprivileged nginx image's): inside it nginx listens on port 8080 and proxies to the relay on its default port 9000 (`server/entrypoint.sh`, `server/nginx.conf`), so publish port 8080 and do not set `RELAY_PORT` in the container; the `/data` volume keeps the relay's identity key across restarts and must be writable by uid 101 (`chown 101:101` a bind-mounted directory; a named volume takes the image's ownership). The repository's `docker-compose.yml` is the production deployment of rtci.chat and shows the rest (a read-only root filesystem with tmpfs mounts, no capabilities, loopback binding behind a tunnel, `TRUSTED_PROXY_IPS`, `STUN_URIS`).

```bash
docker build -t rtci-chat-relay .
mkdir -p relay-data abuse-log && sudo chown 101:101 relay-data abuse-log
docker run -d -p 9000:8080 --cap-drop ALL --read-only \
  --tmpfs /tmp:mode=1777,size=64m \
  --tmpfs /etc/nginx/conf.d:uid=101,gid=101,mode=0755,size=1m \
  -v "$PWD/abuse-log:/var/log/nginx/rtci-chat" \
  -v "$PWD/relay-data:/data" \
  -e RELAY_PUBLIC_NAMES=relay.example.com \
  rtci-chat-relay
```

Those are the only places the container writes: `/tmp` (nginx's pid and temp files), `/etc/nginx/conf.d` (the active nginx config), `/var/log/nginx/rtci-chat` (the abuse log that [ops/fail2ban.md](ops/fail2ban.md) reads; without a writable directory there the log goes to the container's stdout and the entrypoint says so) and `/data`.

### Environment Variables

| Variable | Profile | Default | Description |
|----------|---------|---------|-------------|
| `RELAY_PORT` | both | `9000` | Port the relay listens on (the binary run directly; leave it unset in the Docker image, whose nginx proxies to 9000). `0` lets the OS pick a free port. Once it serves, the relay prints `RTCI_CHAT_RELAY_LISTENING=<addr>` (the address and port it bound) on stdout, at any log level. |
| `RELAY_PUBLIC_NAMES` | both, **required on a public relay** | Loopback names only | Comma-separated `host` or `host:port` that clients dial this relay under; no port means 443. Example: `relay.example.com` for `wss://relay.example.com/ws`, `203.0.113.5:9000` for `ws://203.0.113.5:9000/ws`. A registration is signed for the dialed name and refused under any other (RCP-001 §10.7). Unset, only clients that dialed `localhost` / `127.0.0.1` / `[::1]` can register. A malformed entry stops the relay at startup. |
| `SIGNALING_ONLY` | — | `1` | `0` (or `false`, `off`, `no`) selects the relay profile (store-and-forward, tokens, federation, TURN credentials). The default serves signaling only. |
| `STUN_URIS` | both | Empty | Comma-separated `stun:` / `stuns:` URIs that `GET /turn-credentials` announces. A `turn:` entry stops the relay at startup: a relay never serves a TURN server from here (users run their own: [TURN-SELF-HOST.md](TURN-SELF-HOST.md)). |
| `TRUSTED_PROXY_IPS` | both | Empty | Comma-separated addresses of reverse proxies whose `X-Real-IP` (else the rightmost untrusted `X-Forwarded-For` entry) is taken as the client address for per-address limits. Empty: the socket's address. A malformed entry stops the relay. |
| `RELAY_SECRET_KEY` | both | Unset | 64-char hex Ed25519 secret key for the relay's identity, from a secret store; never written to disk. Takes precedence over the key file. |
| `RELAY_KEY_FILE` | both | `/data/relay.key` | The relay's identity key file. Loaded if it exists, else a new key is generated and written there (mode 0600), so the relay keeps its PeerId across restarts. |
| `ADMIN_TOKEN` | both | Empty | Secret token for the operator endpoints (`/peers`) |
| `CORS_ORIGINS` | both | Allow all | Comma-separated allowed CORS origins. Example: `https://app.example.com,https://backup.example.com` |
| `RELAY_MAX_CONNS`, `RELAY_MAX_CONNS_PER_IP`, `RELAY_CONN_PER_MINUTE`, `RELAY_MAX_PEERS_PER_IP`, `RELAY_REGISTER_TIMEOUT_SECS`, `RELAY_FRAMES_PER_MINUTE`, `RELAY_SIGNAL_PER_MINUTE`, `RELAY_SIGNAL_PER_HOUR`, `RELAY_SIGNAL_PER_PAIR_10MIN`, `RELAY_MAX_WS_MESSAGE_BYTES`, `RELAY_MAX_REVOCATIONS` | both | 5000, 128, 120, 64, 10 s, 120 (600 in the relay profile), 60, 240, 64, 32 KiB (128 KiB), 65536 | Resource limits (RCP-001 §10.5, §10.6; `crates/rtci-chat-relay-server/src/policy.rs`). Each must be an unsigned integer or the relay refuses to start; the effective values are logged as one line at startup. |
| `RTCI_CHAT_ANALYTICS` | both | `0` | Set to `1` to enable the `/stats` endpoint (only works if built with `--features analytics`) |
| `RTCI_CHAT_BUILD_COMMIT` | both | Empty | The commit shown in the startup banner and `/health` (the image sets it from the `BUILD_COMMIT` build argument). |
| `FEDERATION_PEER_KEYS` | relay | Empty | Comma-separated Ed25519 public keys (64 hex characters, the "Relay Ed25519 public key" a relay logs at startup) of the relays allowed to read this relay's `/peers/presence`. Empty means nobody is. |
| `PEER_RELAY_URLS` | relay | Empty | Comma-separated URLs of other relays for directory sync. Example: `https://relay2.example.com,https://relay3.example.com` |
| `RELAY_PUBLIC_URL` | relay | `http://0.0.0.0:<port>` | The URL this relay advertises as its home-relay URL in presence (RCP-008). |
| `RELAY_AUTHORITY_KEY_FILE` | relay | `/data/relay-authority.cbor` | The Privacy Pass token authority's keys (current and prior epoch), persisted so a restart keeps issued tokens valid. |
| `BRIDGE_MODE`, `BRIDGE_FRONT_DOMAIN` | both | Off, empty | `BRIDGE_MODE=true` runs an unlisted bridge (RCP-008): it does not join the public directory, serves `/bridge-info` and the cover page on every other path; `BRIDGE_FRONT_DOMAIN` is the fronting domain it hands out. |
| `TURN_SECRET`, `TURN_URIS`, `TURN_DOMAIN`, `TURN_EXTERNAL_IP` | relay | Empty | TURN credentials for signed requests from registered peers (RCP-001-MUST-092): the TURN server's REST secret, and the URIs to announce (`TURN_URIS`, else built from `TURN_DOMAIN` or `TURN_EXTERNAL_IP`). Ignored by a signaling-only relay. The RTCI Chat apps never use them (RCP-001-MUST-082). See [ops/turn.md](ops/turn.md). |

### Get the relay's PeerId

When the relay starts, it prints its PeerId to the log:

```
Relay PeerId: 7a3f9b2c...  (64 hex characters)
```

**Save this PeerId.** You need it for the endorsement step.

The relay keeps its key in `RELAY_KEY_FILE` (default `/data/relay.key`), so the PeerId survives restarts as long as that file does (mount `/data` as a volume in Docker). To inject a key from a secret store instead, generate one and set `RELAY_SECRET_KEY`:

```bash
# Generate a random 32-byte hex key
openssl rand -hex 32
# Use the output as RELAY_SECRET_KEY
```

### Connect relays to each other

If you run more than one relay, they should know about each other for directory sync. Set `PEER_RELAY_URLS` on each relay, pointing to the other relays:

```bash
# On relay 1:
PEER_RELAY_URLS=https://relay2.example.com,https://relay3.example.com

# On relay 2:
PEER_RELAY_URLS=https://relay1.example.com,https://relay3.example.com
```

Relays sync their directory of endorsed relays every 60 seconds.

### Endpoints

| Path | Method | Profile | Purpose |
|------|--------|---------|---------|
| `/ws` | GET | both | WebSocket for clients: registration, signaling, presence (and, in the relay profile, messages and cells) |
| `/health` | GET | both | Health check: JSON `{"status":"ok","version":...}` |
| `/turn-credentials` | GET | both | ICE servers: STUN URIs (`STUN_URIS`); in the relay profile, TURN credentials to signed requests from registered peers (RCP-001-MUST-092) |
| `/directory` | GET | both | The relay directory |
| `/peers` | GET | both | List connected peers (operator only: needs `ADMIN_TOKEN`) |
| `/bootstrap` | GET | both | Always `[]` (kept for older clients) |
| `/` | GET | both | A generic cover page (RCP-006) |
| `/endorse` | POST | relay | Submit an endorsed descriptor (CBOR body) |
| `/directory/push` | POST | relay | Directory gossip from peer relays |
| `/tokens/issue` | POST | relay | Privacy Pass token issuance (RCP-001) |
| `/telemetry` | POST | relay | Client telemetry |
| `/peers/presence`, `/peers/lookup` | GET | relay | Who is online, to signed requests only (RCP-008 §10.8) |
| `/federation/v1` | GET (WebSocket) | relay | The federation link between relays (RCP-008) |
| `/bridge-info` | GET | `BRIDGE_MODE=true` | Bridge address disclosure (rate-limited) |
| `/stats` | GET | both, `--features analytics` and `RTCI_CHAT_ANALYTICS=1` | Usage counters |

A signaling-only relay answers every relay-profile path with 404 (RCP-001-MUST-071).

---

## 6. Endorse Relays

A relay is not trusted until enough authorities endorse it. With a threshold of 2, at least 2 of your 3 authority holders must each create an endorsement for each relay.

An endorsement signs one **relay descriptor**: the relay's keys, address and timestamp, with the relay's own signature (RCP-008-MUST-002). It is valid for that descriptor only, and for as long as the descriptor is: seven days from its timestamp. A relay that publishes a new descriptor (a new address, new keys, or simply a newer timestamp) needs new endorsements, so plan for authorities to sign at least once a week per relay.

### Create an endorsement

Get the descriptor to endorse, for example from the relay's directory:

```bash
curl -s http://relay-address:9000/directory -o directory.cbor
```

Each authority holder runs this on their own machine (where their `.key` file is stored):

```bash
./target/release/rtci-chat-authority endorse-relay \
  --descriptor directory.cbor \
  --relay-peer-id RELAY_PEER_ID_HEX \
  --authority-key ./authority-1.key \
  --output endorsement-auth1.cbor
```

Replace:
- `directory.cbor` with the file holding the descriptor (one CBOR `RelayDescriptor`, or a list of them as `/directory` returns)
- `RELAY_PEER_ID_HEX` with the 64-character hex PeerId from the relay's startup log (it selects the descriptor in a list, and is checked against a single one)
- `./authority-1.key` with the path to that authority's private key file

The command refuses a descriptor that the relay's own key did not sign or that is older than seven days. It creates a CBOR-encoded endorsement file and prints what it endorsed to stderr; read it back before publishing:

```
Endorsement written to: endorsement-auth1.cbor
Endorsement (hex): a2...
Authority pubkey:  a1b2c3d4...
Relay PeerId:      7a3f9b2c...
Relay key:         5e6f...
Relay address:     203.0.113.5:9000
Descriptor time:   1713168000 (unix)
Valid until:       1713772800 (unix; the descriptor's seven days)
```

### Submit the endorsed descriptor to the relay

The relay's `/endorse` endpoint (relay profile) takes an `EndorsedDescriptor`: a CBOR map `{descriptor, endorsements}` holding the descriptor and at least the threshold number of endorsements of it.

```bash
curl -X POST http://relay-address:9000/endorse \
  --data-binary @endorsed-descriptor.cbor \
  -H "Content-Type: application/cbor"
```

### Verify an endorsement

You can check an endorsement against its descriptor at any time:

```bash
./target/release/rtci-chat-authority verify-endorsement \
  --endorsement endorsement-auth1.cbor \
  --descriptor directory.cbor \
  --relay-peer-id RELAY_PEER_ID_HEX
```

This shows the authority, the descriptor and whether the signature is valid for it.

---

## 7. Verify Everything Works

1. **Check the relay directory.** Open in a browser or use curl:

   ```bash
   curl http://relay-address:9000/directory
   ```

   You should see your relay listed with its endorsements.

2. **Check relay health:**

   ```bash
   curl http://relay-address:9000/health
   ```

   Should return `{"status":"ok","version":"..."}`.

3. **Open the PWA in a browser.** Go to wherever you hosted the PWA files. The app should load and connect to your relay.

4. **Send a test message.** Open the PWA on two devices. Create identities on both. Exchange contact information (QR code or passphrase). Send a message from one to the other.

---

## 8. Host the PWA

The PWA is just static files: HTML, JavaScript, and a WASM binary. You can host it anywhere that serves files over HTTPS.

**Options:**

- **Any web server:** Nginx, Apache, Caddy -- serve `web/out` under `/pwa/` with the headers in `web/nginx.example.conf` (the Content-Security-Policy, cache rules, `application/wasm`)
- **Cloudflare Pages:** Upload `web/out` (with the same headers)
- **GitHub Pages:** Push `web/out` to a GitHub repository with Pages enabled (Pages cannot set custom headers, so the Content-Security-Policy header is not sent)
- **IPFS:** `ipfs add -r web/out` -- decentralized and hard to take down
- **USB stick / ZIP file:** Copy or zip `web/out` for someone to re-host. The app does not run from `file://`; installable PWA behavior requires HTTPS or `localhost`.

**The PWA can cache app assets after the first load.** Once a user installs it as a Progressive Web App, cached copies can keep opening if the host disappears. Sending new messages still requires a reachable relay, direct WebRTC connection, or future mesh path.

Users install it by visiting the URL in their browser and clicking "Install" or "Add to Home Screen."

---

## 9. Day-to-Day Operations

**Adding a new relay:**
Endorse it (step 6). Once enough authorities have endorsed it and the endorsements are submitted, it syncs with existing relays automatically via directory sync.

**Removing a relay:**
Let its endorsement expire. Do not re-endorse it. After the expiration date passes, it is no longer trusted.

**An authority key holder disappears:**
With a 2-of-3 threshold, the network still works. Any 2 of the 3 remaining authorities can endorse relays. If you drop to only 1 authority, you cannot endorse new relays until you set up a new network with new keys.

**App update needed:**
Rebuild the PWA with the same public keys (`--pubkeys` must be the same). Re-host it. Users who visit the URL will get the update automatically. The network identity stays the same because the same authority keys are used.

**Relay address changes:**
Relay addresses are not baked into the app unless you used `--bootstrap-relays`. The current implementation also falls back to same-origin `/ws`. Relay directory sync is simple polling of configured `PEER_RELAY_URLS`, not the full RCP-008 federation design.

---

## 10. Emergency: Source Code Taken Down

If the website or source code is removed:

1. **Users export their data.** In the app: Settings -> Data Backup -> Export. The export file is encrypted and looks like random data. Safe to carry on a USB stick.

2. **Someone re-hosts the PWA.** From a backup, a mirror, or by rebuilding from source. If you have a copy of the built `web/out` directory, you can host it again immediately.

3. **Same authority public keys = same network.** As long as you build with the same `--pubkeys`, users' data is compatible. Nothing changes for them.

4. **Users import their data.** Open the new app, go to Settings -> Data Backup -> Import. Select the export file.

5. **Network continues as before.** All contacts, messages, and keys are restored.

**Preparation:** Keep a backup of:
- The source code (git clone)
- A built copy of the `web/out` directory
- The `.pub` files (authority public keys)
- The `AUTHORITY_PUBKEYS` string

Do NOT backup `.key` files together. Each authority holder backs up their own key separately.

---

## 11. Security Reminders

- **Authority `.key` files: treat like nuclear launch codes.** Separate people, separate machines, separate physical locations. If an attacker gets 2 of 3 keys, they can endorse fake relays.

- **Never put `.key` files on relay servers.** Never put them in the PWA. Never put them in a git repository. Never email them.

- **The export file is encrypted.** It looks like random data. Safe to carry on a USB stick, send through email, or store in cloud storage. Without the user's password, it is unreadable.

- **Messages are end-to-end encrypted after a secure session exists.** Relay operators should not be able to read encrypted message content. The current relay can still observe sender/recipient PeerIds, timing, and message volume.

- **PeerId = SHA-256(public_key).** There are no names, no phone numbers, no email addresses, nothing identifying in the system. Even relay operators do not know who their users are.

- **Padding exists in the protocol library.** The current PWA relay path does not yet apply the full fixed-cell, constant-rate padding design end to end.

- **Cover traffic is a protocol design target.** It is not yet implemented end to end in the current PWA relay path.

- **If your device is seized:** Use the panic wipe feature (if available in your build) to erase all keys and messages instantly.
