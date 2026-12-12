# Your own TURN server for RTCI Chat

This guide is for someone who chats and calls through the public relay, `rtci.chat`, and wants
a TURN server of their own: so that calls and chats connect when both sides sit behind strict
NATs or firewalls, and, if they choose, so that contacts see the TURN server's address instead of
theirs.

The one fact everything below rests on:

> **`rtci.chat` is a signaling-only relay. It never relays anyone's calls, messages or files,
> and it offers no TURN server.** It helps two contacts find each other (registration, presence,
> the WebRTC offer / answer / ICE candidates) and names a STUN server. Everything else travels
> directly between the two devices, or through a TURN server that one of the two users runs.

Where that comes from:

- The relay's profile: `docker-compose.yml` sets `SIGNALING_ONLY=1` and
  `STUN_URIS=stun:biscuits.brainwires.net:3478`; there is no TURN server and no TURN port range in
  that deployment. A signaling-only relay "MUST NOT issue TURN credentials: `GET
  /turn-credentials` returns only STUN URIs with empty `username` / `credential`"
  ([RCP-001 §10.5](specs/RCP-001-wire-protocol.md), MUST-071), and the reference relay answers
  that way whatever `TURN_SECRET` holds (`crates/rtci-chat-relay-server/src/main.rs`,
  `stun_only_response`).
- The apps: neither app has a TURN server built in, and neither takes one from a relay, of either
  profile. From a relay's `/turn-credentials` answer they keep the `stun:` URIs and drop every
  `turn:` / `turns:` URI and any username or credential
  ([RCP-001 §10.5](specs/RCP-001-wire-protocol.md) "TURN is user-supplied", **RCP-001-MUST-082**;
  `crates/rtci-chat-app/src/ice.rs`, `web/src/engine/ice.ts`). The conformance tests
  `a_relays_turn_uris_and_credentials_are_ignored` and
  `the_only_turn_server_is_the_users_with_its_own_credential`
  (`crates/rtci-chat-conformance/tests/rcp_001_client_ice.rs`) pin it.

So the only TURN server a RTCI Chat app ever uses is one **you** enter in its settings.

Contents:

1. [Do you need one?](#1-do-you-need-one)
2. [What the apps accept](#2-what-the-apps-accept)
3. [Run coturn](#3-run-coturn)
4. [Enter the server in RTCI Chat](#4-enter-the-server-in-rtci-chat)
5. [Relay-only: what it does and what it costs](#5-relay-only-what-it-does-and-what-it-costs)
6. [Verify it](#6-verify-it)
7. [Privacy and security](#7-privacy-and-security)
8. [Standalone coturn or the relay profile?](#8-standalone-coturn-or-the-relay-profile)
9. [Troubleshooting](#9-troubleshooting)

---

## 1. Do you need one?

Without a TURN server, a connection to a contact uses host candidates (every interface, IPv4 and
IPv6) and server-reflexive candidates from STUN. That connects most pairs. Two things it cannot
do:

- **Connect two strict networks.** When both sides are behind NATs or firewalls that allow no
  direct path (some mobile carriers, office and campus networks), the connection fails. The
  desktop app then shows *"No direct path to {name}. Either side can add a TURN server in
  Settings."* (`apps/desktop/src/chat.rs`, `path_text`); the web app shows *"Your two networks will
  not connect directly."* A TURN server on the public Internet gives the pair a path. Only one of
  the two needs one.
- **Hide your IP address from contacts.** A direct connection shows each side the other's address.
  Only contacts you connect to see it, never strangers (connections are only made to contacts),
  but they do see it, for chat and files as well as calls: content travels peer to peer on the
  data channel. With **relay-only** on (section 5), your app uses your TURN server and nothing
  else, so contacts see that server's address instead of yours.

The setting is the same for both: a TURN server, with relay-only off for the first case and on for
the second.

## 2. What the apps accept

Both apps take one TURN server: an address, a username and a password, and a relay-only switch.

| | Desktop (`apps/desktop`, `rtci-chat-app`) | Web app (`web/`) |
| --- | --- | --- |
| Address forms | `turn:host`, `turn:host:port`, `turn:host:port?transport=udp`; IPv6 as `turn:[2001:db8::1]:3478` | the same, plus `turn:host:port?transport=tcp` |
| Not accepted | `turns:` (TLS), `?transport=tcp`, `stun:`, anything else; refused with the reason | `turns:`, `stun:`, any other parameter |
| Default port | 3478 | 3478 (the browser's default) |
| Transport to the server | UDP only | UDP, or TCP with `?transport=tcp` |
| Credential | long-term username and password (static) | long-term username and password (static) |
| Where it is checked | `TurnSettings::validated` (`crates/rtci-chat-app/src/lib.rs:655`), `parse_turn_uri` (`crates/rtci-chat-rtc/src/turn_server.rs:57`) | `validateTurn` (`web/src/engine/ice.ts:68`, the pattern at `:65`) |

**Credentials.** The apps hold a *static* long-term credential: a username and a password you set
on the server (coturn's `lt-cred-mech` with `user=` lines). They do not implement the TURN REST
API: they have no shared secret and mint no time-limited usernames. You could paste a REST-style
`expiry:name` username and its HMAC password into the form, but it stops working at its expiry
and the app does not renew it, so use a static user. (The relay profile's `/turn-credentials`
does mint REST credentials, but the apps never ask for them: section 8.)

**TLS.** Neither app accepts `turns:` yet: the desktop refuses it with *"TURN over TLS (turns:) is
not supported yet; use turn:host:port over UDP"* (`turn_server.rs:63`), and the engine is
configured with TURN over TCP and TLS off (`SettingEngineBuilder::with_turn_over_streams(false)`,
`crates/rtci-chat-rtc/src/lib.rs`). The coturn setup below still listens with TLS on 5349 with a
real certificate, for other WebRTC software you may point at the same server and for when the
apps add `turns:`; RTCI Chat itself uses UDP 3478 (and the web app, optionally, TCP 3478). When
`turns:` arrives, note that a native callee that requires the post-quantum key exchange (RCP-011
section 5.2) applies it to TURN over TLS too (rtci 0.6.10): its TLS must offer X25519MLKEM768 or
SecP384r1MLKEM1024, which needs coturn built against OpenSSL 3.5 or later.
Nothing is lost by this: the TURN server only ever carries traffic that is already encrypted end
to end (section 7).

**The password is never shown back.** Both forms leave the password field empty when they show the
saved server; saving with the field empty keeps the stored password
(`apps/desktop/src/settings.rs:1-7`, `web/src/screens/Settings.tsx:217`,
`web/src/state/engine-store.ts`, `setTurn`). The desktop wipes it from memory when the value is
dropped and never prints it (`TurnSettings`'s `Drop` and `Debug`, `crates/rtci-chat-app/src/lib.rs:669-684`).

**Where it is stored.** Desktop: in the app's SQLCipher database with the rest of its state
(`crates/rtci-chat-app/src/store.rs`, `State::turn`), keyed from the OS keychain. Web app: in its
IndexedDB `settings` store, sealed at rest like every row (`web/src/engine/sealed-storage.ts`);
it is also one of the settings a web backup file carries (`BACKUP_SETTINGS = ["turn"]`,
`web/src/engine/backup.ts:53`), encrypted under the backup's passphrase. The setting is per
device: each device of an account has its own.

## 3. Run coturn

[coturn](https://github.com/coturn/coturn) is the TURN server this guide uses; it is what the
RTCI Chat operators run. You need:

- a machine with a **public IPv4 address** (a small VPS is plenty for a person or a family),
- a DNS name for it, e.g. `turn.example.org`, with an `A` record straight to that address. If your
  DNS is at Cloudflare, the record must be **DNS only** (grey cloud): Cloudflare's proxy does not
  carry TURN's UDP,
- Docker with the compose plugin, and `certbot` for the certificate.

Replace `turn.example.org`, `203.0.113.10` and the passwords below with your own everywhere they
appear.

### 3.1 Certificate (for TLS on 5349)

Issue a Let's Encrypt certificate with certbot's standalone mode (it needs TCP 80 open while it
runs):

```bash
sudo certbot certonly --standalone -d turn.example.org
```

The coturn image runs as the unprivileged user `nobody` (uid / gid 65534), which cannot read
`/etc/letsencrypt/live/…/privkey.pem`. Copy the certificate into the compose directory owned by
that user, on issue and on every renewal, with a deploy hook. Create
`/etc/letsencrypt/renewal-hooks/deploy/coturn.sh` (mode 0755):

```bash
#!/bin/sh
# Copy the renewed certificate where the coturn container reads it, then restart coturn.
set -eu
DIR=/opt/coturn                      # the directory holding docker-compose.yml
LIVE=/etc/letsencrypt/live/turn.example.org
install -d -o 65534 -g 65534 -m 0700 "$DIR/certs"
install -o 65534 -g 65534 -m 0644 "$LIVE/fullchain.pem" "$DIR/certs/fullchain.pem"
install -o 65534 -g 65534 -m 0600 "$LIVE/privkey.pem"   "$DIR/certs/privkey.pem"
docker compose -f "$DIR/docker-compose.yml" restart coturn || true
```

Run it once by hand after the first issue (`sudo sh /etc/letsencrypt/renewal-hooks/deploy/coturn.sh`).
certbot's timer runs it after each renewal; a restart drops the allocations in progress, and the
apps make new ones.

### 3.2 `turnserver.conf`

`/opt/coturn/turnserver.conf` (mode 0600: it holds the passwords):

```ini
# ---- Listening -------------------------------------------------------------
listening-port=3478
tls-listening-port=5349
# Pin coturn to the public address: with host networking it otherwise binds every
# address on the machine (docker bridges, a VPN or tailnet).
listening-ip=203.0.113.10
relay-ip=203.0.113.10
# Only when the machine's interface has a PRIVATE address that the provider NATs to the
# public one (AWS, GCP, Azure): use the private address in listening-ip / relay-ip above
# and announce the public one here as PUBLIC/PRIVATE.
#external-ip=203.0.113.10/10.0.0.5

# The UDP ports allocations relay through. 41 ports: each connection holds one or more
# allocations; widen the range (and the firewall rule) if you share the server widely.
min-port=49160
max-port=49200

realm=turn.example.org
server-name=turn.example.org

# ---- Credentials: static long-term users (what the apps support) -----------
lt-cred-mech
fingerprint
# One user per device, so that one can be revoked alone. Long random passwords
# (e.g. `openssl rand -base64 24`). The plain form is fine in a 0600 file; coturn also
# takes a key made with `turnadmin -k -u NAME -r turn.example.org -p PASSWORD`, as
# user=NAME:0x<key>, so the password itself is not on disk.
user=laptop:CHANGE-ME-1
user=phone:CHANGE-ME-2

# ---- TLS on 5349 -----------------------------------------------------------
cert=/etc/coturn/certs/fullchain.pem
pkey=/etc/coturn/certs/privkey.pem

# ---- Hardening: never a proxy into private networks ------------------------
# Anyone holding a credential can ask the server to send to any address. Deny every
# non-public range: RFC 1918, loopback, link-local (169.254/16, the cloud metadata
# address included), CGNAT (100.64/10, also tailnets), documentation and benchmark
# ranges, multicast and reserved, and the IPv6 equivalents.
no-multicast-peers
denied-peer-ip=0.0.0.0-0.255.255.255
denied-peer-ip=10.0.0.0-10.255.255.255
denied-peer-ip=100.64.0.0-100.127.255.255
denied-peer-ip=127.0.0.0-127.255.255.255
denied-peer-ip=169.254.0.0-169.254.255.255
denied-peer-ip=172.16.0.0-172.31.255.255
denied-peer-ip=192.0.0.0-192.0.0.255
denied-peer-ip=192.0.2.0-192.0.2.255
denied-peer-ip=192.88.99.0-192.88.99.255
denied-peer-ip=192.168.0.0-192.168.255.255
denied-peer-ip=198.18.0.0-198.19.255.255
denied-peer-ip=198.51.100.0-198.51.100.255
denied-peer-ip=203.0.113.0-203.0.113.255
denied-peer-ip=224.0.0.0-255.255.255.255
denied-peer-ip=::1
denied-peer-ip=64:ff9b::-64:ff9b::ffff:ffff
denied-peer-ip=::ffff:0.0.0.0-::ffff:255.255.255.255
denied-peer-ip=100::-100::ffff:ffff:ffff:ffff
denied-peer-ip=2001::-2001:1ff:ffff:ffff:ffff:ffff:ffff:ffff
denied-peer-ip=2002::-2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff
denied-peer-ip=fc00::-fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff
denied-peer-ip=fe80::-febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff
# WebRTC relays UDP only; no RFC 6062 TCP allocations.
no-tcp-relay
# Throttle 401 floods per source address (credential guessing). coturn 4.14 or later.
unauthorized-ratelimit

# ---- Quotas ----------------------------------------------------------------
# Allocations per user at once: with relay-only on, every connection to a contact's
# device holds at least one, and a call adds its own. 32 covers a busy device.
user-quota=32
# Allocations in total on the server.
total-quota=128
# Bytes per second one allocation may carry, each direction: 10 Mbit/s, four times the
# 2.5 Mbit/s a native call's congestion controller ever asks for
# (crates/rtci-chat-rtc/src/lib.rs, `max_bps`).
max-bps=1250000

# ---- Misc ------------------------------------------------------------------
no-cli
no-software-attribute
```

The hardening is the set the RTCI Chat operators' production coturn runs (peer deny list,
`no-multicast-peers`, `no-tcp-relay`, `listening-ip` / `relay-ip` on the public address,
quotas, `unauthorized-ratelimit`); the quota values here are sized for a personal server with
one user per device.

### 3.3 `docker-compose.yml`

`/opt/coturn/docker-compose.yml`:

```yaml
services:
  coturn:
    # Pin the version you have checked; 4.14 or later for unauthorized-ratelimit.
    image: coturn/coturn:4.19
    restart: unless-stopped
    # Host networking: TURN needs its relay port range, and Docker handles large UDP
    # port ranges badly.
    network_mode: host
    # Read our file; log to stdout. (The image's default command would also detect the
    # external IP by asking an outside service; external-ip is set in the file instead.)
    command: ["-c", "/etc/coturn/turnserver.conf", "--log-file=stdout"]
    volumes:
      - ./turnserver.conf:/etc/coturn/turnserver.conf:ro
      - ./certs:/etc/coturn/certs:ro
    tmpfs:
      - /var/lib/coturn
    # coturn logs session addresses (yours and your contacts'): keep little of it.
    logging:
      driver: json-file
      options:
        max-size: "10m"
        max-file: "2"
```

The config file must be readable by uid 65534: `sudo chown 65534:65534 /opt/coturn/turnserver.conf`
(it stays 0600).

### 3.4 Firewall

Open these inbound, in the machine's firewall **and** in the provider's cloud firewall if it has
one:

| Port | Protocol | For |
| --- | --- | --- |
| 3478 | UDP | STUN and TURN (what the desktop app uses) |
| 3478 | TCP | TURN over TCP (the web app with `?transport=tcp`) |
| 5349 | TCP | TURN over TLS (other clients; not used by RTCI Chat today) |
| 49160-49200 | UDP | the relayed traffic (`min-port` to `max-port`) |
| 80 | TCP | certbot's HTTP challenge, only while it issues or renews |

With `ufw`:

```bash
sudo ufw allow 3478/udp
sudo ufw allow 3478/tcp
sudo ufw allow 5349/tcp
sudo ufw allow 49160:49200/udp
sudo ufw allow 80/tcp   # or open it only around renewals
```

### 3.5 Start it

```bash
cd /opt/coturn
docker compose up -d
docker compose logs -f coturn   # look for the listeners on 3478 / 5349 and no ERROR lines
```

Then verify it from outside (section 6) before you enter it in the apps.

## 4. Enter the server in RTCI Chat

Do this on each device that should use the server, with that device's own user.

### Web app

1. Open **Settings** (the gear at the top of the contact list; on *Add contact*, the *Hide it*
   link after "Contacts you add can see your IP address." leads there too).
2. Under **Connection**, find **Relay through my own TURN server**.
3. **Server address**: `turn:turn.example.org:3478` (add `?transport=tcp` if your network blocks
   UDP; your server's TCP 3478 must then be open).
4. **Username** and **Password**: the `user=` entry for this device.
5. **Use only this server**: on to hide your IP from contacts (section 5); off to use the server
   only when there is no direct path.
6. **Save**. The toast says *"Relay server saved"*. A malformed entry is refused with *"Enter the
   address as turn:host:port, with the username and password of your server."*

### Desktop

1. Click **Settings** at the bottom of the contact list.
2. The page is **Relay through my own TURN server**.
3. Address: `turn:turn.example.org:3478` (UDP only; `turns:` and `?transport=tcp` are refused
   with the reason).
4. Username and password: the `user=` entry for this device.
5. Tick **Use only this server (hide my IP address from contacts)** for relay-only.
6. **Save**. The page confirms *"Saved. New connections use it now."* and the status line
   underneath says what is in force: *"Every connection is relayed through turn:…. Contacts see
   that server's address, not yours."* with relay-only, or *"Connections are direct when
   possible; turn:… is used when there is no direct path."* without
   (`apps/desktop/src/settings.rs`, `turn_status_text`).

**Remove** clears the server; connections are direct again.

### What saving does

The setting applies at once: connections to contacts that exist are closed and rebuilt with the
new settings, and contacts that had no path are tried again. A contact you are **in a call with**
keeps the call's connections until the next reconnect, so change the setting between calls
(`set_turn`, `crates/rtci-chat-app/src/engine.rs:1334`; `setTurnSettings`,
`web/src/engine/engine.ts:3126`). Calls use the same TURN settings as chat
(`rtc_base`, `engine.rs:1318`; the web app's `peerConfig`).

## 5. Relay-only: what it does and what it costs

**Off** (the default once a server is set): the TURN server adds one relay candidate next to the
direct ones. ICE prefers a direct pair, so the server carries traffic only for contacts you have
no direct path to.

**On**: the app gathers and signals relay candidates from your server only: no host candidate, no
server-reflexive candidate and no mDNS name is gathered or signalled, and connectivity checks go
only through the server (ICE transport policy `relay`). This is RCP-001-MUST-082, implemented as `IcePolicy::Relay` in the desktop
(`ice_setup`, `crates/rtci-chat-app/src/engine.rs:1298`; `crates/rtci-chat-rtc/src/lib.rs`, mDNS
off and `RTCIceTransportPolicy::Relay` when relay-only) and `iceTransportPolicy: "relay"` plus
candidate filtering in the web app (`peerConfig`, `web/src/engine/ice.ts:91`;
`web/src/engine/engine.ts`).

**It never falls back to a direct connection.** If your server gives no relay candidate
(unreachable, wrong password, quota reached), the connection is not made at all: the contact shows
as having no path and the app tells you, at most once a minute, *"Your TURN server cannot be used
(…). Relay-only is on, so no connection is made without it; check the server in Settings."*
(desktop, `notice_no_relay`, `engine.rs:2845`) or *"Your relay server cannot be reached. “Use
only this server” is on, so nothing connects without it."* (web app, `noticeNoRelay`). A relay-only connection without a TURN server does not even start
(`crates/rtci-chat-rtc/src/lib.rs`, `spawn`). The conformance test
`relay_only_never_falls_back_to_a_direct_connection` and the end-to-end tests
`relay_only_through_the_users_own_turn_server` and
`relay_only_without_a_reachable_turn_server_shows_no_path`
(`crates/rtci-chat-app/tests/two_peers.rs`) pin this.

What it costs:

- **Your server must be up.** With relay-only, your TURN server is a single point of failure for
  every connection of that device.
- **Latency.** Every packet takes the detour through the server. Put it close to you (or between
  you and the people you call most).
- **Bandwidth on your server.** It carries all your traffic in both directions: chat and files,
  and calls. A native video call is capped at 2.5 Mbit/s each way by its congestion controller;
  a server relaying one such call moves up to about 5 Mbit/s in and 5 Mbit/s out. Files go as
  fast as the server's link allows. Check your VPS's transfer allowance.
- **It hides your address only.** Contacts see your server's address, a stable address that is
  yours; your server and your app still see the contact's address (their candidates arrive in the
  signaling). A contact who wants the same has to run relay-only with a server of their own.
- **Network.** The desktop reaches the server over UDP only, so a network that blocks all UDP
  blocks it; the web app can use `?transport=tcp`.

## 6. Verify it

### The server, from outside

From a machine other than the TURN server, so that the test crosses the firewall:

- **`turnutils_uclient`** (ships with coturn: `apt install coturn` gives the tools, or run them
  from the image). A client-to-client test that allocates two relays and sends between them:

  ```bash
  turnutils_uclient -y -u laptop -w 'CHANGE-ME-1' -n 10 203.0.113.10
  ```

  It should report the messages sent and received, with no lost packets. A wrong password ends
  in `401`; nothing at all usually means UDP 3478 is blocked. Add `-t` to test TCP 3478 and `-S
  -t -p 5349` to test TLS.
- **A trickle-ICE page.** In a browser, open the WebRTC samples' *Trickle ICE* page
  (<https://webrtc.github.io/samples/src/content/peerconnection/trickle-ice/>), remove the default
  server, add `turn:turn.example.org:3478` with the username and password, and press *Gather
  candidates*. A working server produces a candidate of type **`relay`** whose address is your
  server's public address (`203.0.113.10`) and a port in `49160-49200`. No `relay` row, or an
  error 701, means it did not allocate: check the address, the credentials and UDP 3478. The page
  runs in your browser; the credentials go only to your server.

### In RTCI Chat

- **Relay-only is the test.** With *Use only this server* on, the app has no other path: if the
  contact connects (the conversation is usable, a call starts), it went through your server. If
  the server is wrong, the contact shows no path and the notice in section 5 appears. The desktop
  status line in Settings says so too (*"Every connection is relayed through …"*). Note that the
  desktop's chat header still says *"Direct connection, end-to-end encrypted and verified"* for a
  relayed connection: "direct" there means a verified peer-to-peer data channel, not the route.
- **During a call (desktop):** when the call's connection is weak, the call panel's line ends in
  *"(relayed)"* if the selected pair goes through a TURN server (`CallQuality::summary`,
  `crates/rtci-chat-app/src/call.rs`, from the selected candidate pair's types).
- **Web app in Chrome or Edge:** open `chrome://webrtc-internals` during a chat or call; in the
  connection's stats, the selected (`nominated`, `succeeded`) candidate pair's local candidate has
  `candidateType: relay` and your server's address. Firefox shows the same in `about:webrtc`.
- **From the contact's side:** a contact in a browser sees, in the same page, a remote candidate
  with your server's address and never yours. That is the property relay-only buys.
- **On the server:** `docker compose logs coturn` shows a session for the device's username while
  the connection is up.

## 7. Privacy and security

What your TURN server's operator (you, or your VPS provider) can see:

- **Addresses**: your device's address and the address of every contact it connects to through
  the server.
- **Timing and volume**: when each connection is up, how many bytes flow each way, packet sizes
  and timing; enough to tell a call from a chat and to guess at video.
- **Your usernames**: which of your devices is connecting.

What it cannot see: **content**. Everything it relays is already encrypted end to end between the
two devices:

- Chat, files and call signals go over the per-contact data channel, which runs over DTLS and
  whose DTLS fingerprints are bound into the E2EE session (RCP-001 §10.5.1), and are themselves
  sealed by the session (and files by RCP-010's per-file records).
- Calls are DTLS-SRTP, the DTLS certificate fingerprints carried in E2EE call signals
  ([RCP-011](specs/RCP-011-calls.md); [THREAT_MODEL.md](THREAT_MODEL.md) §2). There is no SFrame
  in 1:1 calls (SFrame is for SFU calls, M2, not built). Between two native clients the DTLS key
  exchange is post-quantum; with a browser peer it is as the browser's DTLS is (THREAT_MODEL.md
  §8).
- The TURN hop itself adds no protection and none is claimed for it: THREAT_MODEL.md §8 lists
  TURN as not post-quantum, "it carries what is already encrypted end to end", and §5 states
  what a TURN server learns.

The relay (`rtci.chat`) sees your server's address: a data connection's offer and answer cross
it in plaintext ([RCP-001 §10.5.1](specs/RCP-001-wire-protocol.md); the DTLS fingerprints in them
are bound into the session so it cannot sit in the middle), and with relay-only their candidates
name your TURN server. It sees your own address anyway, since your device connects to it. A
call's offer and answer travel inside the E2EE session (RCP-011).

Credential handling:

- Use one user per device and long random passwords; remove a lost device's `user=` line and
  restart coturn.
- The password is stored on the device encrypted at rest and never shown back (section 2). A web
  backup file carries it, encrypted under the backup's passphrase.
- Keep `turnserver.conf` at mode 0600; do not commit it anywhere.
- A TURN credential lets anyone who holds it relay traffic through your server. That is why the
  apps never accept one from a relay, and why it should be your own.

**Do not run an open relay.** Never configure coturn with `no-auth`, keep the peer deny list (an
open or unrestricted TURN server is a proxy into your provider's internal networks, cloud metadata
service included), keep `unauthorized-ratelimit` and the quotas, and do not publish the
credentials. A family can share one server, each person with their own users.

## 8. Standalone coturn or the relay profile?

The RTCI Chat relay has a second profile, the **relay profile** (`SIGNALING_ONLY=0`): it adds
store-and-forward, tokens, federation and TURN credentials. With `TURN_SECRET` (coturn's
`static-auth-secret`) and `TURN_URIS` set, its `GET /turn-credentials` mints TURN REST credentials
(HMAC-SHA1 over `expiry:random`, valid for at most an hour) for coturn's `use-auth-secret`, but
only to a request signed with the `RCP-Ed25519` scheme by a peer registered on that relay at that
moment, rate-limited per address; an unsigned request gets STUN URIs only
([RCP-001 §10.5](specs/RCP-001-wire-protocol.md), **RCP-001-MUST-092**;
`crates/rtci-chat-relay-server/src/turn.rs`). [ops/turn.md](ops/turn.md) is the operator's runbook
for that setup, with `ops/turn/coturn.conf.example`.

**This does not give the RTCI Chat apps a TURN server.** Neither app sends that signed request, and
both drop every TURN URI and credential a relay offers, whatever its profile (RCP-001-MUST-082:
"The reference native client applies the first sentence to relays of either profile"; the web
app's `stunUrisFromAnswer` keeps `stun:` URIs only). The relay profile's TURN is for other
clients built on RTCI Chat's crates or protocol that implement MUST-092's request.

So:

- **To give your own RTCI Chat apps a TURN server** (this guide's case): a standalone coturn with
  static `lt-cred-mech` users, entered in each app's settings. You can keep using `rtci.chat`
  for signaling; the two are independent.
- **Run the relay profile** only if you operate a relay for other reasons (store-and-forward,
  federation, a community of your own) and want to hand short-lived TURN credentials to clients of
  your own that ask for them. Its coturn uses `use-auth-secret` instead of `user=` lines, so it
  cannot share one coturn configuration with the static users above; run one or the other, or two
  coturn instances on different ports.
- **Your own signaling-only relay** (the default profile, `STARTUP-GUIDE.md`) changes who learns
  your presence and signaling, not the TURN question: it offers no TURN either.

## 9. Troubleshooting

| What you see | Likely cause |
| --- | --- |
| Save refused: *"TURN over TLS (turns:) is not supported yet…"* (desktop) | Use `turn:host:3478`; RTCI Chat does not use TLS to the TURN server yet |
| Save refused: *"TURN over TCP is not supported yet…"* (desktop) | Drop `?transport=tcp`; only the web app takes it |
| *"Your TURN server cannot be used (…)"* / *"Your relay server cannot be reached."* | Server down, UDP 3478 blocked (server or provider firewall), wrong password, `user-quota` reached |
| Trickle-ICE shows no `relay` candidate, `turnutils_uclient` gets no answer | UDP 3478 not open, or coturn bound to the wrong address (`listening-ip`) |
| `relay` candidate has a private address | Set `external-ip=PUBLIC/PRIVATE` (NAT'd cloud instance) |
| Allocation succeeds, nothing flows | The relay range `49160-49200/udp` is not open, or `relay-ip` is wrong |
| TLS on 5349 fails after a renewal | The deploy hook did not run or could not copy; check `certs/` ownership (65534) |
| Contacts with many devices fail under relay-only, others work | `user-quota` too low for the number of connections; raise it |
