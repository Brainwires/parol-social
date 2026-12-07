# Privacy notice: parol.social

Date: 2026-12-07. This notice covers the public service at **parol.social**: the landing page,
the web app under `/pwa/` and the signaling relay behind them, as deployed from this repository
(`docker-compose.yml`). It says what the service and its operator see and what they keep. The
same text is served at `https://parol.social/privacy.html` (`server/privacy.html`).

Anyone can run this software. A relay at another address is run by someone else, who may log
differently: this notice does not describe it.

## In short

- There are no accounts: no phone number, email address or user name. Your identity is a key
  that lives only on your devices.
- Your messages, files and calls never pass through parol.social. They go directly between
  your device and your contact's, end-to-end encrypted (or through a TURN server that one of
  you runs yourselves).
- parol.social helps two devices find each other. To do that it, and Cloudflare in front of it,
  see the information listed below.
- There is no analytics, no tracking, no advertising and no error reporting, and the pages load
  nothing from any other site.

## What is seen, and what is kept

| Who | What they see | What is kept, and for how long |
|---|---|---|
| **Cloudflare** (the TLS edge of parol.social) | Cloudflare terminates the HTTPS and WebSocket connections and passes them to the server through a tunnel, so it sees everything the server sees in the rows below: your IP address, every request, and every signaling frame on the relay connection in readable form. Those frames hold your `PeerId` (a hash of your public key), your device ids and public keys, which `PeerId`s you are setting up a connection with and when, and the connection offers and answers (SDP), which contain the IP addresses and ports your device can be reached at and the fingerprints of its DTLS certificate. | What Cloudflare keeps is governed by Cloudflare's own privacy policy, not by this notice. |
| **The relay** (the signaling server) | The same signaling frames, and your IP address as Cloudflare reports it. It uses them to register your device, tell your contacts' devices that you are online and pass the connection offers, answers and ICE candidates between two devices. | Who is connected is held in memory only while you are connected. The relay writes nothing about you to disk. Its log (below) records that *a* device registered or disconnected and how many are online, never which one. |
| **The access log** (nginx, for abuse control) | Every HTTP request. | One line per request: your IP address, the time, the method and path (never the query string), the protocol, the response status and size, the response time and your browser's user agent. Rotated daily and **kept 14 days**, then deleted. It is read by fail2ban, which blocks an address that floods the server for an hour. |
| **The container log** (Docker) | The relay's and nginx's own messages. | Startup lines, "Peer registered (N online)" and "Peer disconnected" lines with their times, warnings and errors. They name no `PeerId`; nginx's error messages name the tunnel's address, not yours. Kept by Docker until rotated out (the host's Docker configuration keeps three files of 50 MB). |
| **The STUN server** (`biscuits.brainwires.net:3478`) | When your app asks it, the public IP address and port your request came from, which it reports back so that your device can tell a contact where to reach it. It relays nothing. | This repository does not configure that server's logging; ask the operator if you need to know. |
| **TURN** | parol.social runs no TURN server and relays no calls, messages or files. | Nothing. |

Nothing else is collected. The service sets no cookies (Cloudflare may set its own, under its policy). The web app keeps your identity, contacts and
messages in your browser's storage on your device, and the desktop app keeps them in an
encrypted database on your device; neither is ever sent to the server.

## What your contacts see

A contact you connect to sees your IP address, because the connection is direct, unless you set
up your own TURN server with relay-only on (Settings, "Relay through my own TURN server"; see
[TURN-SELF-HOST.md](TURN-SELF-HOST.md)). This is not something parol.social sees or keeps; it is
listed here because it is the largest thing others learn about you.

## Why

The access log exists only to stop abuse (floods, scans). The container log exists to run the
service (to see that it is up and how loaded it is). Nothing is used for anything else, sold or
shared, except as the law requires.

## Your data

parol.social has no account to look up, and the only record that can be tied to you is your IP
address in the 14-day access log and in Cloudflare's systems. To ask about it, or to have it
removed before the 14 days are up, open an issue at
<https://github.com/Brainwires/parol-social/issues> without personal details, and the
operator will reply with a private way to continue.

## Where this comes from

So that this notice can be checked against the code and configuration:

- the access log's format and the 14-day rotation: `server/nginx.conf` (`log_format
  parolnet_abuse`), `ops/fail2ban/logrotate-parolnet`, [ops/fail2ban.md](ops/fail2ban.md);
- the relay's profile (signaling-only, no TURN, STUN only, analytics off) and the published port:
  `docker-compose.yml`; what a signaling-only relay does: PNP-001 §10.5;
- the relay's log lines: `crates/parolnet-relay-server/src/main.rs`;
- what a relay, a TURN server and Cloudflare learn: [THREAT_MODEL.md](THREAT_MODEL.md) §5 and §6.

A change to any of these that changes what is seen or kept changes this notice in the same
commit.
