# Getting Started with RTCI Chat

RTCI Chat: calls, messages, files and data between people and apps, end-to-end encrypted, on servers anyone can run, with no account. The current code has a desktop client and a web app (served at `/pwa/`); it is pre-release and unaudited. See [README.md](README.md) for its status and [THREAT_MODEL.md](THREAT_MODEL.md) for what it protects.

This guide covers two things:
- **For Users** -- how to install and use RTCI Chat, even if you are not a technical person
- **For Developers** -- how to build, test, and contribute to the project

Calls or chats that will not connect ("No direct path"), or contacts seeing your IP address: the
public relay never relays anyone's traffic, so the answer is a TURN server of your own, entered
in Settings. [TURN-SELF-HOST.md](TURN-SELF-HOST.md) walks through it.

---

## For Users (Non-Technical)

> **Out of date.** This section describes the legacy vanilla-JS PWA, which has been removed from
> the repository. Its calculator disguise, unlock code and panic codes are not features of the
> web app (`web/`) that replaced it; installing from the browser and pairing by QR code or code
> still apply. The section is to be rewritten for the web app.

### What You Need to Know First

- RTCI Chat can be installed with a **calculator** name and icon. Decoy mode must be enabled and configured in the app to require a calculator unlock code.
- You unlock the hidden messenger by typing your configured secret code on the calculator keypad and pressing the **=** button.
- Development/no-WASM fallback builds may accept **00000** (five zeros). Do not rely on this default; configure your own code before using decoy mode.
- **Be careful**: make sure no one is watching when you enter your unlock code. If someone sees you type a code and a messenger appears, the disguise is broken.
- After you install and open the app once, cached app assets and stored local data can remain available offline. Sending new messages still depends on an available relay, WebRTC connection, or future mesh support.

---

### Installing RTCI Chat as a Web App

RTCI Chat is a web app that you install from your browser. It does not come from the Google Play Store or Apple App Store -- this is by design, so it cannot be censored or removed by those companies.

Someone will give you a web address (URL) to open. It may look like a normal website link.

#### Android (Chrome)

1. Open the RTCI Chat URL in **Chrome**.
2. The page loads and looks like a calculator.
3. Tap the **three-dot menu** (top right corner) and select **"Add to Home Screen"** or **"Install App"**.
4. Confirm the installation. The app appears on your home screen as **"Calculator"**.
5. Open it from your home screen. You will see a calculator.
6. If decoy mode is enabled, type your unlock code and press **=**.
7. The messenger opens.

#### iPhone or iPad (Safari)

1. Open the RTCI Chat URL in **Safari**. (This does not work in Chrome on iPhone -- you must use Safari.)
2. The page loads and looks like a calculator.
3. Tap the **Share button** (the square with an arrow pointing up, at the bottom of the screen).
4. Scroll down and tap **"Add to Home Screen"**.
5. It installs as **"Calculator"**.
6. Open it from your home screen.
7. If decoy mode is enabled, type your unlock code and press **=**.
8. The messenger opens.

#### Windows, Mac, or Linux (Chrome or Edge)

1. Open the RTCI Chat URL in **Chrome** or **Edge**.
2. The page loads and looks like a calculator.
3. Look for the **install icon** in the address bar (it looks like a monitor with a down arrow), or go to the browser menu and select **"Install RTCI Chat"** or **"Install app"**.
4. The app installs as a standalone window.
5. Open it from your Start menu, Applications folder, or desktop.
6. If decoy mode is enabled, type your unlock code and press **=**.
7. The messenger opens.

---

### Installing as a Disguised Calculator

By default, the app already appears as "Calculator" with a calculator icon. For maximum disguise, you can install using the calculator-specific mode:

- If your RTCI Chat URL is `https://example.com/`, open `https://example.com/?mode=calc` instead. This uses a dedicated calculator manifest so the app name, icon, and appearance match a real calculator even more closely.
- After installation, there is no visible difference between this and a normal calculator app on your device.

#### Changing Your Unlock Code

1. Open the messenger (type the current code and press **=**).
2. Tap the **gear icon** (Settings) in the top right corner.
3. Under **"Decoy Mode"**, you will see the **Unlock Code** field.
4. Change it to something you will remember. Use only numbers.
5. Tap **"Enable Decoy Mode"** to save.

**Choose a code that is easy for you to remember but hard for others to guess.** Do not use your birthday, phone number, or PIN. A random 5-6 digit number is a good choice.

---

### First Contact

To start messaging someone, you need to exchange keys with them. RTCI Chat never uses phone numbers or email addresses -- your identity is a cryptographic key that exists only on your device.

There are three ways to add a contact:

#### In Person (QR Code) -- Safest Method

1. Open the messenger and tap the **+** button.
2. You will see a **"Show QR"** tab. This displays your personal QR code.
3. The other person opens their RTCI Chat, taps **+**, and selects **"Scan QR"**.
4. They point their camera at your QR code.
5. Then you switch -- they show their QR code, and you scan it.
6. Both devices confirm the connection.

This is the safest method because no information travels over the internet. You exchange keys directly, face to face.

#### Over the Phone (Passphrase)

If you cannot meet in person, you can connect by sharing a secret passphrase:

1. Agree on a passphrase with the other person (over a phone call, for example). Use a phrase that is hard to guess -- several random words work well.
2. Both of you open RTCI Chat, tap **+**, and select the **"Passphrase"** tab.
3. Both of you type the same passphrase and tap **"Connect"**.
4. The app searches the network for a matching passphrase and establishes the connection.

**Important**: Say the passphrase over a voice call or in person. Do not send it in a text message or email -- those can be monitored.

#### Verifying Your Contact (SAS)

After connecting, the app shows a **Short Authentication String (SAS)** -- a short sequence of numbers or emoji. Read this out loud to each other (in person or over the phone) to confirm that no one intercepted the connection. If the codes match, you are securely connected.

---

### Sending Messages

Once you have a contact:

1. Tap their name in the contact list.
2. Type your message and tap **Send** (or press Enter).
3. You can also tap the **paperclip icon** to attach a file.
4. For voice or video calls, tap the **phone** or **camera** icons at the top of the chat.

All messages are end-to-end encrypted. No one -- not even the people who built RTCI Chat -- can read them.

---

### If You Lose Internet

- **Your messages are safe.** Everything is encrypted and stored on your device. You can still read old messages offline.
- **Mesh networking.** The codebase has local discovery and store-forward primitives, but the browser app does not yet provide a complete offline mesh over Wi-Fi or Bluetooth.
- **Messages queue up.** Delivery after reconnect depends on the relay, WebRTC peer, or future mesh path becoming available.

---

### Emergency: Panic Wipe

If you are in danger and need to destroy all evidence of using RTCI Chat:

#### From the Calculator Screen

Type **999999** and press **=**. This happens **instantly** with no confirmation prompt. The screen goes blank and shows "0" -- it looks like the calculator just cleared itself.

#### From Inside the Messenger

Go to **Settings** (gear icon) then scroll to **Emergency** and tap **Panic Wipe**. You will be asked to confirm.

#### What Gets Destroyed

- All encryption keys
- All messages and chat history
- All contacts
- All session data
- The app's offline cache and service worker
- All data stored in the browser

**This cannot be undone.** There is no backup, no recovery, no way to get your data back. That is the point -- if your device is seized, there is nothing to find.

**Tip**: Practice the panic wipe once so you know how it works. You can always reinstall the app and start fresh.

---

## For Developers

### Prerequisites

You need Rust and wasm-pack installed on your system.

#### Install Rust

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
rustup default stable
```

Verify your Rust version:

```bash
rustc --version
# Must be >= 1.91 (Rust edition 2024, MSRV 1.91)
```

If your version is too old, update with:

```bash
rustup update stable
```

#### Install wasm-pack

wasm-pack is required to build the WASM module that runs in the browser.

```bash
curl https://rustwasm.github.io/wasm-pack/installer/init.sh -sSf | sh
```

Verify:

```bash
wasm-pack --version
```

#### Install clippy (for linting)

```bash
rustup component add clippy
```

---

### Clone and Build

```bash
git clone https://github.com/rtci-chat/rtci-chat.git
cd rtci-chat

# Check that everything compiles
cargo check --workspace

# Run all tests
cargo test --workspace

# Lint -- must pass with zero warnings
cargo clippy --workspace

# Build the web app (the wasm core, then the static export in web/out; needs the denext CLI,
# see web/README.md)
cd web && denext runtime install && denext task build-wasm && denext task build && cd ..
```

---

### Running Locally

After building the web app, you need to serve it over HTTP. The Service Worker requires either HTTPS or `localhost` to function.

#### Using Docker (Recommended)

```bash
docker compose up -d --build
# Open http://localhost:1411
```

The image builds the relay and the web app (`web/`) from source, so no host-side build step is
needed first. It serves the distribution landing page at `/` and the web app at `/pwa/`. To
stop:

```bash
docker compose down
```

#### Using Denext

```bash
cd web && denext task serve
# Open http://127.0.0.1:8787/pwa/ (RELAY_PORT=... puts a running relay behind it)
```

#### Testing on Other Devices

The Service Worker will not register on non-localhost HTTP connections. To test on a phone or another computer on your network, you have two options:

1. **ngrok** -- exposes your local server over HTTPS:
   ```bash
   ngrok http 1411
   ```
2. **Self-signed certificate** -- set up HTTPS on your local server. The browser will show a warning, but the Service Worker will work.

---

### Project Structure

```
rtci-chat/
├── crates/                        # Rust workspace (18 crates, plus xtask/)
│   ├── rtci-chat-crypto/           # Ed25519, X3DH / PQXDH (ML-KEM-1024), Double Ratchet,
│   │                              #   the RCP-015 ratchet, AEAD, KDF. WASM-compatible.
│   ├── rtci-chat-protocol/         # Wire format, CBOR, envelopes and padding, the RCP-006
│   │                              #   send scheduler. WASM-compatible.
│   ├── rtci-chat-transport/        # TLS (HTTP/2-framed) and WebSocket transports, traffic
│   │                              #   shaping. Native only (uses tokio).
│   ├── rtci-chat-mesh/             # Gossip, store-and-forward, mDNS and UDP discovery.
│   ├── rtci-chat-relay/            # Onion circuits, relay node, directory, federation.
│   ├── rtci-chat-core/             # Client library: bootstrap, sessions, groups, files,
│   │                              #   the RCP-014 device layer.
│   ├── rtci-chat-wasm/             # Browser bindings via wasm-bindgen (the web app's core).
│   ├── rtci-chat-relay-server/     # Axum relay (signaling-only by default).
│   ├── rtci-chat-authority-cli/    # Authority key and relay endorsement CLI.
│   ├── rtci-chat-cli/              # Headless test client.
│   ├── rtci-chat-rtc/              # Async façade over the rtci WebRTC engine (native).
│   ├── rtci-chat-store/            # Encrypted native persistence (SQLCipher).
│   ├── rtci-chat-app/              # Headless native client core (pairing, chat, calls,
│   │                              #   files, devices).
│   ├── rtci-chat-mls/              # Pure-Rust RFC 9420 MLS groups (RCP-012, WASM-compatible).
│   ├── rtci-chat-transfer/         # RCP-010 file transfer, sans-I/O. WASM-compatible.
│   ├── rtci-chat-simnet/           # Test-only in-memory network for rtci-chat-rtc.
│   ├── rtci-chat-clause/           # The #[clause] attribute for spec-clause tests.
│   └── rtci-chat-conformance/      # The spec-clause conformance suite.
├── xtask/                         # cargo xtask clauses / vectors
├── apps/desktop/                  # GPUI desktop client (its own Cargo workspace)
├── web/                           # The web app (Denext, TypeScript), served at /pwa/;
│                                  #   see web/README.md
├── specs/                         # Protocol specifications RCP-001 to RCP-011, RCP-014,
│                                  #   RCP-015, and SPEC-INDEX.md
├── Cargo.toml                     # Workspace configuration
├── rust-toolchain.toml            # Rust toolchain (pinned: 1.92.0)
├── CLAUDE.md                      # AI assistant instructions
├── CONTRIBUTING.md                # Contributor guide
├── THREAT_MODEL.md                # Threat model 1.0
├── TURN-SELF-HOST.md              # Your own TURN server (coturn, the apps' settings)
├── docs/                          # Milestone notes (m0-spike.md, m1-desktop.md), web-port/,
│                                  #   ux/, conformance-audit/ and archive/
├── CHANGELOG.md                   # Version history
├── IMPLEMENTATION_STATUS.md       # Current code vs protocol design target
└── README.md                      # Project overview
```

### Crate Dependency Order

```
rtci-chat-crypto  (no workspace deps, WASM-compatible)
  |
  v
rtci-chat-protocol  (depends on crypto, WASM-compatible)
  |
  v
rtci-chat-transport  (depends on crypto + protocol, native only)
  |
  +---> rtci-chat-mesh  (+ transport)
  +---> rtci-chat-relay (+ transport)
  |
  v
rtci-chat-core  (depends on all above)

rtci-chat-wasm  (depends on crypto + protocol + core, WASM target only)
rtci-chat-relay-server  (relay server binary)
rtci-chat-authority-cli (authority operations)
```

`rtci-chat-crypto` and `rtci-chat-protocol` must remain WASM-compatible. They cannot depend on `tokio` or any system-level libraries.

---

### Running Tests

```bash
# Run all tests across the workspace
cargo test --workspace

# Run tests for a specific crate
cargo test -p rtci-chat-crypto
cargo test -p rtci-chat-protocol
cargo test -p rtci-chat-transport
cargo test -p rtci-chat-mesh
cargo test -p rtci-chat-relay
cargo test -p rtci-chat-core

# Run a specific test by name
cargo test -p rtci-chat-crypto -- test_name_here

# Run tests with output (see println! in tests)
cargo test --workspace -- --nocapture

# Generate a coverage report (requires cargo-tarpaulin)
cargo install cargo-tarpaulin
cargo tarpaulin --workspace --exclude rtci-chat-wasm --out Html --output-dir coverage/
open coverage/tarpaulin-report.html
```

---

### Building for Distribution

RTCI Chat is designed to be distributed through many channels, including ones that are resistant to censorship.

#### 1. Static Web Hosting

Any static file server that can send the app's headers works (the Content-Security-Policy and
cache rules in `web/nginx.example.conf`). No database, no server-side logic; the app connects to
the relay at the origin it was served from.

```bash
cd web && denext runtime install && denext task build-wasm && denext task build && cd ..
# Upload web/out to your web server under /pwa/
```

#### 2. ZIP for USB / Sneakernet Distribution

For offline distribution -- copy the app onto USB drives, SD cards, or share it over local file transfer.

```bash
cd web && denext runtime install && denext task build-wasm && denext task build && cd ..
(cd web/out && zip -r ../../rtci-chat-web.zip .)
# Share rtci-chat-web.zip however you can
```

Recipients host the extracted files (as in 1). The app does not run from `file://`: it needs its
Content-Security-Policy header, and the Service Worker needs HTTPS or `localhost`.

#### 3. IPFS (Censorship-Resistant Hosting)

IPFS distributes content across a decentralized network. No single server can be taken down.

```bash
cd web && denext runtime install && denext task build-wasm && denext task build && cd ..
ipfs add -r web/out
# Returns a CID (content hash) that anyone can use to access the app
```

#### 4. Tor Hidden Service

Host the web app as a Tor `.onion` site for anonymous access.

```bash
# Serve web/out under /pwa/ from the web server your Tor hidden service points at
# Users access it via the .onion address in Tor Browser
```

---

### Key Commands Reference

| Command | Purpose |
|---------|---------|
| `cargo check --workspace` | Verify all crates compile |
| `cargo test --workspace` | Run all workspace tests |
| `cargo clippy --workspace` | Lint (must produce zero warnings) |
| `cargo doc --workspace --no-deps` | Generate API documentation |
| `cargo doc --workspace --no-deps --open` | Generate and open docs in browser |
| `wasm-pack build crates/rtci-chat-wasm` | Build WASM bindings |
| `wasm-pack build crates/rtci-chat-wasm --target web --release` | Build WASM for production |
| `cd web && denext task build-wasm && denext task build` | Build the wasm core and the web app's static export (`web/out`) |
| `cargo test -p rtci-chat-crypto` | Test a specific crate |
| `cargo tarpaulin --workspace --exclude rtci-chat-wasm --out Html` | Coverage report |

---

### Troubleshooting

#### WASM module not loading

- Make sure `wasm-pack` built successfully: check for errors in the `denext task build-wasm` output (in `web/`).
- Verify `web/public/wasm/` (and, after `denext task build`, `web/out/wasm/`) contains `manifest.json` and the hashed `.wasm` and `.js` files.
- Check the browser console (F12) for error messages.

#### Service Worker not registering

- The Service Worker requires **HTTPS** or **localhost**. It will not register on plain HTTP served from a network IP address.
- If testing locally, use `http://localhost:1411`, not `http://192.168.x.x:1411`.
- For testing on other devices, use ngrok or set up HTTPS.

#### Calculator not showing on launch

- The calculator (decoy mode) is shown by default when the WASM module is not available, or when decoy mode is explicitly enabled in Settings.
- If the app goes straight to the messenger, go to Settings and tap "Enable Decoy Mode".

#### Push notifications not working

- Check that the browser has granted notification permissions. Go to your browser's site settings for the RTCI Chat URL.
- Push notifications require an active Service Worker. Make sure it registered successfully (check the browser console).
- Some browsers block notifications by default. The user must explicitly allow them.

#### Rust version too old

```bash
rustup update stable
rustc --version
# Must be >= 1.91
```

#### wasm-pack not found

```bash
curl https://rustwasm.github.io/wasm-pack/installer/init.sh -sSf | sh
# Or install via cargo:
cargo install wasm-pack
```

---

### Security Invariants

If you are contributing code, these rules are non-negotiable. Every pull request is reviewed against them. See [CONTRIBUTING.md](CONTRIBUTING.md) for the full contributor guide.

1. **No identifying information.** No phone numbers, emails, or usernames anywhere in the codebase. Identity is `PeerId = SHA-256(Ed25519_pubkey)`.
2. **Zeroize all key material.** Every struct holding secret keys must derive `Zeroize` and `ZeroizeOnDrop`.
3. **All messages must be padded.** No unpadded message may reach the transport layer.
4. **No compression before encryption.** Prevents CRIME/BREACH-style attacks.
5. **Constant-time crypto only.** Use the `subtle` crate for comparisons. ChaCha20-Poly1305 is the default AEAD.
6. **No C dependencies for crypto.** Pure Rust only. No OpenSSL, no system crypto libraries.

---

### Further Reading

- [README.md](README.md) -- Project overview, architecture diagram, security model
- [CONTRIBUTING.md](CONTRIBUTING.md) -- How to submit pull requests, coding conventions, review process
- [THREAT_MODEL.md](THREAT_MODEL.md) -- Threat model (version 1.0)
- [TURN-SELF-HOST.md](TURN-SELF-HOST.md) -- Your own TURN server: coturn, the apps' settings, relay-only
- [docs/m0-spike.md](docs/m0-spike.md) -- M0 spike findings and go / no-go notes
- [docs/archive/](docs/archive/) -- The earlier strategy, roadmap and threat model (0.2)
- [IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md) -- What the current code actually implements
- [specs/](specs/) -- Protocol specifications (RCP-001 through RCP-011, RCP-014, RCP-015; [SPEC-INDEX.md](specs/SPEC-INDEX.md)), the source of truth for wire formats and behavior
