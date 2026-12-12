# RCP-006: RTCI Chat Traffic Shaping Protocol

### Status: CANDIDATE
### Version: 0.3
### Date: 2026-11-20

---

## Changelog

**v0.3 (2026-11-20) — Signaling-only relay profile**

- Added §4.7 "Cover Traffic and Signaling-Only Relays": decoys never go to a signaling-only relay (RCP-001 §10.5), which refuses them, and clients default cover traffic off there. New clauses **RCP-006-MUST-045**, **RCP-006-SHOULD-015**.

**v0.2 (2026-04-17) — Harmonization pass**

- Status bumped from DRAFT to CANDIDATE.
- Added clause IDs to every RFC 2119 statement (`RCP-006-MUST-NNN`, `-SHOULD-NNN`, `-MAY-NNN`).
- Explicitly declared that §3 bandwidth modes govern RCP-004 circuit padding rate (see RCP-004 §5.9 and the added cross-reference below).
- Completed cross-reference table.

**v0.1 (2026-04-10)** — Initial draft.

---

## Implementation Note

Implemented by the send scheduler in `rtci-chat-protocol` (bandwidth modes, send slots, jitter), which the native client applies to what it sends on direct data channels (the user's bandwidth mode; no cover traffic there); constant-rate padding and cover traffic for library circuits (`rtci_chat_relay::shaped`); the HTTP/2-framed TLS transport (`rtci_chat_transport::tls_stream`) and TLS camouflage profiles, which follow a fingerprint as far as rustls allows (no full browser ClientHello mimicry). Not used by the default clients' relay socket, which is a WebSocket over HTTP/1.1 with no cover traffic; the web app applies no shaping.

## 1. Overview

The RTCI Chat Traffic Shaping Protocol (PTSP) is a behavioral specification, not a wire protocol. It defines how RTCI Chat nodes MUST shape their network traffic so that, to any observer performing deep packet inspection (DPI) or statistical traffic analysis, the traffic is indistinguishable from a user browsing a CDN-hosted website over HTTP/2 using a mainstream browser.

PTSP operates at three layers: (a) TLS fingerprint mimicry to defeat ClientHello-based fingerprinting, (b) connection behavior patterns that match normal HTTPS usage, and (c) traffic timing and volume shaping that prevents statistical classification.

This specification does not define new message types or wire formats. It constrains the behavior of the existing protocols (RCP-004, RCP-005) and the underlying TLS transport.

## 2. Terminology

- **Cover Traffic**: Padding or dummy data sent to maintain constant traffic rate when no real data is pending.
- **Dummy Message**: A complete gossip or circuit message that is cryptographically valid but carries no application-meaningful payload. Indistinguishable from real messages to any party except the final recipient.
- **Bandwidth Mode**: A configuration parameter controlling the intensity of cover traffic.
- **TLS Fingerprint**: The set of parameters in a TLS ClientHello message (cipher suites, extensions, supported groups, etc.) that uniquely identifies a TLS implementation.
- **Traffic Shape**: The statistical distribution of packet sizes, inter-packet timing, and burst patterns observable on a connection.
- **Jitter**: Random variation added to message send times.
- **DPI (Deep Packet Inspection)**: Network inspection technology that examines packet contents and metadata beyond basic header fields.

## 3. Bandwidth Modes

PTSP defines three bandwidth modes. A node MUST support all three **RCP-006-MUST-001** and MUST allow the user to select a mode. **RCP-006-MUST-002** The default MUST be NORMAL. **RCP-006-MUST-003**

| Mode   | Padding Interval | Dummy Traffic % | Max Bandwidth | Use Case                        |
|--------|-------------------|-----------------|---------------|---------------------------------|
| LOW    | 2000ms            | 5%              | ~2 KB/s idle  | Metered/mobile connections      |
| NORMAL | 500ms             | 20%             | ~8 KB/s idle  | Standard desktop/broadband      |
| HIGH   | 100ms             | 40%             | ~40 KB/s idle | Maximum anonymity, high threat  |

The padding interval is the maximum time between consecutive sends (real or padding) on any connection. Dummy traffic percentage is the fraction of total sent messages that are decoy.

These modes govern the RCP-004 circuit padding rate (see RCP-004 §5.9). PMFTP (RCP-007) defines an additional MediaCall mode (§8 of RCP-007) for active media calls.

## 4. Behavioral Rules

### 4.1 Constant-Rate Padding

```
    Time --->

    Real traffic:     [D]   [D][D]                [D]        [D]
    Padding fill:  [P]   [P]      [P][P][P][P][P]    [P][P]     [P]
    Wire (merged):  P  D  P  D  D  P  P  P  P  P  D  P  P  D  P
                    |--|--|--|--|--|--|--|--|--|--|--|--|--|--|--|--|
                    ^     ^                          ^
                    Interval                         Interval

    Legend: D = real Data, P = Padding
    The interval between any two consecutive sends MUST NOT exceed
    the configured padding interval.
```

1. When a connection is idle (no real data to send), the node MUST send a PADDING cell (for circuit connections, RCP-004 §3.9) or a dummy gossip message (for gossip connections) at the configured padding interval. **RCP-006-MUST-004**
2. When real data is available, it replaces padding -- the node MUST NOT send both a real message and a padding message at the same tick. Real data takes priority. **RCP-006-MUST-005**
3. The padding interval MUST NOT be perfectly regular. Each interval MUST have jitter applied (see §4.4). **RCP-006-MUST-006**

### 4.2 Burst Smoothing

1. When the application layer produces a burst of N messages in quick succession, the transport layer MUST NOT send them all immediately. **RCP-006-MUST-007**
2. Instead, messages MUST be queued and drained at the current padding rate, with real messages replacing padding slots. **RCP-006-MUST-008**
3. If the queue depth exceeds 32 messages, the node MAY temporarily double the send rate for at most 5 seconds, then return to the base rate. **RCP-006-MAY-001** This mimics a web page load burst followed by idle.
4. The queue MUST be served in FIFO order. **RCP-006-MUST-009** Priority messages (DESTROY cells, key exchange messages) MAY jump the queue. **RCP-006-MAY-002**

### 4.3 Dummy Traffic Generation

1. At every send opportunity, the node MUST decide whether to send a real message, a padding cell, or a dummy message. **RCP-006-MUST-010**
2. The dummy traffic percentage (5/20/40% per mode) is applied as follows: of all non-real sends, the specified percentage MUST be dummy messages rather than simple padding cells. **RCP-006-MUST-011**
3. A dummy message is a fully-formed gossip message (type USER_MESSAGE) or circuit DATA cell with random encrypted payload. It MUST be routed through a real circuit **RCP-006-MUST-012** and MUST be indistinguishable from genuine traffic to all relays. **RCP-006-MUST-013**
4. The final recipient of a dummy message (the exit relay or the destination node) identifies it as dummy by a reserved flag in the decrypted inner payload (first byte 0x00 = dummy, 0x01 = real). This byte MUST be inside the innermost encryption layer **RCP-006-MUST-014** and MUST NOT be visible to intermediate relays. **RCP-006-MUST-015**
5. Dummy messages MUST have valid AEAD tags **RCP-006-MUST-016** and MUST be processed through the same encryption pipeline as real messages. **RCP-006-MUST-017**

### 4.4 Timing Jitter

1. All message sends MUST have random jitter added to the base interval. **RCP-006-MUST-018**
2. The jitter MUST be drawn from a uniform distribution over [0, J_max], where J_max depends on bandwidth mode: **RCP-006-MUST-019**
   - LOW: J_max = 500ms
   - NORMAL: J_max = 100ms
   - HIGH: J_max = 30ms
3. The jitter MUST be generated from a cryptographically secure random source. **RCP-006-MUST-020**
4. Jitter MUST be applied independently to each send event. Implementations MUST NOT use a predictable jitter pattern. **RCP-006-MUST-021**

### 4.5 Connection Behavior

1. **Long-lived connections**: Nodes MUST establish TLS connections and maintain them for extended periods. **RCP-006-MUST-022** The minimum connection lifetime before voluntary teardown MUST be 10 minutes. **RCP-006-MUST-023** The RECOMMENDED lifetime is 1-4 hours, randomized. **RCP-006-SHOULD-001**
2. **No rapid reconnect**: After disconnecting from a peer, a node MUST wait at least 30 seconds before reconnecting. **RCP-006-MUST-024** This prevents the connect/disconnect pattern characteristic of non-browser traffic.
3. **Connection count**: A node SHOULD maintain 2-8 simultaneous connections. **RCP-006-SHOULD-002** This mimics a browser with connections to a CDN and a few origins.
4. **Connection reuse**: Nodes MUST multiplex circuits and gossip streams over a single TLS connection to a given peer (like HTTP/2 streams over one connection). **RCP-006-MUST-025**
5. **Graceful shutdown**: Connections MUST be closed with a proper TLS close_notify. Abrupt RST-based termination MUST be avoided unless the peer is unresponsive. **RCP-006-MUST-026**
6. **Keepalive**: If the TLS library supports it, TCP keepalive MUST be enabled with a 30-second interval, matching typical browser behavior. **RCP-006-MUST-027**

### 4.6 Session Traffic Patterns

1. To mimic HTTPS browsing, nodes SHOULD shape their traffic into "request-response" cadences: **RCP-006-SHOULD-003**
   a. A burst of 2-8 cells (simulating an HTTP/2 request + server push) followed by a quiet period.
   b. Quiet periods of 1-10 seconds (simulating reading time).
   c. Occasional large bursts of 20-50 cells (simulating a page load).
2. This shaping is RECOMMENDED but not REQUIRED. It is most effective when the node is under active DPI surveillance. Implementations MAY provide a "stealth mode" that enables full traffic pattern mimicry at the cost of increased latency. **RCP-006-MAY-003**
3. The traffic pattern profile SHOULD be configurable and updatable without a software release, loaded from a "traffic profile" configuration file. **RCP-006-SHOULD-004**

### 4.7 Cover Traffic and Signaling-Only Relays

Dummy messages travel as relay `message` frames or onion cells. A relay in the signaling-only profile (RCP-001 §10.5) MUST refuse both (`code:"signaling_only"` for the frame, socket close for a cell), so cover traffic cannot be relayed through it. **RCP-006-MUST-045** On such a relay a client SHOULD keep cover traffic off by default and SHOULD NOT send decoys to it; decoys have no meaning on a direct peer-to-peer path, where the contact already sees the client's address. **RCP-006-SHOULD-015** Relay-profile deployments keep §4.3 unchanged.

## 5. TLS Fingerprint Requirements

### 5.1 ClientHello Mimicry

1. The TLS ClientHello message MUST match the fingerprint of a recent version of a mainstream browser. **RCP-006-MUST-028** The RECOMMENDED target is the latest stable release of Chrome or Firefox at the time of the implementation's release. **RCP-006-SHOULD-005**
2. Specifically, the following ClientHello fields MUST match the target browser: **RCP-006-MUST-029**
   a. **Cipher suites**: Same list, same order.
   b. **Extensions**: Same set, same order. This includes SNI, ALPN, supported_versions, key_share, signature_algorithms, ec_point_formats, and all others.
   c. **Supported groups**: Same list, same order.
   d. **ALPN**: MUST advertise "h2" and "http/1.1" in that order.
   e. **SNI**: MUST be set to a plausible hostname (see §5.2).
   f. **Key share**: MUST include X25519 (and optionally Kyber768/ML-KEM for Chrome mimicry).
3. Implementations MUST use a TLS library that supports fine-grained ClientHello customization. **RCP-006-MUST-030** The RECOMMENDED library is rustls with a custom ClientHello builder or utls-equivalent functionality. **RCP-006-SHOULD-006**
4. TLS fingerprints MUST be updatable without a full software release. **RCP-006-MUST-031** Implementations SHOULD load fingerprint profiles from a configuration file, which has the format specified in §5.4. **RCP-006-SHOULD-007**

### 5.2 SNI and Domain Fronting

1. The SNI field MUST contain a plausible domain name. **RCP-006-MUST-032** Implementations SHOULD select from a configurable list of domains that resolve to CDN IP addresses (e.g., domains hosted on Cloudflare, Fastly, or AWS CloudFront). **RCP-006-SHOULD-008**
2. The actual RTCI Chat relay MAY be reached via domain fronting, where the SNI and Host header differ. However, domain fronting availability varies and is not guaranteed. **RCP-006-MAY-004**
3. If domain fronting is unavailable, the relay MUST serve a plausible HTTPS response (a static web page, a 200 OK with generic content) to non-RTCI Chat clients connecting to it. **RCP-006-MUST-033** This prevents relay identification by probing.
4. Relay nodes MUST listen on port 443. **RCP-006-MUST-034** Listening on non-standard ports is NOT RECOMMENDED as it enables trivial identification. **RCP-006-SHOULD-009**

### 5.3 Application Layer Protocol Behavior

1. After TLS handshake, the connection MUST negotiate HTTP/2 via ALPN. **RCP-006-MUST-035**
2. The initial exchange MUST include valid HTTP/2 connection preface and SETTINGS frames. **RCP-006-MUST-036**
3. RTCI Chat cells MUST be transported as HTTP/2 DATA frames on a dedicated stream. **RCP-006-MUST-037** This ensures DPI systems see valid HTTP/2 framing.
4. Implementations MUST handle incoming HTTP/2 requests from probes by responding with a valid HTTP response (status 200, content-type text/html, a generic page body). **RCP-006-MUST-038**

### 5.4 Fingerprint Profile File Format

Fingerprint profiles are loaded as CBOR-encoded files with the following structure:

```
FingerprintProfile = CBOR Map:
  {
    "name"             : tstr,       -- e.g., "chrome-124", "firefox-125"
    "tls_version"      : tstr,       -- e.g., "1.3"
    "cipher_suites"    : [uint16],   -- Ordered IANA cipher suite codes
    "extensions"       : [uint16],   -- Ordered IANA extension codes
    "supported_groups" : [uint16],   -- Ordered IANA named group codes
    "signature_algos"  : [uint16],   -- Ordered IANA signature scheme codes
    "alpn"             : [tstr],     -- Ordered ALPN protocols ("h2", "http/1.1")
    "key_shares"       : [uint16],   -- Ordered IANA named group codes offering a share
    "grease"           : bool,       -- Whether to emit GREASE extensions (Chrome)
    "sni_hosts"        : [tstr]      -- Pool of plausible SNI hostnames
  }
```

Implementations SHOULD maintain at least 3 profiles at any time and SHOULD select a profile at connection initiation proportional to real-world browser market share. **RCP-006-SHOULD-010**

## 6. Security Considerations

1. **TLS fingerprint staleness**: Browser TLS fingerprints evolve with each release. An outdated fingerprint becomes a distinguishing signal. Implementations MUST update their fingerprint profiles at least every 6 months. **RCP-006-MUST-039** Automatic fingerprint update via gossip-distributed profile bundles is RECOMMENDED. **RCP-006-SHOULD-011**
2. **Traffic analysis by volume**: Even with constant-rate padding, the total bandwidth consumption of a node may differ from genuine browser traffic. LOW mode minimizes this discrepancy for casual observers but provides less protection. HIGH mode provides maximum cover at the cost of bandwidth.
3. **Active probing**: An adversary may connect to a suspected relay and attempt protocol-specific probes. Relay nodes MUST respond to non-RTCI Chat connections with a plausible web server response (§5.2). **RCP-006-MUST-040** The relay MUST NOT reveal RTCI Chat protocol behavior until the client provides a valid circuit CREATE cell. **RCP-006-MUST-041**
4. **Timing side channels**: Even with jitter, sufficiently precise timing measurement may distinguish RTCI Chat traffic from genuine browsing. The jitter distribution (uniform) is simple; implementations in high-threat environments MAY use empirically-derived distributions matching real browser inter-packet times. **RCP-006-MAY-005**
5. **Dummy message overhead**: Dummy messages consume bandwidth and relay resources. A compromised relay could detect dummy messages if it is the exit node (by seeing the dummy flag). This reveals that the circuit originator is running RTCI Chat but does not reveal message content or identity. The exit relay already knows it is part of a RTCI Chat circuit, so this is not considered additional information leakage.
6. **Resource exhaustion**: HIGH mode consumes approximately 40 KB/s of idle bandwidth. On metered connections, this could be costly. Implementations MUST clearly warn users about bandwidth consumption in each mode **RCP-006-MUST-042** and MUST default to NORMAL. **RCP-006-MUST-043**

## 7. Privacy Considerations

1. **Observer's view**: To a passive network observer (ISP, firewall, national gateway), a RTCI Chat node's traffic MUST appear as a user maintaining a few long-lived HTTPS/2 connections to CDN-hosted websites, with typical browsing traffic patterns. **RCP-006-MUST-044** The observer sees: TLS 1.3 with a standard browser fingerprint, HTTP/2 framing, steady low-bandwidth traffic with occasional bursts, and standard port 443.
2. **What the observer cannot determine**: (a) That the traffic is RTCI Chat rather than web browsing, (b) the identity of the communicating parties, (c) the content of any messages, (d) which traffic is real and which is padding/dummy.
3. **What the observer can determine**: (a) The IP addresses of the communicating nodes (mitigated by relay circuits, RCP-004), (b) the total volume of traffic over long periods (mitigated by bandwidth mode selection), (c) connection duration and timing of establishment/teardown.
4. **Correlation attacks**: A sophisticated adversary controlling both the network and one or more relays may attempt to correlate traffic entering and exiting the network. Constant-rate padding and dummy traffic increase the difficulty but do not make correlation impossible. This is an inherent limitation documented for transparency.
5. **Fingerprint diversity**: If all RTCI Chat nodes use the same browser fingerprint, an adversary could block that fingerprint. Implementations SHOULD support multiple fingerprint profiles (Chrome, Firefox, Edge) **RCP-006-SHOULD-012** and SHOULD distribute them across the node population so that no single fingerprint accounts for more than 50% of RTCI Chat traffic. **RCP-006-SHOULD-013**
6. **Local network privacy**: Older protocol text specifies mDNS advertisements (RCP-005 §5.9), which would reveal RTCI Chat node presence to local observers. Current code uses obfuscated UDP broadcast discovery instead, but local discovery is still observable network behavior. In high-threat environments, nodes SHOULD disable local discovery and rely on manual peer configuration or pre-shared peer lists. **RCP-006-SHOULD-014**

## 8. Cross-Protocol References

| Spec | Relationship |
|------|-------------|
| RCP-001 (Wire Protocol) | PTSP constrains the timing of RCP-001 envelope transmission. |
| RCP-004 (Relay Circuit) | Circuit PADDING cells are the mechanism by which PTSP constant-rate padding is achieved on circuit connections. Circuit padding rate MUST follow the active PTSP mode (§3). See RCP-004 §5.9. |
| RCP-005 (Gossip Mesh) | Gossip message forwarding timing MUST comply with PTSP jitter and burst smoothing rules. Dummy gossip messages provide the PTSP dummy traffic quota on gossip connections. |
| RCP-007 (Media & File) | MediaCall mode (§8 of RCP-007) extends PTSP with a fourth bandwidth mode for active media calls. |
