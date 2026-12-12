# Fuzz targets

cargo-fuzz targets for the decoders that take bytes from a peer, a relay or a user (testing
audit P1.1). This directory is its own Cargo workspace with its own committed `Cargo.lock`
(seeded from the root lock, so the dependencies are the versions the product ships); it needs
a nightly toolchain and [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz).

| Target | Decoders | Spec | Seeds from |
|---|---|---|---|
| `envelope_header` | `codec::decode_header`, `envelope::decode_ratchet_header` (+ round trip) | RCP-001 §3.2, RCP-002 §5.7, RCP-015 §5 | `RCP-015/pq_ratchet.json` |
| `prekey_bundle` | `WirePreKeyBundle`, `WireHandshakeInit` and their conversions | RCP-002 §3, §11.1 | `RCP-002/pq_bundle.json` |
| `device_certificate` | `decode_device_certificate`, `DeviceList::from_cbor` (+ round trips) | RCP-014 §3.2, §3.3 | `RCP-014/device_certificate.json`, `device_list*.json` |
| `device_messages` | the ten RCP-014 message decoders, `StateKind::parse` | RCP-014 §4 to §9 | `RCP-014/link_code_text.json`, `link_exchange.json`, device lists |
| `link_code` | `decode_link_code`, `base45::decode` (+ round trips) | RCP-014 §6.1 | `RCP-014/link_code_text.json` |
| `qr_payload` | `parse_qr_payload_at`, `parse_qr_text_at`, passphrase, LAN discovery, base45 | RCP-003 | RCP-014's contact-code text and link payloads (RCP-003 has no vectors) |
| `channel_binding` | `ChannelBinding::decode` (+ canonical round trip), `PeersAuthorization::parse_header`, `RelayName::parse` | RCP-001 §10.5.1, §10.7 | §10.5.1's shape; `RCP-008/peers_request.json`, `RCP-001/relay_register.json` |
| `relay_text_frames` | `wire::ServerFrame::parse`, `wire::DcFrame::parse`, `call::CallSignal::parse` | RCP-001 §10, RCP-014, RCP-011 | the frames `rtci-chat-app` writes |
| `relay_cells` | `RelayCell::from_bytes`, CREATE extensions, EXTEND and DATA payloads | RCP-004 | a CREATE cell header (no RCP-004 vectors) |
| `federation_frames` | `federation_codec::decode_frame` (+ round trip), `FederationSync`, `FederationHeartbeat`, `BridgeAnnouncement` | RCP-008 §5 | `RCP-008/federation_message_signing.json`, `bridge_announcement_signing.json` |
| `gossip_and_shaping` | `GossipEnvelope`, `RelayDescriptorGossip`, `PeerAnnouncement`, `TrafficProfile` | RCP-005, RCP-006 | RCP-008's relay descriptors (no RCP-005 / RCP-006 vectors) |
| `file_transfer` | `Control::decode`, `Frame::parse` (+ round trips), a `Receiver` fed frame sequences | RCP-010 | `RCP-010/control_messages.json`, `record_stream.json`, `empty_file.json` |

Every target requires that no input panics; the ones marked "+ round trip" also require that
a decoded value re-encodes to bytes that decode to the same encoding.

## Seeds

`seeds/<target>/` holds the seed inputs, written by `seeds.py` from `specs/vectors/` (and, where
a spec has no vectors, from the frames its section shows). After a vector changes:

```sh
python3 fuzz/seeds.py           # rewrite the seeds
python3 fuzz/seeds.py --check   # what CI runs: fails when the committed seeds are stale
```

## Running

```sh
cd fuzz
cargo +nightly fuzz build                                       # every target
cargo +nightly fuzz run link_code corpus/link_code seeds/link_code -- -max_total_time=60
cargo +nightly fuzz run link_code artifacts/link_code/crash-…   # reproduce a crash
```

`corpus/` (what a run grows) and `artifacts/` (crashing inputs) are not committed.

## CI

`.github/workflows/fuzz.yml` builds every target and runs each one: 30 s on a pull request that
touches a decoder crate, the targets or the vectors (path filter), 120 s on such a push to
master, and any time and target set by `workflow_dispatch`. No schedule. The fuzz target
directory and the corpus are cached; the nightly is pinned in the workflow. A crash fails the
job and uploads `fuzz/artifacts/`.
