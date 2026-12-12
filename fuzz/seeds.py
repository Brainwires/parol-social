#!/usr/bin/env python3
"""Write the fuzz seeds (fuzz/seeds/<target>/) from the spec vectors and the specs' wire examples.

    python3 fuzz/seeds.py            # rewrite every seed directory
    python3 fuzz/seeds.py --check    # exit 1 when a committed seed directory is out of date

Each seed is the exact bytes a vector names (hex fields are decoded, text fields are UTF-8),
named by its SHA-1 as libFuzzer names corpus entries. Where `specs/vectors/` has nothing for a
decoder, the seeds are the frames the spec section shows (named below), so the fuzzer starts
from valid shapes instead of from nothing. Seeds are inputs, not expectations: whatever a
decoder makes of them, the fuzz target only requires that it does not panic and that its
round trips hold.
"""

import hashlib
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
VECTORS = ROOT / "specs" / "vectors"
SEEDS = ROOT / "fuzz" / "seeds"


def vector(path):
    return json.loads((VECTORS / path).read_text(encoding="utf-8"))


def get(obj, dotted):
    for part in dotted.split("."):
        obj = obj[int(part)] if isinstance(obj, list) else obj[part]
    return obj


def hexes(path, *fields):
    v = vector(path)
    return [bytes.fromhex(get(v, f)) for f in fields]


def texts(path, *fields):
    v = vector(path)
    return [get(v, f).encode("utf-8") for f in fields]


def cbor_text(s):
    b = s.encode("utf-8")
    assert len(b) < 256
    return (bytes([0x60 + len(b)]) if len(b) < 24 else bytes([0x78, len(b)])) + b


def cbor_array_of_text(items):
    assert len(items) < 24
    return bytes([0x80 + len(items)]) + b"".join(cbor_text(i) for i in items)


def json_frame(obj):
    return json.dumps(obj, separators=(",", ":")).encode("utf-8")


PEER = "34750f98bd59fcfc946da45aaabe933be154a4b5094e1c4abf42866505f3c97e"  # RCP-014 vectors' peer id
DEVICE = "cf6b9bd1a2d1d2e34facbf8d43bee601a65ee664b1f2a2a1a476613a9a76abd5"
FINGERPRINT = "sha-256 " + ":".join(["AB"] * 32)


def seeds():
    pq_bundle = "RCP-002/pq_bundle.json"
    ratchet = "RCP-015/pq_ratchet.json"
    cert = "RCP-014/device_certificate.json"
    lists = [
        ("RCP-014/device_list.json", ["expected.version_1.cbor", "expected.version_2.cbor"]),
        ("RCP-014/device_list_merge.json",
         ["expected.branch_a.cbor", "expected.branch_b.cbor", "expected.merge.cbor"]),
        ("RCP-014/device_list_merge_limit.json", ["expected.unattended_merge_by_a_holder.cbor"]),
        ("RCP-014/device_list_mutual_removal.json", ["expected.confirmed_merge_on_d1.cbor"]),
    ]
    device_lists = [b for path, fields in lists for b in hexes(path, *fields)]
    link_payload = hexes("RCP-014/link_code_text.json", "input.link_payload_cbor") + hexes(
        "RCP-014/link_exchange.json", "expected.qr_cbor"
    )
    link_text = texts(
        "RCP-014/link_code_text.json", "expected.text", "expected.copy_form", "expected.base45"
    )
    federation = "RCP-008/federation_message_signing.json"
    bridge = "RCP-008/bridge_announcement_signing.json"
    control = "RCP-010/control_messages.json"
    stream = vector("RCP-010/record_stream.json")
    transfer_frames = []
    for attempt in stream["expected"]["attempts"]:
        transfer_frames.append(bytes.fromhex(attempt["resume_frame"]))
        transfer_frames.append(bytes.fromhex(attempt["start_frame"]))
        transfer_frames += [
            bytes.fromhex(r["hex"]) for r in attempt["record_frames"] if "hex" in r
        ]
    transfer_frames += hexes("RCP-010/empty_file.json", "expected.record_frame")
    # The receiver reads `len (1 byte) || frame` repeatedly: one attempt's frames in order.
    first = stream["expected"]["attempts"][0]
    sequence = [bytes.fromhex(first["start_frame"])] + [
        bytes.fromhex(r["hex"]) for r in first["record_frames"] if "hex" in r
    ]
    receiver_input = b"".join(bytes([len(f)]) + f for f in sequence if len(f) < 256)

    return {
        # RCP-015 §5 wire ratchet headers (classical and post-quantum). No vector holds a
        # RCP-001 §3.2 cleartext header.
        "envelope_header": hexes(
            ratchet, "expected.wire_header_classical", "expected.wire_header_pq_epoch1_plain"
        ),
        "prekey_bundle": hexes(
            pq_bundle,
            "expected.classical_bundle_cbor",
            "expected.pq_bundle_cbor",
            "expected.pq_handshake_init_cbor",
        ),
        "device_certificate": hexes(cert, "expected.device_1.cbor", "expected.device_2.cbor")
        + device_lists,
        "device_messages": link_payload + device_lists + hexes(cert, "expected.device_1.cbor"),
        "link_code": link_text,
        # RCP-003 has no vectors; the base45 contact-code text RCP-014's vector gives for the
        # same payload is the nearest valid shape.
        "qr_payload": texts(
            "RCP-014/link_code_text.json", "expected.contact_code_text_would_be"
        )
        + link_payload,
        # RCP-001 §10.5.1: {v: 1, local: [...], remote: [...]} as CBOR; §10.7 the
        # authorization header and relay names from the RCP-008 / RCP-001 vectors.
        "channel_binding": [
            b"\xa3" + cbor_text("v") + b"\x01"
            + cbor_text("local") + cbor_array_of_text([FINGERPRINT])
            + cbor_text("remote") + cbor_array_of_text([FINGERPRINT]),
        ]
        + texts(
            "RCP-008/peers_request.json",
            "expected.presence.authorization",
            "expected.lookup.authorization",
        )
        + texts("RCP-001/relay_register.json", "expected.relay_name", "input.relay_url"),
        # RCP-001 §10 relay text frames, RCP-014 data-channel frames and RCP-011 call signals,
        # in the shapes crates/rtci-chat-app/src/wire.rs and call.rs write and read.
        "relay_text_frames": [
            json_frame({"type": "challenge", "nonce": "5a" * 32}),
            json_frame({"type": "registered", "peer_id": PEER}),
            json_frame({"type": "presence", "peer_id": PEER, "online": True, "devices": [DEVICE]}),
            json_frame({"type": "rtc_offer", "from": PEER, "from_device": DEVICE, "payload": "v=0"}),
            json_frame({"type": "rtc_ice", "from": PEER, "payload": "candidate:1 1 udp 1 1.2.3.4 9 typ host"}),
            json_frame({"type": "error", "code": "peer_offline", "message": "", "peer_id": PEER, "device_id": DEVICE}),
            json_frame({"type": "pong"}),
            json_frame({"type": "identity", "peer_id": PEER}),
            json_frame({"type": "device_list", "list": device_lists[0].hex()}),
            json_frame({"type": "link", "payload": link_payload[0].hex()}),
            json_frame({"action": "offer", "callId": "c1", "withVideo": True, "sdp": "v=0"}),
            json_frame({"action": "ice", "callId": "c1", "candidate": "candidate:1"}),
            json_frame({"action": "answeredElsewhere", "callId": "c1", "deviceId": DEVICE}),
        ],
        # RCP-004 §3: circuit id (4) || type (1) || payload length (2) || payload; a CREATE
        # (type 1) with an empty payload. No vectors exist for RCP-004.
        "relay_cells": [bytes([0, 0, 0, 1, 1, 0, 0])],
        # RCP-008 §5: the framed sync and heartbeat, and the CBOR inside them.
        "federation_frames": hexes(
            federation, "sync.frame", "heartbeat.frame", "sync.cbor", "heartbeat.cbor"
        )
        + hexes(bridge, "announcement.cbor"),
        # RCP-008's relay descriptor is the nearest valid shape RCP-005 gossip carries; no
        # RCP-005 or RCP-006 vectors exist.
        "gossip_and_shaping": hexes(federation, "descriptor.cbor")
        + hexes(bridge, "descriptor.cbor"),
        "file_transfer": hexes(
            control,
            "expected.offer",
            "expected.accept",
            "expected.decline",
            "expected.cancel",
            "expected.complete",
        )
        + transfer_frames
        + [receiver_input],
    }


def main():
    check = "--check" in sys.argv[1:]
    stale = []
    for target, inputs in seeds().items():
        want = {hashlib.sha1(b).hexdigest(): b for b in inputs}
        directory = SEEDS / target
        have = (
            {p.name: p.read_bytes() for p in directory.iterdir() if p.is_file()}
            if directory.is_dir()
            else {}
        )
        if have == want:
            continue
        if check:
            stale.append(target)
            continue
        directory.mkdir(parents=True, exist_ok=True)
        for name in set(have) - set(want):
            (directory / name).unlink()
        for name, data in want.items():
            (directory / name).write_bytes(data)
        print(f"{target}: {len(want)} seeds")
    if stale:
        print("out of date (run python3 fuzz/seeds.py):", ", ".join(stale), file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
