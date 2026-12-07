#!/usr/bin/env python3
"""Generate the PNP-008 v0.14 federation known answers (§3, §4.1.1, §4.1.2, §4.3.1, §5.5,
§6.6, §8.3).

Writes specs/vectors/PNP-008/federation_message_signing.json,
specs/vectors/PNP-008/bridge_announcement_signing.json,
specs/vectors/PNP-008/directory_and_bundle_signing.json and
specs/vectors/PNP-008/federation_link_framing.json. Everything here is computed
independently of the Rust code: a small deterministic-CBOR encoder (RFC 8949
§4.2.1), hashlib's SHA-256 and the Ed25519 of RFC 8032 §6, checked against
RFC 8032 §7.1 TEST 1 before use. Nothing is transcribed by hand.

Usage, from the repository root:

    python3 -I scripts/gen-pnp008-federation-vectors.py
"""

import hashlib
import json
import os
import struct

# -- Ed25519 (RFC 8032 §6, reference arithmetic) ------------------------------

P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, P - 2, P) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)


def _add(a, b):
    x1, y1, z1, t1 = a
    x2, y2, z2, t2 = b
    A = (y1 - x1) * (y2 - x2) % P
    B = (y1 + x1) * (y2 + x2) % P
    C = t1 * 2 * D * t2 % P
    Dd = z1 * 2 * z2 % P
    E, F, G, H = B - A, Dd - C, Dd + C, B + A
    return (E * F % P, G * H % P, F * G % P, E * H % P)


def _mul(s, pt):
    q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            q = _add(q, pt)
        pt = _add(pt, pt)
        s >>= 1
    return q


def _recover_x(y, sign):
    x2 = (y * y - 1) * pow(D * y * y + 1, P - 2, P)
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P != 0:
        x = x * SQRT_M1 % P
    if x & 1 != sign:
        x = P - x
    return x


_GY = 4 * pow(5, P - 2, P) % P
_GX = _recover_x(_GY, 0)
G = (_GX, _GY, 1, _GX * _GY % P)


def _compress(pt):
    zinv = pow(pt[2], P - 2, P)
    x, y = pt[0] * zinv % P, pt[1] * zinv % P
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


def _sha512_int(*parts):
    return int.from_bytes(hashlib.sha512(b"".join(parts)).digest(), "little")


def _expand(secret):
    h = hashlib.sha512(secret).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, h[32:]


def ed25519_public(secret):
    a, _ = _expand(secret)
    return _compress(_mul(a, G))


def ed25519_sign(secret, msg):
    a, prefix = _expand(secret)
    A = _compress(_mul(a, G))
    r = _sha512_int(prefix, msg) % L
    R = _compress(_mul(r, G))
    h = _sha512_int(R, A, msg) % L
    s = (r + h * a) % L
    return R + int.to_bytes(s, 32, "little")


def _self_check():
    # RFC 8032 §7.1 TEST 1 (empty message).
    sk = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    pk = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    sig = (
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555"
        "fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    )
    assert ed25519_public(sk).hex() == pk, "Ed25519 public key self-check"
    assert ed25519_sign(sk, b"").hex() == sig, "Ed25519 signature self-check"


# -- Deterministic CBOR (RFC 8949 §4.2.1) -------------------------------------


class Map:
    """A CBOR map; entries are sorted by encoded key when written."""

    def __init__(self, entries):
        self.entries = list(entries)


def _head(major, n):
    if n < 24:
        return bytes([major << 5 | n])
    if n < 2**8:
        return bytes([major << 5 | 24, n])
    if n < 2**16:
        return bytes([major << 5 | 25]) + struct.pack(">H", n)
    if n < 2**32:
        return bytes([major << 5 | 26]) + struct.pack(">I", n)
    return bytes([major << 5 | 27]) + struct.pack(">Q", n)


def cbor(v):
    if v is None:
        return b"\xf6"
    if isinstance(v, bool):
        return b"\xf5" if v else b"\xf4"
    if isinstance(v, int):
        assert v >= 0
        return _head(0, v)
    if isinstance(v, (bytes, bytearray)):
        return _head(2, len(v)) + bytes(v)
    if isinstance(v, str):
        b = v.encode("utf-8")
        return _head(3, len(b)) + b
    if isinstance(v, list):
        return _head(4, len(v)) + b"".join(cbor(x) for x in v)
    if isinstance(v, Map):
        enc = sorted((cbor(k), cbor(x)) for k, x in v.entries)
        keys = [k for k, _ in enc]
        assert len(set(keys)) == len(keys), "duplicate map key"
        return _head(5, len(enc)) + b"".join(k + x for k, x in enc)
    raise TypeError(type(v))


# -- PNP-008 constructions ----------------------------------------------------

SYNC_LABEL = b"PNP-008-federation-sync-v1"
HEARTBEAT_LABEL = b"PNP-008-federation-heartbeat-v1"
DIGEST_LABEL = b"PNP-008-descriptor-digest-v1"
DESCRIPTOR_LABEL = b"PNP-008-relay-descriptor-v1"
BRIDGE_DESCRIPTOR_LABEL = b"PNP-008-bridge-descriptor-v1"
BRIDGE_ANNOUNCEMENT_LABEL = b"PNP-008-bridge-announcement-v1"
ENDORSEMENT_LABEL = b"PNP-008-endorsement-v1"
SIGNED_DIRECTORY_LABEL = b"PNP-008-signed-directory-v1"
BOOTSTRAP_BUNDLE_LABEL = b"PNP-008-bootstrap-bundle-v1"
ALG_ED25519 = 0x01  # PNP-002 §12
TYPE_SYNC = 0x06
TYPE_HEARTBEAT = 0x07


def without_signature(m):
    return Map((k, v) for k, v in m.entries if k != "signature")


def signing_input(label, m):
    return label + cbor(without_signature(m))


def frame(type_code, body):
    payload = bytes([type_code]) + body
    return struct.pack(">I", len(payload)) + payload


def main():
    _self_check()
    assert (len(SYNC_LABEL), len(HEARTBEAT_LABEL), len(DIGEST_LABEL)) == (26, 31, 28)
    assert (len(DESCRIPTOR_LABEL), len(BRIDGE_DESCRIPTOR_LABEL), len(BRIDGE_ANNOUNCEMENT_LABEL)) == (
        27,
        28,
        30,
    )
    assert (len(ENDORSEMENT_LABEL), len(SIGNED_DIRECTORY_LABEL), len(BOOTSTRAP_BUNDLE_LABEL)) == (
        22,
        27,
        27,
    )

    seed = bytes(range(32))
    relay_pub = ed25519_public(seed)
    authority_seed = bytes(range(32, 64))
    authority_pub = ed25519_public(authority_seed)

    # A relay descriptor (PNP-008 §3), signed by the relay over label || its
    # map without "signature" (MUST-001).
    descriptor_fields = [
        ("peer_id", hashlib.sha256(relay_pub).digest()),
        ("alg", ALG_ED25519),
        ("identity_key", relay_pub),
        ("x25519_key", b"\x33" * 32),
        ("addr", Map([("V4", [[198, 51, 100, 7], 443])])),
        ("bandwidth_class", 2),
        ("uptime_secs", 86400),
        ("timestamp", 1_800_000_000),
        ("bandwidth_estimate", 1_000_000),
        ("next_pubkey", None),
    ]
    descriptor_in = signing_input(DESCRIPTOR_LABEL, Map(descriptor_fields))
    descriptor_sig = ed25519_sign(seed, descriptor_in)
    descriptor = Map(descriptor_fields + [("signature", descriptor_sig)])
    descriptor_cbor = cbor(descriptor)
    digest = hashlib.sha256(DIGEST_LABEL + descriptor_cbor).digest()
    # An authority's endorsement: Ed25519 over the label and the map of the endorsement's
    # alg and key beside the whole descriptor's CBOR (MUST-002, MUST-113).
    endorsement_in = ENDORSEMENT_LABEL + cbor(
        Map([("alg", ALG_ED25519), ("authority_pubkey", authority_pub), ("descriptor", descriptor_cbor)])
    )
    endorsement_sig = ed25519_sign(authority_seed, endorsement_in)
    endorsement = Map(
        [("alg", ALG_ED25519), ("authority_pubkey", authority_pub), ("signature", endorsement_sig)]
    )
    response_entry = Map([("descriptor", descriptor_cbor), ("endorsements", [endorsement])])

    sync_fields = [
        ("sync_id", b"\x11" * 16),
        ("since_timestamp", 1_799_913_600),
        ("iblt", b"\x22" * 16),
        ("scope", "DescriptorsOnly"),
        ("requested_digests", [b"\x01" * 32, digest]),
        ("response_descriptors", [response_entry]),
        ("timestamp", 1_800_000_100),
        ("alg", ALG_ED25519),
    ]
    sync_in = signing_input(SYNC_LABEL, Map(sync_fields))
    sync_sig = ed25519_sign(seed, sync_in)
    sync_cbor = cbor(Map(sync_fields + [("signature", sync_sig)]))

    hb_fields = [
        ("counter", 42),
        ("load_hint", Map([("circuits", 10), ("bandwidth_bps", 1_000_000)])),
        ("flags", 2),
        ("timestamp", 1_800_000_000),
        ("alg", ALG_ED25519),
    ]
    hb_in = signing_input(HEARTBEAT_LABEL, Map(hb_fields))
    hb_sig = ed25519_sign(seed, hb_in)
    hb_cbor = cbor(Map(hb_fields + [("signature", hb_sig)]))

    signing = {
        "clauses": [
            "PNP-008-MUST-001",
            "PNP-008-MUST-002",
            "PNP-008-MUST-007",
            "PNP-008-MUST-078",
            "PNP-008-MUST-106",
            "PNP-008-MUST-107",
            "PNP-008-MUST-108",
            "PNP-008-MUST-113",
        ],
        "description": (
            "PNP-008 v0.14 known answers, generated by scripts/gen-pnp008-federation-vectors.py. "
            "Every signed map carries `alg` 1 (Ed25519, PNP-002 section 12) under its signature "
            "(MUST-113). A relay descriptor signed by the relay key with seed `relay_seed` over label || "
            "deterministic CBOR of its map without `signature` (section 3, MUST-001), its "
            "deterministic CBOR and digest SHA-256(label || cbor) (section 4.1.1, MUST-106), and "
            "the endorsement of the authority key with seed `authority_seed`: Ed25519 over "
            "`endorsement_signing_input` = label || deterministic CBOR of {alg, authority_pubkey, "
            "descriptor: that CBOR} (MUST-002). A FederationSync and a FederationHeartbeat signed by the Ed25519 key with "
            "seed `relay_seed`: `signing_input` is label || deterministic CBOR of the map without "
            "`signature` (section 4.1.2, MUST-007, MUST-107), `cbor` the whole message's "
            "deterministic CBOR and `frame` len_be32 || type || cbor (MUST-078). The sync requests "
            "the descriptor's digest and returns the descriptor with its endorsement as one "
            "response-descriptor (MUST-108)."
        ),
        "relay_seed": seed.hex(),
        "relay_public_key": relay_pub.hex(),
        "authority_seed": authority_seed.hex(),
        "authority_public_key": authority_pub.hex(),
        "descriptor": {
            "fields": {
                "peer_id": hashlib.sha256(relay_pub).hexdigest(),
                "alg": ALG_ED25519,
                "identity_key": relay_pub.hex(),
                "x25519_key": ("33" * 32),
                "addr": "198.51.100.7:443",
                "bandwidth_class": 2,
                "uptime_secs": 86400,
                "timestamp": 1_800_000_000,
                "bandwidth_estimate": 1_000_000,
                "next_pubkey": None,
            },
            "label": DESCRIPTOR_LABEL.decode(),
            "signing_input": descriptor_in.hex(),
            "signature": descriptor_sig.hex(),
            "digest_label": DIGEST_LABEL.decode(),
            "cbor": descriptor_cbor.hex(),
            "digest": digest.hex(),
            "endorsement_label": ENDORSEMENT_LABEL.decode(),
            "endorsement_alg": ALG_ED25519,
            "endorsement_signing_input": endorsement_in.hex(),
            "endorsement_signature": endorsement_sig.hex(),
        },
        "sync": {
            "fields": {
                "sync_id": ("11" * 16),
                "since_timestamp": 1_799_913_600,
                "iblt": ("22" * 16),
                "scope": "DescriptorsOnly",
                "requested_digests": [("01" * 32), digest.hex()],
                "response_descriptors": [
                    {
                        "descriptor": descriptor_cbor.hex(),
                        "endorsements": [
                            {
                                "alg": ALG_ED25519,
                                "authority_pubkey": authority_pub.hex(),
                                "signature": endorsement_sig.hex(),
                            }
                        ],
                    }
                ],
                "timestamp": 1_800_000_100,
                "alg": ALG_ED25519,
            },
            "label": SYNC_LABEL.decode(),
            "type": TYPE_SYNC,
            "signing_input": sync_in.hex(),
            "signature": sync_sig.hex(),
            "cbor": sync_cbor.hex(),
            "frame": frame(TYPE_SYNC, sync_cbor).hex(),
        },
        "heartbeat": {
            "fields": {
                "counter": 42,
                "circuits": 10,
                "bandwidth_bps": 1_000_000,
                "flags": 2,
                "timestamp": 1_800_000_000,
                "alg": ALG_ED25519,
            },
            "label": HEARTBEAT_LABEL.decode(),
            "type": TYPE_HEARTBEAT,
            "signing_input": hb_in.hex(),
            "signature": hb_sig.hex(),
            "cbor": hb_cbor.hex(),
            "frame": frame(TYPE_HEARTBEAT, hb_cbor).hex(),
        },
    }

    # A bridge descriptor and the announcement carrying it (section 4.3.1), both
    # signed by the bridge's identity key (MUST-110, MUST-111).
    bridge_seed = bytes(range(64, 96))
    bridge_pub = ed25519_public(bridge_seed)
    bridge_args = [("addr", "198.51.100.9:443")]
    bridge_fields = [
        ("peer_id", hashlib.sha256(bridge_pub).digest()),
        ("transports", [Map([("id", "direct_tls"), ("args", Map(bridge_args))])]),
        (
            "public_keys",
            Map([("alg", ALG_ED25519), ("identity_key", bridge_pub), ("x25519_key", b"\x55" * 32)]),
        ),
        ("capabilities", 1),
        ("issued_at", 1_800_000_000),
    ]
    bridge_in = signing_input(BRIDGE_DESCRIPTOR_LABEL, Map(bridge_fields))
    bridge_sig = ed25519_sign(bridge_seed, bridge_in)
    bridge_descriptor = Map(bridge_fields + [("signature", bridge_sig)])
    announcement_fields = [
        ("bridge_descriptor", bridge_descriptor),
        ("issued_at", 1_800_000_000),
        ("expires_at", 1_800_086_400),
        ("distribution_token", b"\x66" * 32),
    ]
    announcement_in = signing_input(BRIDGE_ANNOUNCEMENT_LABEL, Map(announcement_fields))
    announcement_sig = ed25519_sign(bridge_seed, announcement_in)
    announcement_cbor = cbor(Map(announcement_fields + [("signature", announcement_sig)]))

    bridge = {
        "clauses": ["PNP-008-MUST-110", "PNP-008-MUST-111", "PNP-008-MUST-113"],
        "description": (
            "PNP-008 v0.14 bridge known answers (section 4.3.1), generated by "
            "scripts/gen-pnp008-federation-vectors.py. A BridgeDescriptor and a "
            "BridgeAnnouncement carrying it, both signed by the bridge identity key with seed "
            "`bridge_seed` over label || deterministic CBOR of the map without `signature` "
            "(MUST-110, MUST-111); the announcement's input holds the whole descriptor, its "
            "signature included; the key bundle carries `alg` 1 (MUST-113). `cbor` is the "
            "announcement's deterministic CBOR."
        ),
        "bridge_seed": bridge_seed.hex(),
        "bridge_public_key": bridge_pub.hex(),
        "descriptor": {
            "fields": {
                "peer_id": hashlib.sha256(bridge_pub).hexdigest(),
                "transports": [{"id": "direct_tls", "args": dict(bridge_args)}],
                "alg": ALG_ED25519,
                "identity_key": bridge_pub.hex(),
                "x25519_key": ("55" * 32),
                "capabilities": 1,
                "issued_at": 1_800_000_000,
            },
            "label": BRIDGE_DESCRIPTOR_LABEL.decode(),
            "signing_input": bridge_in.hex(),
            "signature": bridge_sig.hex(),
            "cbor": cbor(bridge_descriptor).hex(),
        },
        "announcement": {
            "fields": {
                "issued_at": 1_800_000_000,
                "expires_at": 1_800_086_400,
                "distribution_token": ("66" * 32),
            },
            "label": BRIDGE_ANNOUNCEMENT_LABEL.decode(),
            "signing_input": announcement_in.hex(),
            "signature": announcement_sig.hex(),
            "cbor": announcement_cbor.hex(),
        },
    }

    # An authority's signed directory snapshot (section 6.6) and a bootstrap bundle
    # (section 8.3), each carrying the endorsed descriptor above as one
    # endorsed-descriptor entry, signed by the authority over label || deterministic CBOR
    # of the map without "signature" (MUST-114, MUST-043).
    directory_fields = [
        ("descriptors", [response_entry]),
        ("timestamp", 1_800_000_200),
        ("alg", ALG_ED25519),
        ("authority_pubkey", authority_pub),
    ]
    directory_in = signing_input(SIGNED_DIRECTORY_LABEL, Map(directory_fields))
    directory_sig = ed25519_sign(authority_seed, directory_in)
    directory_cbor = cbor(Map(directory_fields + [("signature", directory_sig)]))
    bundle_fields = [
        ("version", 1),
        ("descriptors", [response_entry]),
        ("issued_at", 1_800_000_300),
        ("alg", ALG_ED25519),
        ("authority_pubkey", authority_pub),
    ]
    bundle_in = signing_input(BOOTSTRAP_BUNDLE_LABEL, Map(bundle_fields))
    bundle_sig = ed25519_sign(authority_seed, bundle_in)
    bundle_cbor = cbor(Map(bundle_fields + [("signature", bundle_sig)]))
    entry_json = {
        "descriptor": descriptor_cbor.hex(),
        "endorsements": [
            {
                "alg": ALG_ED25519,
                "authority_pubkey": authority_pub.hex(),
                "signature": endorsement_sig.hex(),
            }
        ],
    }
    directory_and_bundle = {
        "clauses": [
            "PNP-008-MUST-042",
            "PNP-008-MUST-043",
            "PNP-008-MUST-113",
            "PNP-008-MUST-114",
            "PNP-008-MUST-115",
        ],
        "description": (
            "PNP-008 v0.14 authority formats, generated by scripts/gen-pnp008-federation-vectors.py. "
            "A signed directory snapshot (section 6.6, MUST-114) and a bootstrap bundle (section "
            "8.3, MUST-042, MUST-043), each carrying the endorsed descriptor of "
            "federation_message_signing.json as one endorsed-descriptor entry, signed by the "
            "authority key with seed `authority_seed` over label || deterministic CBOR of the map "
            "without `signature`; both carry `alg` 1 (MUST-113). `cbor` is each map's deterministic "
            "CBOR. A receiver that verifies the outer signature still checks the entry's "
            "endorsements (MUST-115)."
        ),
        "relay_seed": seed.hex(),
        "authority_seed": authority_seed.hex(),
        "authority_public_key": authority_pub.hex(),
        "entry": entry_json,
        "signed_directory": {
            "fields": {
                "timestamp": 1_800_000_200,
                "alg": ALG_ED25519,
                "authority_pubkey": authority_pub.hex(),
            },
            "label": SIGNED_DIRECTORY_LABEL.decode(),
            "signing_input": directory_in.hex(),
            "signature": directory_sig.hex(),
            "cbor": directory_cbor.hex(),
        },
        "bootstrap_bundle": {
            "fields": {
                "version": 1,
                "issued_at": 1_800_000_300,
                "alg": ALG_ED25519,
                "authority_pubkey": authority_pub.hex(),
            },
            "label": BOOTSTRAP_BUNDLE_LABEL.decode(),
            "signing_input": bundle_in.hex(),
            "signature": bundle_sig.hex(),
            "cbor": bundle_cbor.hex(),
        },
    }

    framing = {
        "clauses": ["PNP-008-MUST-077", "PNP-008-MUST-078", "PNP-008-MUST-079", "PNP-008-MUST-080"],
        "description": (
            "Federation-link on-wire framing: WSS path, frames len_be32 || type || cbor with the "
            "length covering type and cbor, the payload type codes a link carries, 2 MiB cap. "
            "Whole frames are in federation_message_signing.json."
        ),
        "wss_path": "/federation/v1",
        "length_prefix_bytes": 4,
        "length_prefix_encoding": "big-endian u32",
        "type_bytes": 1,
        "length_covers": "type || cbor",
        "payload_types": {"FederationSync": TYPE_SYNC, "FederationHeartbeat": TYPE_HEARTBEAT},
        "max_frame_bytes": 2 * 1024 * 1024,
    }

    out = os.path.join("specs", "vectors", "PNP-008")
    for name, doc in [
        ("federation_message_signing.json", signing),
        ("bridge_announcement_signing.json", bridge),
        ("directory_and_bundle_signing.json", directory_and_bundle),
        ("federation_link_framing.json", framing),
    ]:
        with open(os.path.join(out, name), "w", encoding="utf-8") as f:
            json.dump(doc, f, indent=2)
            f.write("\n")


if __name__ == "__main__":
    main()
