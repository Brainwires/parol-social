#!/usr/bin/env python3
"""Generate the PNP-001 v0.23 §3.6 known answers: padding inside the AEAD.

Writes specs/vectors/PNP-001/padding_inside_aead.json. For a set of envelope skeleton
lengths (`L0`, the envelope serialized with an empty `encrypted_payload`, step 3) and
plaintext lengths, the bucket step 4 selects, the ciphertext length step 5 computes and the
number of random padding bytes, or null when no bucket holds the message. The arithmetic is
written out here from the specification text, independently of the Rust code: the CBOR
byte-string head sizes of RFC 8949 §3, the four unreachable distances, the smallest bucket.

Usage, from the repository root:

    python3 -I scripts/gen-pnp001-padding-vectors.py
"""

import json
import os

BUCKET_SIZES = [256, 1024, 4096, 16384]
LENGTH_PREFIX = 4
AEAD_TAG = 16
UNREACHABLE = {24, 257, 65538, 65539}


def cbor_bstr_header_size(n):
    """RFC 8949 §3: the initial byte and the argument of a byte string of n bytes."""
    if n <= 23:
        return 1
    if n <= 0xFF:
        return 2
    if n <= 0xFFFF:
        return 3
    if n <= 0xFFFF_FFFF:
        return 5
    return 9


def ciphertext_len_for(delta):
    """The c with c + head(c) - 1 == delta (the empty bstr counted in L0), or None."""
    # Enumerate rather than invert: the vectors are independent of the code's formula.
    for c in range(0, delta + 1):
        if c + cbor_bstr_header_size(c) - 1 == delta:
            return c
    return None


def steps_4_and_5(skeleton_len, plaintext_len):
    c_min = LENGTH_PREFIX + plaintext_len + AEAD_TAG
    min_len = skeleton_len - 1 + cbor_bstr_header_size(c_min) + c_min
    for bucket in BUCKET_SIZES:
        if bucket < min_len:
            continue
        if bucket - skeleton_len in UNREACHABLE:
            continue
        c = ciphertext_len_for(bucket - skeleton_len)
        assert c is not None and c >= c_min
        return bucket, c, c - AEAD_TAG - LENGTH_PREFIX - plaintext_len
    return None, None, None


def main():
    cases = []
    # Skeletons: a classical single-device envelope (about 108 bytes), one with a
    # source_hint (+31), a device envelope (+33), both (+64); a post-quantum header (+3);
    # one carrying a 1568-byte key or ciphertext (+1573); the distances step 4 excludes
    # (24 and 257 below a bucket) and their neighbours.
    skeletons = [108, 139, 141, 172, 111, 1681, 1684, 232, 231, 233, 767, 766, 768, 3839]
    plaintexts = [0, 1, 5, 23, 24, 100, 127, 128, 200, 255, 256, 900, 1000, 3000, 3500,
                  4000, 14692, 15000, 16000, 16262, 16263, 16300]
    for skeleton_len in skeletons:
        for plaintext_len in plaintexts:
            bucket, c, pad = steps_4_and_5(skeleton_len, plaintext_len)
            cases.append({
                "skeleton_len": skeleton_len,
                "plaintext_len": plaintext_len,
                "bucket": bucket,
                "ciphertext_len": c,
                "pad_len": pad,
            })
    out = {
        "clause": "PNP-001-MUST-011",
        "description": "PNP-001 v0.23 §3.6 steps 4 and 5: for an envelope skeleton of "
                       "skeleton_len bytes (an empty encrypted_payload, L0) and a plaintext of "
                       "plaintext_len bytes, the smallest bucket the envelope can land on, "
                       "the ciphertext length (tag included) that lands it there and the "
                       "random padding bytes inside the frame; null when no bucket holds the "
                       "message. A skeleton exactly 24 or 257 bytes below a bucket cannot "
                       "reach it. Written by scripts/gen-pnp001-padding-vectors.py.",
        "cases": cases,
    }
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    path = os.path.join(root, "specs", "vectors", "PNP-001", "padding_inside_aead.json")
    with open(path, "w") as f:
        json.dump(out, f, indent=2)
        f.write("\n")
    print(f"wrote {path} ({len(cases)} cases)")


if __name__ == "__main__":
    main()
