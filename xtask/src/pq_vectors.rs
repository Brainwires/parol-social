//! `pq-vectors`: regenerate the post-quantum test vectors of RCP-002 §11 and RCP-015 from the
//! implementation's deterministic hooks (`rtci-chat-crypto`'s `test-hooks`: ML-KEM key pairs
//! from fixed `d || z` seeds through `ML-KEM.KeyGen_internal`, encapsulation with a fixed `m`
//! through `ML-KEM.Encaps_internal`), and print the bucket table of RCP-001 §3.6 for every
//! message kind the post-quantum material touches.
//!
//! Writes `specs/vectors/RCP-002/{pqxdh,pq_prekey_signatures,pq_bundle}.json` and
//! `specs/vectors/RCP-015/pq_ratchet.json`. The conformance tests
//! (`crates/rtci-chat-conformance/tests/rcp_002_pqxdh.rs`, `rcp_015_pq_ratchet.rs`) reproduce
//! every value from the same inputs; this command is how the files are made, not how they
//! are checked. Built only with the xtask feature `pq-vectors` (it enables `test-hooks`,
//! which no production build may have):
//!
//! ```text
//! cargo run --manifest-path xtask/Cargo.toml --features pq-vectors -- pq-vectors
//! ```

use anyhow::{Context, Result, anyhow};
use ed25519_dalek::Signer as _;
use rtci_chat_core::bootstrap::pairing::{BootstrapBundle, BootstrapHandshake};
use rtci_chat_core::envelope::encrypt_into_device_envelope;
use rtci_chat_crypto::aead::ChaCha20Poly1305Cipher;
use rtci_chat_crypto::identity::{OneTimePreKeyPair, SignedPreKey};
use rtci_chat_crypto::kdf::hkdf_sha256_fixed;
use rtci_chat_crypto::mlkem::KEM_ID;
use rtci_chat_crypto::mlkem::MlKemDecapsulationKey;
use rtci_chat_crypto::pq_ratchet::{epoch0_key, hybrid_message_key, next_epoch_key};
use rtci_chat_crypto::pqxdh::{
    AEAD_ALGO_CHACHA20_POLY1305, PqOneTimePreKeyPair, PqPreKeyBundle, PqPreKeys, PqSignedPreKey,
    PqxdhKeyAgreement, handshake_ad_init, init_key_iv, pqopk_signature_input, prekeys_v1_input,
    prekeys_v2_input, sign_prekeys_v2,
};
use rtci_chat_crypto::{
    Aead as _, IdentityKeyPair, OneTimePreKey, PqHeader, PqRatchetSession, PreKeyBundle,
    RatchetHeader, SharedSecret,
};
use rtci_chat_protocol::codec::CborCodec;
use rtci_chat_protocol::device::LinkBundle;
use rtci_chat_protocol::envelope::{PayloadContent, encode_ratchet_header};
use rtci_chat_protocol::message::MessageFlags;
use rtci_chat_protocol::padding::{envelope_payload_length, select_bucket};
use rtci_chat_protocol::prekey::{WireHandshakeInit, WirePreKeyBundle};
use rtci_chat_protocol::{BUCKET_SIZES, PeerId, ProtocolCodec as _};
use serde_json::{Value, json};
use sha2::{Digest, Sha256, Sha512};
use std::path::Path;
use x25519_dalek::{PublicKey as XPub, StaticSecret};

const EK_A_SECRET: [u8; 32] = [0x45; 32];
const ENCAPS_M: [u8; 32] = [0x4a; 32];

fn seed_dz(d: u8, z: u8) -> [u8; 64] {
    let mut s = [0u8; 64];
    s[..32].fill(d);
    s[32..].fill(z);
    s
}

fn h(b: &[u8]) -> Value {
    Value::String(hex::encode(b))
}

struct Fixed {
    ik_a: IdentityKeyPair,
    ik_b: IdentityKeyPair,
    spk: SignedPreKey,
    opk: OneTimePreKeyPair,
    pqspk: PqSignedPreKey,
    pqopk: PqOneTimePreKeyPair,
}

fn fixed() -> Fixed {
    let ik_a = IdentityKeyPair::from_secret_bytes(&[0x41; 32]);
    let ik_b = IdentityKeyPair::from_secret_bytes(&[0x42; 32]);
    let pqspk = PqSignedPreKey::from_seed(3, &seed_dz(0x46, 0x47));
    let spk_secret = StaticSecret::from([0x43u8; 32]);
    let spk_public = XPub::from(&spk_secret);
    let spk = SignedPreKey {
        id: 7,
        signature: sign_prekeys_v2(&ik_b.signing_key, spk_public.as_bytes(), 7, &pqspk),
        private_key: spk_secret,
        public_key: spk_public,
    };
    let opk_secret = StaticSecret::from([0x44u8; 32]);
    let opk = OneTimePreKeyPair {
        id: 9,
        public_key: XPub::from(&opk_secret),
        private_key: opk_secret,
    };
    let pqopk = PqOneTimePreKeyPair::from_seed(11, &seed_dz(0x48, 0x49), &ik_b);
    Fixed {
        ik_a,
        ik_b,
        spk,
        opk,
        pqspk,
        pqopk,
    }
}

impl Fixed {
    fn bundle(&self, with_opk: bool, with_pqopk: bool) -> PqPreKeyBundle {
        PqPreKeyBundle {
            identity_key: self.ik_b.public_key_bytes(),
            signed_prekey: *self.spk.public_key.as_bytes(),
            signed_prekey_id: self.spk.id,
            signed_prekey_sig: self.spk.signature,
            one_time_prekeys: if with_opk {
                vec![OneTimePreKey {
                    id: self.opk.id,
                    key: *self.opk.public_key.as_bytes(),
                }]
            } else {
                vec![]
            },
            pq: PqPreKeys {
                kem_id: KEM_ID,
                pqspk: self.pqspk.public.clone(),
                pqspk_id: self.pqspk.id,
                pqopks: if with_pqopk {
                    vec![self.pqopk.published()]
                } else {
                    vec![]
                },
            },
        }
    }

    fn classical_bundle(&self) -> PreKeyBundle {
        let input = prekeys_v1_input(self.spk.public_key.as_bytes(), self.spk.id);
        PreKeyBundle {
            identity_key: self.ik_b.public_key_bytes(),
            signed_prekey: *self.spk.public_key.as_bytes(),
            signed_prekey_id: self.spk.id,
            signed_prekey_sig: self.ik_b.signing_key.sign(&input).to_bytes().to_vec(),
            one_time_prekeys: vec![OneTimePreKey {
                id: self.opk.id,
                key: *self.opk.public_key.as_bytes(),
            }],
        }
    }
}

fn ed_to_x_secret(seed: &[u8; 32]) -> StaticSecret {
    let hash = Sha512::digest(seed);
    let mut k = [0u8; 32];
    k.copy_from_slice(&hash[..32]);
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;
    StaticSecret::from(k)
}

fn ed_to_x_public(pk: &[u8; 32]) -> Result<XPub> {
    use curve25519_dalek::edwards::CompressedEdwardsY;
    Ok(XPub::from(
        CompressedEdwardsY(*pk)
            .decompress()
            .ok_or_else(|| anyhow!("not a point"))?
            .to_montgomery()
            .to_bytes(),
    ))
}

const CASES: [(&str, bool, bool); 4] = [
    ("one_time_pq_with_opk", true, true),
    ("one_time_pq_no_opk", false, true),
    ("last_resort_pq_with_opk", true, false),
    ("last_resort_pq_no_opk", false, false),
];

fn common_input() -> Value {
    json!({
        "ik_a_seed": h(&[0x41; 32]),
        "ik_b_seed": h(&[0x42; 32]),
        "spk_b_secret": h(&[0x43; 32]),
        "spk_id_b": 7,
        "opk_b_secret": h(&[0x44; 32]),
        "opk_id_b": 9,
        "ek_a_secret": h(&EK_A_SECRET),
        "pqspk_seed_dz": h(&seed_dz(0x46, 0x47)),
        "pqspk_id_b": 3,
        "pqopk_seed_dz": h(&seed_dz(0x48, 0x49)),
        "pqopk_id_b": 11,
        "encaps_m": h(&ENCAPS_M),
    })
}

fn write(root: &Path, rel: &str, v: &Value) -> Result<()> {
    let path = root.join(rel);
    let mut text = serde_json::to_string_pretty(v)?;
    text.push('\n');
    std::fs::write(&path, text).with_context(|| format!("writing {}", path.display()))?;
    println!("wrote {rel}");
    Ok(())
}

pub fn run(root: &Path) -> Result<()> {
    let f = fixed();
    let sk_for_ratchet = pqxdh(root, &f)?;
    signatures(root, &f)?;
    bundle(root, &f)?;
    ratchet(root, &sk_for_ratchet)?;
    buckets(&f)?;
    Ok(())
}

/// `pqxdh.json`; returns the SK of case `one_time_pq_with_opk` (the input of RCP-015's).
fn pqxdh(root: &Path, f: &Fixed) -> Result<[u8; 32]> {
    let ik_a_x = ed_to_x_secret(&[0x41; 32]);
    let ik_b_x = ed_to_x_secret(&[0x42; 32]);
    let ek_a = StaticSecret::from(EK_A_SECRET);
    let dh1 = ik_a_x.diffie_hellman(&f.spk.public_key);
    let dh2 = ek_a.diffie_hellman(&ed_to_x_public(&f.ik_b.public_key_bytes())?);
    let dh3 = ek_a.diffie_hellman(&f.spk.public_key);
    let dh4 = ek_a.diffie_hellman(&f.opk.public_key);
    let x_b = ed_to_x_public(&f.ik_b.public_key_bytes())?;
    assert_eq!(XPub::from(&ik_b_x).as_bytes(), x_b.as_bytes());

    let mut cases = serde_json::Map::new();
    let mut sk_ratchet = [0u8; 32];
    for (name, with_opk, with_pqopk) in CASES {
        let bundle = f.bundle(with_opk, with_pqopk);
        let alice = PqxdhKeyAgreement {
            identity: IdentityKeyPair::from_secret_bytes(&f.ik_a.secret_bytes()),
        };
        let (sk, header) = alice.initiate_deterministic(&bundle, EK_A_SECRET, ENCAPS_M)?;
        let pqpk = bundle
            .pq
            .key_for(header.pq_prekey)
            .ok_or_else(|| anyhow!("no PQ key"))?;
        let (ct, ss) = pqpk.encapsulate_with_m(&ENCAPS_M)?;
        assert_eq!(ct, header.pq_ciphertext);

        let mut dh = vec![0xFFu8; 32];
        dh.extend_from_slice(dh1.as_bytes());
        dh.extend_from_slice(dh2.as_bytes());
        dh.extend_from_slice(dh3.as_bytes());
        if with_opk {
            dh.extend_from_slice(dh4.as_bytes());
        }
        let classical_sk = hkdf_sha256_fixed::<32>(&[0u8; 32], &dh, b"RtciChat_X3DH_v1")?;
        let mut ikm = dh.clone();
        ikm.extend_from_slice(&ss.0);
        let sk_formula =
            hkdf_sha256_fixed::<32>(&[0u8; 32], &ikm, rtci_chat_crypto::pqxdh::PQXDH_INFO)?;
        assert_eq!(
            sk_formula, sk.0,
            "{name}: the implementation's SK is the formula's"
        );

        let (init_key, init_iv) = init_key_iv(&sk)?;
        let ad = handshake_ad_init(
            &f.ik_a.public_key_bytes(),
            &f.ik_b.public_key_bytes(),
            header.kem_id,
            pqpk,
            AEAD_ALGO_CHACHA20_POLY1305,
            &header.pq_ciphertext,
        );
        let tag = ChaCha20Poly1305Cipher::new(&init_key)?.encrypt(&init_iv, b"", &ad)?;
        if name == "one_time_pq_with_opk" {
            sk_ratchet = sk.0;
        }
        cases.insert(
            name.into(),
            json!({
                "opk_used": with_opk,
                "pq_prekey_used": if with_pqopk { "pqopk" } else { "pqspk" },
                "pqspk_id_b": header.pq_prekey.pqspk_id_b(),
                "pqopk_id_b": header.pq_prekey.pqopk_id_b(),
                "pq_ct": h(ct.as_bytes()),
                "ss": h(&ss.0),
                "ikm": h(&ikm),
                "sk": h(&sk.0),
                "classical_sk_same_dh_for_comparison": h(&classical_sk),
                "init_key": h(&init_key),
                "init_iv": h(&init_iv),
                "ad": h(&ad),
                "ad_len": ad.len(),
                "empty_payload_ciphertext": h(&tag),
            }),
        );
    }

    let v = json!({
        "description": "PQXDH (RCP-002 §11.4, §11.5). Fixed keys: IK_a and IK_b are Ed25519 seeds 0x41*32 and 0x42*32, converted to X25519 as RCP-002-MUST-032; SPK_b, OPK_b and EK_a are X25519 scalars 0x43*32, 0x44*32, 0x45*32 as x25519-dalek clamps them. The ML-KEM-1024 pre-keys are ML-KEM.KeyGen_internal(d, z) (FIPS 203 Algorithm 16) with d || z = pqspk_seed_dz (last-resort) and pqopk_seed_dz (one-time); encapsulation is ML-KEM.Encaps_internal(ek, m) (Algorithm 17) with m = encaps_m. SK = HKDF-SHA-256(salt 0^32, ikm 0xFF*32 || DH1 || DH2 || DH3 [|| DH4] || SS, info \"RtciChat_PQXDH_v1\"); init_key / init_iv as §5.2 step 3; AD = IK_a || IK_b || 0x02 || PQPK_b || 0x01 || SHA-256(pq_ct) (RCP-002 v0.14 §11.5: kem_id 0x02 = ML-KEM-1024, the pre-key encapsulated to, aead_algo 0x01 = ChaCha20-Poly1305, the hash of the ciphertext the init carries). `empty_payload_ciphertext` is ChaCha20-Poly1305(init_key, init_iv, AD, \"\") (the tag of an empty initial payload). `classical_sk_same_dh_for_comparison` is the v0.8 X3DH secret of the same DH values: it differs in label and input and must never be used by a PQXDH session. Generated by `cargo xtask pq-vectors` (RCP-002 v0.14).",
        "clauses": ["RCP-002-MUST-053", "RCP-002-MUST-054", "RCP-002-MUST-055", "RCP-002-MUST-007"],
        "input": common_input(),
        "expected": {
            "ik_a": h(&f.ik_a.public_key_bytes()),
            "ik_b": h(&f.ik_b.public_key_bytes()),
            "ik_a_x25519": h(XPub::from(&ik_a_x).as_bytes()),
            "ik_b_x25519": h(x_b.as_bytes()),
            "spk_b": h(f.spk.public_key.as_bytes()),
            "opk_b": h(f.opk.public_key.as_bytes()),
            "ek_a": h(XPub::from(&ek_a).as_bytes()),
            "pqspk_b": h(f.pqspk.public.as_bytes()),
            "pqopk_b": h(f.pqopk.public.as_bytes()),
            "dh1": h(dh1.as_bytes()),
            "dh2": h(dh2.as_bytes()),
            "dh3": h(dh3.as_bytes()),
            "dh4": h(dh4.as_bytes()),
            "cases": Value::Object(cases),
        },
    });
    write(root, "specs/vectors/RCP-002/pqxdh.json", &v)?;
    Ok(sk_ratchet)
}

fn signatures(root: &Path, f: &Fixed) -> Result<()> {
    let v2 = prekeys_v2_input(f.spk.public_key.as_bytes(), 7, KEM_ID, 3, &f.pqspk.public);
    let v1 = prekeys_v1_input(f.spk.public_key.as_bytes(), 7);
    let o = pqopk_signature_input(KEM_ID, 11, &f.pqopk.public);
    let v = json!({
        "description": "Pre-key signatures of a post-quantum bundle (RCP-002 §11.2). IK_b is the Ed25519 seed 0x42*32; SPK_b the X25519 scalar 0x43*32; the ML-KEM-1024 keys are from the seeds of pqxdh.json. `spk_sig` of a bundle with PQ pre-keys is over prekeys_v2_input = \"RtciChat-PreKeys-v2\" || spk || spk_id (u32 BE) || 0x02 || pqspk_id (u32 BE) || pqspk (kem_id 0x02 = ML-KEM-1024); the v1 input (spk || spk_id, RCP-002 §3.1) and its signature are given for comparison: a bundle with PQ fields whose spk_sig verifies only under v1, or one without PQ fields whose spk_sig verifies only under v2, is rejected. Each one-time PQ pre-key carries sig = Ed25519(IK_b, \"RtciChat-PQOPK-v1\" || 0x02 || id (u32 BE) || key). The kem_id in both inputs is the one the bundle carries (RCP-002 v0.14 §11.2). Generated by `cargo xtask pq-vectors` (RCP-002 v0.14).",
        "clauses": ["RCP-002-MUST-050", "RCP-002-MUST-051", "RCP-002-MUST-052"],
        "input": common_input(),
        "expected": {
            "ik_b": h(&f.ik_b.public_key_bytes()),
            "spk_b": h(f.spk.public_key.as_bytes()),
            "prekeys_v2_input_len": v2.len(),
            "prekeys_v2_input_prefix_60_bytes": h(&v2[..60]),
            "prekeys_v2_input_sha256": h(&Sha256::digest(&v2)),
            "spk_sig_v2": h(&f.spk.signature),
            "prekeys_v1_input": h(&v1),
            "spk_sig_v1_classical": h(&f.classical_bundle().signed_prekey_sig),
            "pqopk_input_len": o.len(),
            "pqopk_input_prefix": h(&o[..22]),
            "pqopk_input_sha256": h(&Sha256::digest(&o)),
            "pqopk_sig": h(&f.pqopk.signature),
        },
    });
    write(root, "specs/vectors/RCP-002/pq_prekey_signatures.json", &v)
}

fn bundle(root: &Path, f: &Fixed) -> Result<()> {
    let b = f.bundle(true, true);
    let pq_cbor = WirePreKeyBundle::from_post_quantum(&b).to_cbor()?;
    let cl_cbor = WirePreKeyBundle::from_classical(&f.classical_bundle()).to_cbor()?;
    let mut two = b.clone();
    two.pq.pqopks.push(f.pqopk.published());
    let two_cbor = WirePreKeyBundle::from_post_quantum(&two).to_cbor()?;
    let alice = PqxdhKeyAgreement {
        identity: IdentityKeyPair::from_secret_bytes(&f.ik_a.secret_bytes()),
    };
    let (_, header) = alice.initiate_deterministic(&b, EK_A_SECRET, ENCAPS_M)?;
    let pq_init =
        WireHandshakeInit::post_quantum(&header, &[0u8; 16], &[0u8; 16], 0x01).to_cbor()?;
    let cl_init =
        WireHandshakeInit::classical(&header.x3dh, &[0u8; 16], &[0u8; 16], 0x01).to_cbor()?;
    let v = json!({
        "description": "A post-quantum PreKeyBundle and HandshakeInit as CBOR (RCP-002 §11.1, §11.3), from the keys of pqxdh.json (ML-KEM-1024), with one classical OPK and one one-time PQ pre-key, next to the classical bundle and init of the same keys; the sizes are what RCP-001 §3.6 buckets see. Both carry kem_id 0x02 (RCP-002 v0.14). The HandshakeInit here has a zero nonce and a 16-byte zero ciphertext (an empty payload's tag) to show the size; it is not a valid message. Generated by `cargo xtask pq-vectors` (RCP-002 v0.14).",
        "clauses": ["RCP-002-MUST-049", "RCP-002-MUST-056"],
        "input": common_input(),
        "expected": {
            "pq_bundle_cbor": h(&pq_cbor),
            "pq_bundle_len": pq_cbor.len(),
            "classical_bundle_cbor": h(&cl_cbor),
            "classical_bundle_len": cl_cbor.len(),
            "bundle_growth_with_pqspk_and_one_pqopk": pq_cbor.len() - cl_cbor.len(),
            "each_additional_pqopk_bytes": two_cbor.len() - pq_cbor.len(),
            "pq_handshake_init_cbor": h(&pq_init),
            "pq_handshake_init_len": pq_init.len(),
            "classical_handshake_init_len": cl_init.len(),
            "handshake_init_growth": pq_init.len() - cl_init.len(),
        },
    });
    write(root, "specs/vectors/RCP-002/pq_bundle.json", &v)
}

fn ratchet(root: &Path, sk: &[u8; 32]) -> Result<()> {
    let sk = SharedSecret(*sk);
    let k0 = epoch0_key(&sk)?;
    let seed1 = seed_dz(0x52, 0x53);
    let seed2 = seed_dz(0x55, 0x56);
    let m1 = [0x54u8; 32];
    let m2 = [0x57u8; 32];
    let dk1 = MlKemDecapsulationKey::from_seed(&seed1);
    let ek1 = dk1.encapsulation_key();
    let (ct1, ss1) = ek1.encapsulate_with_m(&m1)?;
    assert_eq!(dk1.decapsulate(&ct1).0, ss1.0);
    let k1 = next_epoch_key(&k0, &ss1, 1)?;
    let dk2 = MlKemDecapsulationKey::from_seed(&seed2);
    let ek2 = dk2.encapsulation_key();
    let (ct2, ss2) = ek2.encapsulate_with_m(&m2)?;
    let k2 = next_epoch_key(&k1, &ss2, 2)?;
    let mk = [0x50u8; 32];
    let rk = [0x51u8; 32];
    let header = |pq: Option<PqHeader>| RatchetHeader {
        ratchet_key: rk,
        previous_chain_length: 2,
        message_number: 5,
        pq,
    };
    let plain = header(Some(PqHeader {
        epoch: 1,
        ek: None,
        ct: None,
    }));
    let with_ek = header(Some(PqHeader {
        epoch: 0,
        ek: Some(ek1.clone()),
        ct: None,
    }));
    let with_ct = header(Some(PqHeader {
        epoch: 1,
        ek: None,
        ct: Some(ct1.clone()),
    }));
    let classical = header(None);
    let ad_ek = with_ek.aad_prefix();
    let ad_ct = with_ct.aad_prefix();
    let w_classical = encode_ratchet_header(&classical)?;
    let w_plain = encode_ratchet_header(&plain)?;
    let v = json!({
        "description": "The PQ ratchet's keys (RCP-015 §4, §5). SK is the PQXDH secret of vectors/RCP-002/pqxdh.json, case one_time_pq_with_opk. K_0 = HKDF-SHA-256(salt 0^32, ikm SK, info \"RtciChat_PQ_epoch_v1\" || 0x00000000). Epoch 1 (holder: the initiator): ML-KEM-1024 key from d || z = epoch1_seed_dz (FIPS 203 Algorithm 16), the responder encapsulates with m = epoch1_m (Algorithm 17); K_1 = HKDF-SHA-256(salt K_0, ikm SS_1, info \"RtciChat_PQ_epoch_v1\" || 0x00000001). Epoch 2 (holder: the responder) likewise with K_1 as salt. A Double Ratchet message key mk = 0x50*32 gives the final key HKDF-SHA-256(salt 0^32, ikm mk || K_e, info \"RtciChat_PQ_msg_key_v1\") under epoch 0 and epoch 1. The associated-data prefixes are for a header with ratchet key 0x51*32, previous_chain_length 2, message_number 5: pq_header_bytes = pq_epoch (u32 BE) || pq_flags || [ek] || [ct] after the 40-byte Double Ratchet header (flags bit 0: ek present, bit 1: ct present). The wire ratchet headers are the CBOR arrays of RCP-001 §3.1 as RCP-015 §3.1 extends them. Generated by `cargo xtask pq-vectors` (RCP-015 v0.4).",
        "clauses": ["RCP-015-MUST-003", "RCP-015-MUST-004", "RCP-015-MUST-005", "RCP-015-MUST-006", "RCP-015-MUST-012"],
        "input": {
            "sk": h(&sk.0),
            "epoch1_seed_dz": h(&seed1),
            "epoch1_m": h(&m1),
            "epoch2_seed_dz": h(&seed2),
            "epoch2_m": h(&m2),
            "mk": h(&mk),
            "ratchet_key": h(&rk),
            "previous_chain_length": 2,
            "message_number": 5,
        },
        "expected": {
            "k0": h(&*k0),
            "epoch1": { "ek": h(ek1.as_bytes()), "ct": h(ct1.as_bytes()), "ss": h(&ss1.0), "k": h(&*k1) },
            "epoch2": { "ek": h(ek2.as_bytes()), "ct": h(ct2.as_bytes()), "ss": h(&ss2.0), "k": h(&*k2) },
            "message_key_epoch0": h(&*hybrid_message_key(&mk, &k0)?),
            "message_key_epoch1": h(&*hybrid_message_key(&mk, &k1)?),
            "ad_prefix_epoch1_plain": h(&plain.aad_prefix()),
            "ad_prefix_epoch0_with_ek1_len": ad_ek.len(),
            "ad_prefix_epoch0_with_ek1_sha256": h(&Sha256::digest(&ad_ek)),
            "ad_prefix_epoch1_with_ct1_len": ad_ct.len(),
            "ad_prefix_epoch1_with_ct1_sha256": h(&Sha256::digest(&ad_ct)),
            "wire_header_classical": h(&w_classical),
            "wire_header_classical_len": w_classical.len(),
            "wire_header_pq_epoch1_plain": h(&w_plain),
            "wire_header_pq_epoch1_plain_len": w_plain.len(),
            "wire_header_with_ek_len": encode_ratchet_header(&with_ek)?.len(),
            "wire_header_with_ct_len": encode_ratchet_header(&with_ct)?.len(),
        },
    });
    write(root, "specs/vectors/RCP-015/pq_ratchet.json", &v)
}

/// The bucket an envelope of unpadded length `l0` lands in (RCP-001 §3.6 steps 4 and 5),
/// or `None` above the largest.
/// Print, for each ratchet-header kind of a post-quantum session (and the classical one),
/// the unpadded envelope length for an empty CONTROL body, a 50-byte and a 1000-byte text, the
/// bucket each lands in, and the longest text body (bytes 0x61) that still fits the 16384
/// bucket; once for a RCP-014 device envelope (`dest_device_id`, the §3.3 map with `dlv`) and
/// once for the single-device form (§9.7). Measured on real envelopes from `rtci-chat-core`
/// whose ratchet header is then swapped for each kind.
fn buckets(f: &Fixed) -> Result<()> {
    let bob_ratchet = StaticSecret::from([0x61u8; 32]);
    let bob_pub = *XPub::from(&bob_ratchet).as_bytes();
    let sk = SharedSecret([0x42; 32]);
    let mut a = PqRatchetSession::initialize_initiator(&sk, &bob_pub, 1_000)?;
    let dest = PeerId([0x33; 32]);
    let ek = MlKemDecapsulationKey::from_seed(&seed_dz(1, 2)).encapsulation_key();
    let (ct, _) = ek.encapsulate_with_m(&[3; 32])?;
    let kinds: [(&str, Option<PqHeader>); 5] = [
        ("classical session (3-element header)", None),
        (
            "post-quantum, plain (no pq_ek / pq_ct)",
            Some(PqHeader {
                epoch: 1,
                ek: None,
                ct: None,
            }),
        ),
        (
            "post-quantum, pq_ek (an epoch starts, MUST-008)",
            Some(PqHeader {
                epoch: 1,
                ek: Some(ek.clone()),
                ct: None,
            }),
        ),
        (
            "post-quantum, pq_ct (answer or MUST-014 repeat)",
            Some(PqHeader {
                epoch: 2,
                ek: None,
                ct: Some(ct.clone()),
            }),
        ),
        (
            "post-quantum, pq_ek and pq_ct (wire allows; not produced)",
            Some(PqHeader {
                epoch: 2,
                ek: Some(ek.clone()),
                ct: Some(ct.clone()),
            }),
        ),
    ];
    for device in [true, false] {
        println!();
        println!(
            "RCP-001 §3.6 buckets, {} envelope, ML-KEM-1024 (unpadded length -> bucket):",
            if device {
                "RCP-014 device (dest_device_id, dlv)"
            } else {
                "single-device (RCP-014 §9.7)"
            }
        );
        println!(
            "{:<58} {:>13} {:>13} {:>14} {:>9}",
            "ratchet header", "CONTROL(0)", "text 50", "text 1000", "max text"
        );
        for (name, pq) in &kinds {
            // One real envelope as the skeleton; its payload is then replaced by one of the
            // length the AEAD gives for each body (plaintext + 16-byte tag), the plaintext
            // being what `rtci-chat-core` encrypts: the §3.3 map for a device envelope, the
            // body itself in the single-device form.
            let (bytes, _) = encrypt_into_device_envelope(
                &mut a,
                &dest,
                device.then_some([0x44; 32]),
                0x01,
                b"x",
                1_000,
                None,
                device.then_some(7),
            )?;
            let mut skeleton = CborCodec.decode(&bytes)?;
            skeleton.ratchet_header.pq = pq.clone();
            skeleton.encrypted_payload = Vec::new();
            // RCP-001 v0.23: the padding is inside the AEAD, so the bucket follows from the
            // skeleton (an empty `encrypted_payload`, `L0`) and the plaintext length.
            let skeleton_len = CborCodec.encode(&skeleton)?.len();
            let l0 = |body_len: usize| -> Result<(usize, usize)> {
                let body = vec![0x61u8; body_len];
                let pt_len = if device {
                    let content = PayloadContent {
                        body,
                        chain: 0,
                        dlv: Some(7),
                        flags: MessageFlags::default(),
                        pad: Vec::new(),
                        seq: 0,
                    };
                    let mut out = Vec::new();
                    ciborium::into_writer(&content, &mut out)?;
                    out.len()
                } else {
                    body_len
                };
                Ok((skeleton_len, pt_len))
            };
            let mut cells = Vec::new();
            for body_len in [0usize, 50, 1000] {
                let (n, pt) = l0(body_len)?;
                cells.push(format!(
                    "{n}+{pt} -> {}",
                    envelope_payload_length(n, pt).map_or("TOO BIG".into(), |(b, _)| b.to_string())
                ));
            }
            // The longest text that still has a bucket (monotone in the body length).
            let (mut lo, mut hi) = (0usize, 16384usize);
            while lo < hi {
                let mid = (lo + hi).div_ceil(2);
                let (n, pt) = l0(mid)?;
                if envelope_payload_length(n, pt).is_some() {
                    lo = mid;
                } else {
                    hi = mid - 1;
                }
            }
            println!(
                "{:<58} {:>13} {:>13} {:>14} {:>9}",
                name, cells[0], cells[1], cells[2], lo
            );
        }
    }

    println!();
    println!(
        "With the carrier rule (RCP-015 §5.7) a text up to the plain limit is sent whatever is \
         due: the key or ciphertext goes first in an empty CONTROL (the CONTROL(0) rows: 4096)."
    );

    // Fixed-size messages: the bundle and HandshakeInit CBOR (as RCP-002 states them).
    let b = f.bundle(true, true);
    let pq_cbor = WirePreKeyBundle::from_post_quantum(&b).to_cbor()?;
    let mut largest = b.clone();
    for id in 12..15 {
        largest
            .pq
            .pqopks
            .push(PqOneTimePreKeyPair::from_seed(id, &seed_dz(id as u8, 0), &f.ik_b).published());
    }
    for id in 100..107u32 {
        largest.one_time_prekeys.push(OneTimePreKey {
            id,
            key: [id as u8; 32],
        });
    }
    let largest_cbor = WirePreKeyBundle::from_post_quantum(&largest).to_cbor()?;
    let alice = PqxdhKeyAgreement {
        identity: IdentityKeyPair::from_secret_bytes(&f.ik_a.secret_bytes()),
    };
    let (_, header) = alice.initiate_deterministic(&b, EK_A_SECRET, ENCAPS_M)?;
    let pq_init =
        WireHandshakeInit::post_quantum(&header, &[0u8; 16], &[0u8; 16], 0x01).to_cbor()?;
    println!();
    println!(
        "bundle (1 OPK, PQSPK, 1 PQOPK): {} bytes -> {:?}",
        pq_cbor.len(),
        select_bucket(pq_cbor.len())
    );
    println!(
        "largest bundle (8 OPKs, PQSPK, 4 PQOPKs): {} bytes -> {:?}",
        largest_cbor.len(),
        select_bucket(largest_cbor.len())
    );
    println!(
        "HandshakeInit (PQ): {} bytes -> {:?}",
        pq_init.len(),
        select_bucket(pq_init.len())
    );

    // The RCP-003 BootstrapHandshake envelope (HANDSHAKE, the single-device form, as a pairing
    // sends it): a device bundle of a pairing (1 OPK, PQSPK, 1 PQOPK, certificate) and the
    // single-device bundle, each with ik, ek, proof, nonce and `sas`.
    let (own, _) = rtci_chat_core::device::OwnDevice::create_account(1_700_000_000, None)?;
    let device_bundle = LinkBundle {
        dk: own.device_key().public_key_bytes(),
        spk: b.signed_prekey,
        spk_id: b.signed_prekey_id,
        spk_sig: b.signed_prekey_sig,
        opks: b.one_time_prekeys.clone(),
        pq: Some(b.pq.clone()),
        cert: Some(own.certificate().clone()),
    };
    for (what, bundle) in [
        ("device bundle", BootstrapBundle::Device(device_bundle)),
        (
            "single-device bundle",
            BootstrapBundle::Single(WirePreKeyBundle::from_post_quantum(&b)),
        ),
    ] {
        let hs = BootstrapHandshake {
            msg_type: 0x10,
            ik: vec![0x11; 32],
            ek: vec![0x12; 32],
            proof: vec![0x13; 32],
            nonce: vec![0x14; 16],
            prekey_bundle: bundle,
            sas: true,
        };
        let mut body = Vec::new();
        ciborium::into_writer(&hs, &mut body)?;
        for (session, pq) in [
            ("classical", None),
            (
                "post-quantum",
                Some(PqHeader {
                    epoch: 0,
                    ek: None,
                    ct: None,
                }),
            ),
        ] {
            let (bytes, _) =
                encrypt_into_device_envelope(&mut a, &dest, None, 0x05, b"x", 1_000, None, None)?;
            let mut env = CborCodec.decode(&bytes)?;
            env.ratchet_header.pq = pq;
            env.encrypted_payload = Vec::new();
            let l0 = CborCodec.encode(&env)?.len();
            println!(
                "BootstrapHandshake with a {what} ({} bytes), {session} ratchet header: skeleton {l0} -> {:?}",
                body.len(),
                envelope_payload_length(l0, body.len()).map(|(b, _)| b)
            );
        }
    }
    Ok(())
}
