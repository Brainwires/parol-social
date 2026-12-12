//! RCP-002 §11 conformance — PQXDH: the post-quantum bundle, its signatures, the shared secret,
//! the associated data, the wire shapes and the downgrade rules.
//!
//! The vectors (`specs/vectors/RCP-002/{pqxdh,pq_prekey_signatures,pq_bundle}.json`) are
//! reproduced byte for byte from their fixed seeds: Ed25519 and X25519 from the seeds they
//! name, the ML-KEM-1024 keys from `d || z` (FIPS 203 Algorithm 16) and the encapsulation
//! from a fixed `m` (Algorithm 17) through the crate's `test-hooks`.

use proptest::prelude::*;
use rtci_chat_clause::clause;
use rtci_chat_conformance::vectors;
use rtci_chat_crypto::aead::ChaCha20Poly1305Cipher;
use rtci_chat_crypto::device::{DeviceCertificate, DeviceKeyPair, DevicePreKeyBundle};
use rtci_chat_crypto::identity::{OneTimePreKeyPair, SignedPreKey};
use rtci_chat_crypto::kdf::hkdf_sha256_fixed;
use rtci_chat_crypto::mlkem::{
    KEM_ID, KemSharedSecret, ML_KEM_1024_CT_LEN, ML_KEM_1024_EK_LEN, MlKemCiphertext,
    MlKemDecapsulationKey, MlKemEncapsulationKey,
};
use rtci_chat_crypto::pqxdh::{
    AEAD_ALGO_CHACHA20_POLY1305, CLASSICAL_HANDSHAKE_AD_LEN, DevicePqxdhKeyAgreement,
    DevicePreKeyBundleKind, MAX_PQOPKS_PER_BUNDLE, PQ_HANDSHAKE_AD_LEN, PQOPK_INPUT_LEN,
    PQXDH_INFO, PREKEYS_V2_INPUT_LEN, PqDevicePreKeyBundle, PqOneTimePreKeyPair, PqPolicy,
    PqPreKeyBundle, PqPreKeyRef, PqPreKeys, PqSignedPreKey, PqxdhKeyAgreement, PreKeyBundleKind,
    SessionKind, handshake_ad_classical, handshake_ad_init, handshake_ad_response, init_key_iv,
    initiator_session_kind, pqopk_signature_input, prekeys_v1_input, prekeys_v2_input,
    responder_session_kind, sign_prekeys_v2,
};
use rtci_chat_crypto::x3dh::{DeviceX3dhKeyAgreement, X3dhKeyAgreement};
use rtci_chat_crypto::{
    Aead, CryptoError, IdentityKeyPair, KeyAgreement, OneTimePreKey, PreKeyBundle, SharedSecret,
};
use rtci_chat_protocol::ProtocolError;
use rtci_chat_protocol::device::{DeviceEntry, DeviceList, LinkBundle};
use rtci_chat_protocol::padding::select_bucket;
use rtci_chat_protocol::prekey::{WireHandshakeInit, WirePreKeyBundle};
use serde_json::Value;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as XPub, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

// ── Vector helpers ─────────────────────────────────────────────────────────────

fn vector(name: &str) -> Value {
    vectors::load("RCP-002", name)
}

fn at<'a>(v: &'a Value, path: &[&str]) -> &'a Value {
    let mut cur = v;
    for p in path {
        cur = cur
            .get(*p)
            .unwrap_or_else(|| panic!("vector has no {}", path.join(".")));
    }
    cur
}

fn hex_at(v: &Value, path: &[&str]) -> Vec<u8> {
    hex::decode(at(v, path).as_str().expect("hex string")).expect("valid hex")
}

fn arr<const N: usize>(v: &Value, path: &[&str]) -> [u8; N] {
    hex_at(v, path)
        .try_into()
        .unwrap_or_else(|_| panic!("{} is not {N} bytes", path.join(".")))
}

fn u64_at(v: &Value, path: &[&str]) -> u64 {
    at(v, path).as_u64().expect("integer")
}

// ── The fixed keys of the vectors ──────────────────────────────────────────────

/// Bob's side as the vectors fix it: IK_b seed 0x42*32, SPK_b 0x43*32 (id 7), OPK_b 0x44*32
/// (id 9), PQSPK from d || z = 0x46*32 || 0x47*32 (id 3), PQOPK from 0x48*32 || 0x49*32 (id 11);
/// Alice's IK_a seed 0x41*32, EK_a 0x45*32, encapsulation randomness m = 0x4a*32.
struct Fixed {
    ik_a: IdentityKeyPair,
    ik_b: IdentityKeyPair,
    spk: SignedPreKey,
    opk: OneTimePreKeyPair,
    pqspk: PqSignedPreKey,
    pqopk: PqOneTimePreKeyPair,
}

const EK_A_SECRET: [u8; 32] = [0x45; 32];
const ENCAPS_M: [u8; 32] = [0x4a; 32];

fn seed_dz(d: u8, z: u8) -> [u8; 64] {
    let mut s = [0u8; 64];
    s[..32].fill(d);
    s[32..].fill(z);
    s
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

    /// The same keys as a classical bundle: `spk_sig` over `spk || spk_id`.
    fn classical_bundle(&self) -> PreKeyBundle {
        use ed25519_dalek::Signer;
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

/// The initiator's deterministic PQXDH on a vector case.
fn run_case(
    f: &Fixed,
    with_opk: bool,
    with_pqopk: bool,
) -> (SharedSecret, rtci_chat_crypto::PqxdhHeader, PqPreKeyBundle) {
    let bundle = f.bundle(with_opk, with_pqopk);
    let alice = PqxdhKeyAgreement {
        identity: IdentityKeyPair::from_secret_bytes(&f.ik_a.secret_bytes()),
    };
    let (sk, header) = alice
        .initiate_deterministic(&bundle, EK_A_SECRET, ENCAPS_M)
        .unwrap();
    (sk, header, bundle)
}

const CASES: [(&str, bool, bool); 4] = [
    ("one_time_pq_with_opk", true, true),
    ("one_time_pq_no_opk", false, true),
    ("last_resort_pq_with_opk", true, false),
    ("last_resort_pq_no_opk", false, false),
];

// ── §11.4, §11.5: the shared secret and the associated data (pqxdh.json) ───────

#[clause(
    "RCP-002-MUST-053",
    "RCP-002-MUST-054",
    "RCP-002-MUST-055",
    "RCP-002-MUST-007"
)]
#[test]
fn pqxdh_vectors_reproduce_sk_init_keys_ad_and_tag_in_all_four_cases() {
    let v = vector("pqxdh.json");
    let f = fixed();
    let e = at(&v, &["expected"]);
    assert_eq!(arr::<32>(e, &["ik_a"]), f.ik_a.public_key_bytes());
    assert_eq!(arr::<32>(e, &["ik_b"]), f.ik_b.public_key_bytes());
    assert_eq!(arr::<32>(e, &["spk_b"]), *f.spk.public_key.as_bytes());
    assert_eq!(arr::<32>(e, &["opk_b"]), *f.opk.public_key.as_bytes());
    assert_eq!(
        hex_at(e, &["pqspk_b"]),
        f.pqspk.public.as_bytes(),
        "PQSPK from d || z through ML-KEM.KeyGen_internal"
    );
    assert_eq!(hex_at(e, &["pqopk_b"]), f.pqopk.public.as_bytes());

    for (name, with_opk, with_pqopk) in CASES {
        let c = at(e, &["cases", name]);
        let (sk, header, bundle) = run_case(&f, with_opk, with_pqopk);
        assert_eq!(sk.0, arr::<32>(c, &["sk"]), "{name}: SK");
        assert_eq!(
            header.pq_ciphertext.as_bytes().to_vec(),
            hex_at(c, &["pq_ct"]),
            "{name}: pq_ct"
        );
        assert_eq!(
            header.x3dh.ephemeral_key,
            arr::<32>(e, &["ek_a"]),
            "{name}: EK_a"
        );
        assert_eq!(header.x3dh.identity_key, f.ik_a.public_key_bytes());
        assert_eq!(header.x3dh.signed_prekey_id, 7);
        assert_eq!(header.x3dh.one_time_prekey_id, with_opk.then_some(9));
        let pqspk_id_b = at(c, &["pqspk_id_b"]).as_u64().map(|n| n as u32);
        let pqopk_id_b = at(c, &["pqopk_id_b"]).as_u64().map(|n| n as u32);
        assert_eq!(header.pq_prekey.pqspk_id_b(), pqspk_id_b, "{name}");
        assert_eq!(header.pq_prekey.pqopk_id_b(), pqopk_id_b, "{name}");

        // The responder derives the same SK with the decapsulation key the init names.
        let pq_secret = if with_pqopk {
            &f.pqopk.secret
        } else {
            &f.pqspk.secret
        };
        let bob = PqxdhKeyAgreement {
            identity: IdentityKeyPair::from_secret_bytes(&f.ik_b.secret_bytes()),
        };
        let sk_b = bob
            .respond(
                &header,
                &f.spk.private_key,
                with_opk.then_some(&f.opk.private_key),
                pq_secret,
            )
            .unwrap();
        assert_eq!(sk_b.0, sk.0, "{name}: responder SK");
        // The classical derivation of the same DH values is another key (MUST-053).
        assert_ne!(sk.0, arr::<32>(c, &["classical_sk_same_dh_for_comparison"]));

        // init_key / init_iv (MUST-007) and the AD (MUST-055) give the vector's tag.
        let (init_key, init_iv) = init_key_iv(&sk).unwrap();
        assert_eq!(init_key, arr::<32>(c, &["init_key"]), "{name}: init_key");
        assert_eq!(init_iv, arr::<12>(c, &["init_iv"]), "{name}: init_iv");
        let pqpk = bundle.pq.key_for(header.pq_prekey).unwrap();
        let ad = handshake_ad_init(
            &f.ik_a.public_key_bytes(),
            &f.ik_b.public_key_bytes(),
            header.kem_id,
            pqpk,
            AEAD_ALGO_CHACHA20_POLY1305,
            &header.pq_ciphertext,
        );
        assert_eq!(ad, hex_at(c, &["ad"]), "{name}: AD");
        assert_eq!(ad.len(), PQ_HANDSHAKE_AD_LEN);
        // The layout of §11.5: the keys, the kem_id, the pre-key, the AEAD and the hash of
        // the ciphertext (the mutant that leaves any of them out fails here and above).
        assert_eq!(&ad[..32], &f.ik_a.public_key_bytes());
        assert_eq!(&ad[32..64], &f.ik_b.public_key_bytes());
        assert_eq!(ad[64], KEM_ID);
        assert_eq!(&ad[65..65 + ML_KEM_1024_EK_LEN], pqpk.as_bytes());
        assert_eq!(ad[65 + ML_KEM_1024_EK_LEN], AEAD_ALGO_CHACHA20_POLY1305);
        assert_eq!(
            &ad[66 + ML_KEM_1024_EK_LEN..],
            &Sha256::digest(header.pq_ciphertext.as_bytes())[..]
        );
        assert_eq!(u64_at(c, &["ad_len"]) as usize, ad.len());
        let tag = ChaCha20Poly1305Cipher::new(&init_key)
            .unwrap()
            .encrypt(&init_iv, b"", &ad)
            .unwrap();
        assert_eq!(tag, hex_at(c, &["empty_payload_ciphertext"]), "{name}: tag");
        // The response AD appends the ratchet key.
        let rk = [0x51u8; 32];
        let ad_r = handshake_ad_response(
            &f.ik_a.public_key_bytes(),
            &f.ik_b.public_key_bytes(),
            header.kem_id,
            pqpk,
            AEAD_ALGO_CHACHA20_POLY1305,
            &header.pq_ciphertext,
            &rk,
        );
        assert_eq!(&ad_r[..ad.len()], &ad[..]);
        assert_eq!(&ad_r[ad.len()..], &rk);
    }
}

/// The DH values and `ikm` of the vector, computed here from the seeds (RCP-002-MUST-032's
/// conversion), so that the implementation's `SK` is checked against the formula and not only
/// against itself.
#[clause("RCP-002-MUST-053")]
#[test]
fn pqxdh_ikm_is_the_x3dh_input_followed_by_the_kem_secret() {
    let v = vector("pqxdh.json");
    let f = fixed();
    let e = at(&v, &["expected"]);

    fn ed_to_x_secret(seed: &[u8; 32]) -> StaticSecret {
        let h = sha2::Sha512::digest(seed);
        let mut k = [0u8; 32];
        k.copy_from_slice(&h[..32]);
        k[0] &= 248;
        k[31] &= 127;
        k[31] |= 64;
        StaticSecret::from(k)
    }
    fn ed_to_x_public(pk: &[u8; 32]) -> XPub {
        use curve25519_dalek::edwards::CompressedEdwardsY;
        XPub::from(
            CompressedEdwardsY(*pk)
                .decompress()
                .unwrap()
                .to_montgomery()
                .to_bytes(),
        )
    }
    let ik_a_x = ed_to_x_secret(&[0x41; 32]);
    let ek_a = StaticSecret::from(EK_A_SECRET);
    let dh1 = ik_a_x.diffie_hellman(&f.spk.public_key);
    let dh2 = ek_a.diffie_hellman(&ed_to_x_public(&f.ik_b.public_key_bytes()));
    let dh3 = ek_a.diffie_hellman(&f.spk.public_key);
    let dh4 = ek_a.diffie_hellman(&f.opk.public_key);
    assert_eq!(*dh1.as_bytes(), arr::<32>(e, &["dh1"]));
    assert_eq!(*dh2.as_bytes(), arr::<32>(e, &["dh2"]));
    assert_eq!(*dh3.as_bytes(), arr::<32>(e, &["dh3"]));
    assert_eq!(*dh4.as_bytes(), arr::<32>(e, &["dh4"]));
    assert_eq!(
        *XPub::from(&ik_a_x).as_bytes(),
        arr::<32>(e, &["ik_a_x25519"])
    );

    for (name, with_opk, with_pqopk) in CASES {
        let c = at(e, &["cases", name]);
        let pqpk = if with_pqopk {
            &f.pqopk.public
        } else {
            &f.pqspk.public
        };
        let (ct, ss) = pqpk.encapsulate_with_m(&ENCAPS_M).unwrap();
        assert_eq!(ct.as_bytes().to_vec(), hex_at(c, &["pq_ct"]));
        assert_eq!(ss.0, arr::<32>(c, &["ss"]), "{name}: SS");
        let mut ikm = vec![0xFFu8; 32];
        ikm.extend_from_slice(dh1.as_bytes());
        ikm.extend_from_slice(dh2.as_bytes());
        ikm.extend_from_slice(dh3.as_bytes());
        if with_opk {
            ikm.extend_from_slice(dh4.as_bytes());
        }
        ikm.extend_from_slice(&ss.0);
        assert_eq!(ikm, hex_at(c, &["ikm"]), "{name}: ikm");
        let sk = hkdf_sha256_fixed::<32>(&[0u8; 32], &ikm, PQXDH_INFO).unwrap();
        assert_eq!(sk, arr::<32>(c, &["sk"]), "{name}: SK from the formula");
        let (sk_impl, _, _) = run_case(&f, with_opk, with_pqopk);
        assert_eq!(
            sk_impl.0, sk,
            "{name}: the implementation's SK is the formula's"
        );
    }
}

#[clause("RCP-002-MUST-054", "RCP-002-MUST-057")]
#[test]
fn implicit_rejection_fails_the_handshake_aead_not_the_decapsulation() {
    let f = fixed();
    let (sk, header, bundle) = run_case(&f, true, true);
    let bob = PqxdhKeyAgreement {
        identity: IdentityKeyPair::from_secret_bytes(&f.ik_b.secret_bytes()),
    };
    // Bob decapsulates with the last-resort key where the init names the one-time key (or
    // holds a stale copy): ML-KEM gives an unrelated secret, never an error.
    let sk_wrong = bob
        .respond(
            &header,
            &f.spk.private_key,
            Some(&f.opk.private_key),
            &f.pqspk.secret,
        )
        .unwrap();
    assert_ne!(sk_wrong.0, sk.0);
    // ... and the check is the initial payload's AEAD (§5.3 step 4).
    let pqpk = bundle.pq.key_for(header.pq_prekey).unwrap();
    let ad = handshake_ad_init(
        &f.ik_a.public_key_bytes(),
        &f.ik_b.public_key_bytes(),
        header.kem_id,
        pqpk,
        AEAD_ALGO_CHACHA20_POLY1305,
        &header.pq_ciphertext,
    );
    let (k, iv) = init_key_iv(&sk).unwrap();
    let ct = ChaCha20Poly1305Cipher::new(&k)
        .unwrap()
        .encrypt(&iv, b"hello", &ad)
        .unwrap();
    let (k2, iv2) = init_key_iv(&sk_wrong).unwrap();
    assert!(matches!(
        ChaCha20Poly1305Cipher::new(&k2)
            .unwrap()
            .decrypt(&iv2, &ct, &ad),
        Err(CryptoError::DecryptionFailed)
    ));
    let (k, iv) = init_key_iv(&sk).unwrap();
    assert_eq!(
        ChaCha20Poly1305Cipher::new(&k)
            .unwrap()
            .decrypt(&iv, &ct, &ad)
            .unwrap(),
        b"hello"
    );
}

#[clause("RCP-002-MUST-054")]
#[test]
fn an_encapsulation_key_that_fails_the_fips_203_check_is_refused_before_encapsulating() {
    let f = fixed();
    let mut bundle = f.bundle(false, false);
    // A coefficient of 0xFFF >= q in the last-resort key, re-signed by Bob so that only the
    // modulus check can refuse it.
    bundle.pq.pqspk.0[0] = 0xFF;
    bundle.pq.pqspk.0[1] |= 0x0F;
    let bad_pqspk = PqSignedPreKey {
        id: 3,
        secret: MlKemDecapsulationKey::from_seed(&[0; 64]),
        public: bundle.pq.pqspk.clone(),
    };
    bundle.signed_prekey_sig =
        sign_prekeys_v2(&f.ik_b.signing_key, &bundle.signed_prekey, 7, &bad_pqspk);
    bundle.verify().unwrap();
    let alice = PqxdhKeyAgreement {
        identity: IdentityKeyPair::generate(),
    };
    assert!(matches!(
        alice.initiate(&bundle),
        Err(CryptoError::InvalidEncapsulationKey)
    ));
    assert!(matches!(
        bundle.pq.pqspk.check(),
        Err(CryptoError::InvalidEncapsulationKey)
    ));
    // The ciphertext's type check (FIPS 203 §7.3).
    assert!(MlKemCiphertext::from_slice(&[0u8; ML_KEM_1024_CT_LEN - 1]).is_err());
    assert!(MlKemEncapsulationKey::from_slice(&[0u8; ML_KEM_1024_EK_LEN + 1]).is_err());
}

// ── §11.2: signatures (pq_prekey_signatures.json) ─────────────────────────────

#[clause("RCP-002-MUST-050", "RCP-002-MUST-051", "RCP-002-MUST-052")]
#[test]
fn prekey_signature_vectors_reproduce_both_inputs_and_signatures() {
    let v = vector("pq_prekey_signatures.json");
    let f = fixed();
    let e = at(&v, &["expected"]);
    assert_eq!(arr::<32>(e, &["ik_b"]), f.ik_b.public_key_bytes());
    assert_eq!(arr::<32>(e, &["spk_b"]), *f.spk.public_key.as_bytes());

    let v2 = prekeys_v2_input(f.spk.public_key.as_bytes(), 7, KEM_ID, 3, &f.pqspk.public);
    assert_eq!(v2.len(), PREKEYS_V2_INPUT_LEN);
    assert_eq!(u64_at(e, &["prekeys_v2_input_len"]) as usize, v2.len());
    assert_eq!(
        v2[..60].to_vec(),
        hex_at(e, &["prekeys_v2_input_prefix_60_bytes"])
    );
    assert_eq!(
        Sha256::digest(&v2).to_vec(),
        hex_at(e, &["prekeys_v2_input_sha256"])
    );
    assert_eq!(
        f.spk.signature.to_vec(),
        hex_at(e, &["spk_sig_v2"]),
        "spk_sig over prekeys_v2_input"
    );

    let v1 = prekeys_v1_input(f.spk.public_key.as_bytes(), 7);
    assert_eq!(v1.to_vec(), hex_at(e, &["prekeys_v1_input"]));
    assert_eq!(
        f.classical_bundle().signed_prekey_sig,
        hex_at(e, &["spk_sig_v1_classical"])
    );

    let o = pqopk_signature_input(KEM_ID, 11, &f.pqopk.public);
    assert_eq!(o.len(), PQOPK_INPUT_LEN);
    assert_eq!(u64_at(e, &["pqopk_input_len"]) as usize, o.len());
    assert_eq!(o[..22].to_vec(), hex_at(e, &["pqopk_input_prefix"]));
    assert_eq!(
        Sha256::digest(&o).to_vec(),
        hex_at(e, &["pqopk_input_sha256"])
    );
    assert_eq!(f.pqopk.signature.to_vec(), hex_at(e, &["pqopk_sig"]));

    // The verifier accepts the bundle and refuses it when any signature is off.
    let bundle = f.bundle(true, true);
    bundle.verify().unwrap();
    let mut bad = bundle.clone();
    bad.signed_prekey_sig[0] ^= 1;
    assert!(bad.verify().is_err(), "spk_sig");
    let mut bad = bundle.clone();
    bad.pq.pqopks[0].sig[0] ^= 1;
    assert!(bad.verify().is_err(), "pqopks[0].sig");
    let mut bad = bundle.clone();
    bad.pq.pqspk_id += 1;
    assert!(bad.verify().is_err(), "pqspk_id is under spk_sig");
    let mut bad = bundle.clone();
    bad.pq.pqopks[0].id += 1;
    assert!(bad.verify().is_err(), "the PQOPK id is under its signature");
}

/// RCP-002-MUST-049, MUST-052, MUST-064 (v0.14): the bundle's `kem_id` is on the wire, a
/// value this version does not define is refused before the keys are read, and the value is
/// under both signatures (the verifier builds the inputs from the bundle's `kem_id`).
#[clause("RCP-002-MUST-049", "RCP-002-MUST-052", "RCP-002-MUST-064")]
#[test]
fn a_bundle_names_its_kem_and_the_id_is_refused_when_unknown_and_signed_when_known() {
    let f = fixed();
    let bundle = f.bundle(true, true);
    assert_eq!(bundle.pq.kem_id, KEM_ID);
    bundle.verify().unwrap();

    // The retired ML-KEM-768 id and an unassigned one: refused by the verifier ...
    for id in [0x01u8, 0x03, 0xff] {
        let mut other = bundle.clone();
        other.pq.kem_id = id;
        assert!(
            matches!(
                other.verify(),
                Err(CryptoError::UnknownAlgorithm { what: "bundle kem_id", id: got }) if got == id
            ),
            "kem_id {id:#04x}"
        );
        // ... and by the decoder, before the keys are looked at.
        let mut wire = WirePreKeyBundle::from_post_quantum(&other)
            .to_cbor()
            .unwrap();
        let _ = &mut wire;
        assert!(matches!(
            WirePreKeyBundle::from_cbor(&wire).unwrap().into_kind(),
            Err(ProtocolError::UnknownAlgorithm { what: "bundle kem_id", id: got }) if got == id
        ));
    }

    // The id is in both signature inputs, so even a verifier of a later version that knew
    // another id would find that this bundle's signatures were not made for it.
    let spk = f.spk.public_key.as_bytes();
    let under_other = prekeys_v2_input(spk, 7, 0x03, 3, &f.pqspk.public);
    assert_ne!(
        under_other,
        prekeys_v2_input(spk, 7, KEM_ID, 3, &f.pqspk.public)
    );
    assert_eq!(
        under_other[55], 0x03,
        "kem_id follows label, spk and spk_id"
    );
    assert!(
        f.ik_b
            .verifying_key()
            .verify_strict(
                &under_other,
                &ed25519_dalek::Signature::from_bytes(&f.spk.signature)
            )
            .is_err()
    );
    let opk_under_other = pqopk_signature_input(0x03, 11, &f.pqopk.public);
    assert_eq!(opk_under_other[17], 0x03);
    assert!(
        f.ik_b
            .verifying_key()
            .verify_strict(
                &opk_under_other,
                &ed25519_dalek::Signature::from_bytes(&f.pqopk.signature)
            )
            .is_err()
    );
    // The wire bundle carries it as its own key, before pqspk.
    let cbor = WirePreKeyBundle::from_post_quantum(&bundle)
        .to_cbor()
        .unwrap();
    let map: ciborium::Value = ciborium::from_reader(&cbor[..]).unwrap();
    let ciborium::Value::Map(entries) = map else {
        panic!("a map")
    };
    let keys: Vec<&str> = entries.iter().filter_map(|(k, _)| k.as_text()).collect();
    assert_eq!(
        keys,
        [
            "ik", "spk", "spk_id", "spk_sig", "opks", "kem_id", "pqspk", "pqspk_id", "pqopks"
        ]
    );
    assert_eq!(
        entries[5].1,
        ciborium::Value::Integer(i64::from(KEM_ID).into())
    );
}

/// RCP-002-MUST-055 (v0.14), MUST-056: a post-quantum `HandshakeInit` carries `kem_id`, and
/// its associated data binds `kem_id`, `aead_algo` and `pq_ct` with the keys and the pre-key:
/// a party on the path that changes any of them makes the initial payload fail to
/// authenticate, even when the changed value is one the responder accepts (`aead_algo`
/// 0x00 and 0x01 are both ChaCha20-Poly1305; security review L-7).
#[clause("RCP-002-MUST-055", "RCP-002-MUST-056", "RCP-002-MUST-064")]
#[test]
fn the_init_binds_its_aead_algo_kem_id_and_ciphertext_into_the_associated_data() {
    let f = fixed();
    let (sk, header, bundle) = run_case(&f, true, true);
    assert_eq!(header.kem_id, KEM_ID);
    let pqpk = bundle.pq.key_for(header.pq_prekey).unwrap();
    let (ik_a, ik_b) = (f.ik_a.public_key_bytes(), f.ik_b.public_key_bytes());
    let ad = |kem_id: u8, aead_algo: u8, ct: &MlKemCiphertext| {
        handshake_ad_init(&ik_a, &ik_b, kem_id, pqpk, aead_algo, ct)
    };
    let genuine = ad(KEM_ID, AEAD_ALGO_CHACHA20_POLY1305, &header.pq_ciphertext);
    let (key, iv) = init_key_iv(&sk).unwrap();
    let cipher = ChaCha20Poly1305Cipher::new(&key).unwrap();
    let ct = cipher.encrypt(&iv, b"", &genuine).unwrap();
    cipher.decrypt(&iv, &ct, &genuine).unwrap();

    // aead_algo rewritten to the other accepted value: another AD, no authentication.
    let other_aead = ad(KEM_ID, 0x00, &header.pq_ciphertext);
    assert_ne!(other_aead, genuine);
    assert!(cipher.decrypt(&iv, &ct, &other_aead).is_err());
    // kem_id rewritten (what a verifier of a later version with two KEMs would compute).
    let other_kem = ad(0x03, AEAD_ALGO_CHACHA20_POLY1305, &header.pq_ciphertext);
    assert_ne!(other_kem, genuine);
    assert!(cipher.decrypt(&iv, &ct, &other_kem).is_err());
    // pq_ct rewritten: its hash is in the AD, whatever the KEM makes of the ciphertext.
    let mut other_ct = header.pq_ciphertext.clone();
    other_ct.0[0] ^= 1;
    let other_ct_ad = ad(KEM_ID, AEAD_ALGO_CHACHA20_POLY1305, &other_ct);
    assert_ne!(other_ct_ad, genuine);
    assert!(cipher.decrypt(&iv, &ct, &other_ct_ad).is_err());

    // The classical AD binds aead_algo too (65 bytes).
    let classical = handshake_ad_classical(&ik_a, &ik_b, AEAD_ALGO_CHACHA20_POLY1305);
    assert_eq!(classical.len(), CLASSICAL_HANDSHAKE_AD_LEN);
    assert_eq!(&classical[..32], &ik_a);
    assert_eq!(&classical[32..64], &ik_b);
    assert_eq!(classical[64], AEAD_ALGO_CHACHA20_POLY1305);
    assert_ne!(classical, handshake_ad_classical(&ik_a, &ik_b, 0x00));

    // On the wire the init carries kem_id before the pre-key ids, and a responder refuses
    // an init whose kem_id it does not know before anything else (MUST-056, MUST-064).
    let init =
        WireHandshakeInit::post_quantum(&header, &[0u8; 16], &ct, AEAD_ALGO_CHACHA20_POLY1305);
    let decoded = WireHandshakeInit::from_cbor(&init.to_cbor().unwrap()).unwrap();
    let (kem_id, which, ct_back) = decoded.pq().unwrap().unwrap();
    assert_eq!((kem_id, which), (KEM_ID, header.pq_prekey));
    assert_eq!(ct_back, header.pq_ciphertext);
    let map: ciborium::Value = ciborium::from_reader(&init.to_cbor().unwrap()[..]).unwrap();
    let ciborium::Value::Map(mut entries) = map else {
        panic!("a map")
    };
    let keys: Vec<&str> = entries.iter().filter_map(|(k, _)| k.as_text()).collect();
    assert_eq!(
        &keys[7..],
        ["aead_algo", "kem_id", "pqspk_id_b", "pqopk_id_b", "pq_ct"]
    );
    for (k, v) in entries.iter_mut() {
        if k.as_text() == Some("kem_id") {
            *v = ciborium::Value::Integer(1.into());
        }
    }
    let mut rewritten = Vec::new();
    ciborium::into_writer(&ciborium::Value::Map(entries), &mut rewritten).unwrap();
    assert!(matches!(
        WireHandshakeInit::from_cbor(&rewritten).unwrap().pq(),
        Err(ProtocolError::UnknownAlgorithm {
            what: "HandshakeInit kem_id",
            id: 0x01
        })
    ));
}

#[clause("RCP-002-MUST-052", "RCP-002-MUST-004")]
#[test]
fn a_bundle_whose_pq_fields_were_stripped_does_not_verify_as_classical() {
    let f = fixed();
    let bundle = f.bundle(true, true);
    // What a relay that removes pqspk, pqspk_id and pqopks produces.
    let stripped = PreKeyBundle {
        identity_key: bundle.identity_key,
        signed_prekey: bundle.signed_prekey,
        signed_prekey_id: bundle.signed_prekey_id,
        signed_prekey_sig: bundle.signed_prekey_sig.to_vec(),
        one_time_prekeys: bundle.one_time_prekeys.clone(),
    };
    let alice = X3dhKeyAgreement {
        identity: IdentityKeyPair::generate(),
    };
    assert!(
        alice.initiate(&stripped).is_err(),
        "a v2 signature does not verify over spk || spk_id"
    );
    // Through the wire: the stripped map decodes as a classical bundle and is then refused.
    let mut wire = WirePreKeyBundle::from_post_quantum(&bundle);
    let full = wire.to_cbor().unwrap();
    wire = WirePreKeyBundle::from_cbor(&full).unwrap();
    assert!(wire.is_post_quantum());
    let stripped_wire = WirePreKeyBundle::from_classical(&stripped);
    let kind = WirePreKeyBundle::from_cbor(&stripped_wire.to_cbor().unwrap())
        .unwrap()
        .into_kind()
        .unwrap();
    match kind {
        PreKeyBundleKind::Classical(b) => assert!(alice.initiate(&b).is_err()),
        PreKeyBundleKind::PostQuantum(_) => panic!("stripped bundle has no PQ fields"),
    }
    // The genuine classical bundle of the same keys does verify: the owner signed it so.
    alice.initiate(&f.classical_bundle()).unwrap();
}

// ── §11.1, §11.3: wire shapes and sizes (pq_bundle.json) ──────────────────────

#[clause("RCP-002-MUST-049", "RCP-002-MUST-056")]
#[test]
fn bundle_and_init_cbor_match_the_vector_and_land_in_the_stated_buckets() {
    let v = vector("pq_bundle.json");
    let f = fixed();
    let e = at(&v, &["expected"]);

    let bundle = f.bundle(true, true);
    let pq_cbor = WirePreKeyBundle::from_post_quantum(&bundle)
        .to_cbor()
        .unwrap();
    assert_eq!(
        pq_cbor,
        hex_at(e, &["pq_bundle_cbor"]),
        "post-quantum bundle CBOR"
    );
    assert_eq!(pq_cbor.len(), u64_at(e, &["pq_bundle_len"]) as usize);
    let cl_cbor = WirePreKeyBundle::from_classical(&f.classical_bundle())
        .to_cbor()
        .unwrap();
    assert_eq!(
        cl_cbor,
        hex_at(e, &["classical_bundle_cbor"]),
        "classical bundle CBOR"
    );
    assert_eq!(cl_cbor.len(), u64_at(e, &["classical_bundle_len"]) as usize);
    assert_eq!(
        pq_cbor.len() - cl_cbor.len(),
        u64_at(e, &["bundle_growth_with_pqspk_and_one_pqopk"]) as usize
    );
    // Each further PQOPK adds one map entry.
    let mut two = bundle.clone();
    two.pq.pqopks.push(f.pqopk.published());
    let two_cbor = WirePreKeyBundle::from_post_quantum(&two).to_cbor().unwrap();
    assert_eq!(
        two_cbor.len() - pq_cbor.len(),
        u64_at(e, &["each_additional_pqopk_bytes"]) as usize
    );

    // Decoding gives the kinds back, and the post-quantum one verifies.
    match WirePreKeyBundle::from_cbor(&pq_cbor)
        .unwrap()
        .into_kind()
        .unwrap()
    {
        PreKeyBundleKind::PostQuantum(b) => {
            b.verify().unwrap();
            assert_eq!(b.pq.pqspk, bundle.pq.pqspk);
            assert_eq!(b.pq.pqopks, bundle.pq.pqopks);
        }
        PreKeyBundleKind::Classical(_) => panic!("decoded as classical"),
    }
    assert!(
        !WirePreKeyBundle::from_cbor(&cl_cbor)
            .unwrap()
            .into_kind()
            .unwrap()
            .is_post_quantum()
    );

    // The HandshakeInit of case one_time_pq_with_opk, zero nonce and a 16-byte zero
    // ciphertext (the vector's size stand-in).
    let (_, header, _) = run_case(&f, true, true);
    let pq_init = WireHandshakeInit::post_quantum(&header, &[0u8; 16], &[0u8; 16], 0x01);
    let pq_init_cbor = pq_init.to_cbor().unwrap();
    assert_eq!(
        pq_init_cbor,
        hex_at(e, &["pq_handshake_init_cbor"]),
        "HandshakeInit CBOR"
    );
    assert_eq!(
        pq_init_cbor.len(),
        u64_at(e, &["pq_handshake_init_len"]) as usize
    );
    let cl_init_cbor = WireHandshakeInit::classical(&header.x3dh, &[0u8; 16], &[0u8; 16], 0x01)
        .to_cbor()
        .unwrap();
    assert_eq!(
        cl_init_cbor.len(),
        u64_at(e, &["classical_handshake_init_len"]) as usize
    );
    assert_eq!(
        pq_init_cbor.len() - cl_init_cbor.len(),
        u64_at(e, &["handshake_init_growth"]) as usize
    );
    let decoded = WireHandshakeInit::from_cbor(&pq_init_cbor).unwrap();
    let h2 = decoded.pqxdh_header().unwrap().unwrap();
    assert_eq!(h2.pq_prekey, PqPreKeyRef::OneTime(11));
    assert_eq!(h2.pq_ciphertext, header.pq_ciphertext);
    assert!(
        WireHandshakeInit::from_cbor(&cl_init_cbor)
            .unwrap()
            .pq()
            .unwrap()
            .is_none()
    );

    // The sizes against the buckets of RCP-001 §3.6 (RCP-002 §11.1, §11.3): the classical
    // bundle and init fit the 256 bucket, the post-quantum ones the 4096 one; the largest
    // bundle (four PQOPKs, eight classical OPKs) is 8710 bytes with ML-KEM-1024, under 9 KiB,
    // inside the 16384 bucket.
    assert_eq!(select_bucket(cl_cbor.len()), Some(256));
    assert_eq!(select_bucket(pq_cbor.len()), Some(4096));
    assert_eq!(select_bucket(cl_init_cbor.len()), Some(256));
    assert_eq!(select_bucket(pq_init_cbor.len()), Some(4096));
    let mut largest = bundle.clone();
    for id in 12..15 {
        largest
            .pq
            .pqopks
            .push(PqOneTimePreKeyPair::generate(id, &f.ik_b).published());
    }
    for id in 100..107 {
        let o = OneTimePreKeyPair::generate(id);
        largest.one_time_prekeys.push(OneTimePreKey {
            id,
            key: *o.public_key.as_bytes(),
        });
    }
    assert_eq!(largest.pq.pqopks.len(), MAX_PQOPKS_PER_BUNDLE);
    let largest_cbor = WirePreKeyBundle::from_post_quantum(&largest)
        .to_cbor()
        .unwrap();
    // RCP-002 v0.14 §11.1: 8718 bytes with the kem_id (8710 before it).
    assert_eq!(largest_cbor.len(), 8718);
    assert!(largest_cbor.len() < 9 * 1024, "{}", largest_cbor.len());
    assert_eq!(select_bucket(largest_cbor.len()), Some(16384));
}

#[clause("RCP-002-MUST-049")]
#[test]
fn a_bundle_with_some_of_the_pq_fields_or_too_many_pqopks_is_malformed() {
    let f = fixed();
    let bundle = f.bundle(true, true);
    let full: ciborium::Value = ciborium::from_reader(
        &WirePreKeyBundle::from_post_quantum(&bundle)
            .to_cbor()
            .unwrap()[..],
    )
    .unwrap();
    let ciborium::Value::Map(entries) = full else {
        panic!("a map")
    };
    let without = |key: &str| -> Vec<u8> {
        let m = ciborium::Value::Map(
            entries
                .iter()
                .filter(|(k, _)| k.as_text() != Some(key))
                .cloned()
                .collect(),
        );
        let mut out = Vec::new();
        ciborium::into_writer(&m, &mut out).unwrap();
        out
    };
    for key in ["kem_id", "pqspk", "pqspk_id", "pqopks"] {
        let err = WirePreKeyBundle::from_cbor(&without(key))
            .unwrap()
            .into_kind();
        assert!(err.is_err(), "bundle without {key} must be rejected");
    }
    // Five one-time PQ pre-keys.
    let mut five = bundle.clone();
    for id in 12..16 {
        five.pq
            .pqopks
            .push(PqOneTimePreKeyPair::generate(id, &f.ik_b).published());
    }
    let five_cbor = WirePreKeyBundle::from_post_quantum(&five)
        .to_cbor()
        .unwrap();
    assert!(
        WirePreKeyBundle::from_cbor(&five_cbor)
            .unwrap()
            .into_kind()
            .is_err()
    );
    assert!(five.verify().is_err());
    // A key of another length, the last-resort one or a one-time one: among them the
    // ML-KEM-768 size of RCP-002 v0.11 (1184 bytes), which is refused, not truncated or padded.
    for len in [1184, 1567, 1569] {
        let mut m = entries.clone();
        for (k, v) in m.iter_mut() {
            if k.as_text() == Some("pqspk") {
                *v = ciborium::Value::Bytes(vec![0u8; len]);
            }
        }
        let mut out = Vec::new();
        ciborium::into_writer(&ciborium::Value::Map(m), &mut out).unwrap();
        assert!(
            WirePreKeyBundle::from_cbor(&out)
                .unwrap()
                .into_kind()
                .is_err(),
            "pqspk of {len} bytes"
        );

        let mut m = entries.clone();
        for (k, v) in m.iter_mut() {
            if k.as_text() == Some("pqopks") {
                let ciborium::Value::Array(opks) = v else {
                    panic!("an array")
                };
                let ciborium::Value::Map(opk) = &mut opks[0] else {
                    panic!("a map")
                };
                for (ok, ov) in opk.iter_mut() {
                    if ok.as_text() == Some("key") {
                        *ov = ciborium::Value::Bytes(vec![0u8; len]);
                    }
                }
            }
        }
        let mut out = Vec::new();
        ciborium::into_writer(&ciborium::Value::Map(m), &mut out).unwrap();
        assert!(
            WirePreKeyBundle::from_cbor(&out)
                .unwrap()
                .into_kind()
                .is_err(),
            "pqopks[0].key of {len} bytes"
        );
    }
}

#[clause("RCP-002-MUST-056")]
#[test]
fn an_init_with_both_ids_or_no_id_or_a_short_ciphertext_is_malformed() {
    let f = fixed();
    let (_, header, _) = run_case(&f, true, true);
    let init = WireHandshakeInit::post_quantum(&header, &[0u8; 16], &[0u8; 16], 0x01);
    let full: ciborium::Value = ciborium::from_reader(&init.to_cbor().unwrap()[..]).unwrap();
    let ciborium::Value::Map(entries) = full else {
        panic!("a map")
    };
    type Entries = Vec<(ciborium::Value, ciborium::Value)>;
    let edit = |f: &dyn Fn(&mut Entries)| -> Vec<u8> {
        let mut m = entries.clone();
        f(&mut m);
        let mut out = Vec::new();
        ciborium::into_writer(&ciborium::Value::Map(m), &mut out).unwrap();
        out
    };
    let set = |m: &mut Entries, key: &str, v: ciborium::Value| {
        for (k, val) in m.iter_mut() {
            if k.as_text() == Some(key) {
                *val = v.clone();
            }
        }
    };
    // Both ids set.
    let both = edit(&|m| set(m, "pqspk_id_b", ciborium::Value::Integer(3.into())));
    assert!(WireHandshakeInit::from_cbor(&both).unwrap().pq().is_err());
    // Both null.
    let none = edit(&|m| set(m, "pqopk_id_b", ciborium::Value::Null));
    assert!(WireHandshakeInit::from_cbor(&none).unwrap().pq().is_err());
    // A ciphertext of another length, the ML-KEM-768 one (1088 bytes) among them.
    for len in [1088, 1567, 1569] {
        let short = edit(&|m| set(m, "pq_ct", ciborium::Value::Bytes(vec![0u8; len])));
        assert!(
            WireHandshakeInit::from_cbor(&short).unwrap().pq().is_err(),
            "pq_ct of {len} bytes"
        );
    }
    // Some but not all of the fields.
    let partial = edit(&|m| m.retain(|(k, _)| k.as_text() != Some("pq_ct")));
    assert!(
        WireHandshakeInit::from_cbor(&partial)
            .unwrap()
            .pq()
            .is_err()
    );
    // The genuine one.
    assert!(
        WireHandshakeInit::from_cbor(&init.to_cbor().unwrap())
            .unwrap()
            .pq()
            .unwrap()
            .is_some()
    );
}

/// End to end through the device handshake (RCP-014 §9.2): an init whose `aead_algo` a party
/// on the path rewrote to the other accepted value (0x00 and 0x01 both name
/// ChaCha20-Poly1305) is refused by the responder, because the byte is under the handshake's
/// associated data (RCP-002-MUST-055, v0.14; security review L-7). The genuine init is then
/// still accepted: a failing init spends nothing (MUST-063). A build whose AD leaves
/// `aead_algo` out accepts the rewritten init and fails here.
#[clause("RCP-002-MUST-055", "RCP-002-MUST-063")]
#[test]
fn a_responder_refuses_an_init_whose_aead_algo_was_rewritten_on_the_path() {
    use rtci_chat_core::device::{OwnDevice, handshake};
    use rtci_chat_core::session::SessionKey;
    let (alice, _) = OwnDevice::create_account(1_000, Some("alice".into())).unwrap();
    let (mut bob, _) = OwnDevice::create_account(1_000, Some("bob".into())).unwrap();
    let bob_ak = bob.account_key_copy().unwrap().public_key_bytes();
    let bundle = bob.bundle();
    assert!(bundle.is_post_quantum());
    let to = SessionKey::device(bob.peer_id(), bob.device_id());
    let (_pending, init) = handshake::initiate(
        &alice,
        to,
        &bundle,
        &bob_ak,
        PqPolicy::Required,
        Some(true),
        1_000,
    )
    .unwrap();
    let from = SessionKey::device(alice.peer_id(), alice.device_id());
    // The path rewrites aead_algo 0x01 to 0x00 and nothing else.
    let mut wire = WireHandshakeInit::from_cbor(&init).unwrap();
    assert_eq!(wire.aead_algo, AEAD_ALGO_CHACHA20_POLY1305);
    wire.aead_algo = 0x00;
    let rewritten = wire.to_cbor().unwrap();
    let err = match handshake::respond(&mut bob, from, &rewritten, 1_000) {
        Ok(_) => panic!("an init whose aead_algo was rewritten on the path was accepted"),
        Err(e) => e.to_string(),
    };
    assert!(
        err.contains("does not verify"),
        "refused as a failed AEAD, not as malformed: {err}"
    );
    // The genuine init is accepted after the failed one.
    handshake::respond(&mut bob, from, &init, 1_000).unwrap();
}

// ── §11.6, §11.7: downgrade rules ─────────────────────────────────────────────

#[clause("RCP-002-MUST-058", "RCP-002-MUST-057")]
#[test]
fn a_classical_init_against_a_post_quantum_bundle_is_refused() {
    assert!(matches!(
        responder_session_kind(false, true),
        Err(CryptoError::ClassicalInitAgainstPostQuantumBundle)
    ));
    assert_eq!(
        responder_session_kind(true, true).unwrap(),
        SessionKind::PostQuantum
    );
    assert_eq!(
        responder_session_kind(false, false).unwrap(),
        SessionKind::Classical
    );
    // A post-quantum init naming an SPK that was never published with PQ keys names a PQ
    // pre-key the responder does not have (MUST-057).
    assert!(responder_session_kind(true, false).is_err());
}

#[clause("RCP-002-MUST-059", "RCP-002-MUST-060")]
#[test]
fn policy_decides_only_for_a_classical_bundle() {
    for policy in [PqPolicy::Required, PqPolicy::Allowed] {
        for listed in [None, Some(false), Some(true)] {
            assert_eq!(
                initiator_session_kind(true, policy, listed).unwrap(),
                SessionKind::PostQuantum,
                "a verified post-quantum bundle always runs PQXDH"
            );
        }
    }
    assert!(matches!(
        initiator_session_kind(false, PqPolicy::Required, None),
        Err(CryptoError::PostQuantumRequired)
    ));
    assert!(matches!(
        initiator_session_kind(false, PqPolicy::Required, Some(false)),
        Err(CryptoError::PostQuantumRequired)
    ));
    assert_eq!(
        initiator_session_kind(false, PqPolicy::Allowed, None).unwrap(),
        SessionKind::Classical,
        "under `allowed` the session is recorded as classical"
    );
    assert_eq!(
        PqPolicy::default(),
        PqPolicy::Required,
        "the RECOMMENDED default"
    );
    // A PQ bundle cannot be fed to X3DH: the classical path refuses its signature.
    let f = fixed();
    let bundle = f.bundle(true, true);
    let as_classical = PreKeyBundle {
        identity_key: bundle.identity_key,
        signed_prekey: bundle.signed_prekey,
        signed_prekey_id: bundle.signed_prekey_id,
        signed_prekey_sig: bundle.signed_prekey_sig.to_vec(),
        one_time_prekeys: bundle.one_time_prekeys.clone(),
    };
    assert!(
        X3dhKeyAgreement {
            identity: IdentityKeyPair::generate()
        }
        .initiate(&as_classical)
        .is_err()
    );
}

#[clause("RCP-002-MUST-061", "RCP-014-MUST-111")]
#[test]
fn a_device_listed_pq_is_never_accepted_classical_and_the_flag_is_signed() {
    assert!(matches!(
        initiator_session_kind(false, PqPolicy::Allowed, Some(true)),
        Err(CryptoError::DeviceListedPostQuantum)
    ));
    assert!(matches!(
        initiator_session_kind(false, PqPolicy::Required, Some(true)),
        Err(CryptoError::DeviceListedPostQuantum)
    ));

    // The `pq` flag is bit 1 of the entry's flags byte in the signing input, and is written
    // only when true, so lists without it are byte for byte what v0.1 made.
    let ak = IdentityKeyPair::from_secret_bytes(&[1; 32]);
    let dk = DeviceKeyPair::from_secret_bytes(&[2; 32]);
    let plain = DeviceEntry::new(dk.public_key_bytes(), None, 100, true);
    let pq = plain.clone().with_pq(true);
    assert_eq!(plain.flags(), 0b01);
    assert_eq!(pq.flags(), 0b11);
    let l_plain = DeviceList::first(&ak, 100, plain).unwrap();
    let l_pq = DeviceList::first(&ak, 100, pq).unwrap();
    let in_plain = l_plain.signing_input().unwrap();
    let in_pq = l_pq.signing_input().unwrap();
    assert_eq!(in_plain.len(), in_pq.len());
    let diff: Vec<usize> = (0..in_plain.len())
        .filter(|i| in_plain[*i] != in_pq[*i])
        .collect();
    assert_eq!(diff.len(), 1, "exactly the flags byte differs");
    assert_eq!(in_plain[diff[0]], 0b01);
    assert_eq!(in_pq[diff[0]], 0b11);
    assert_ne!(l_plain.sig, l_pq.sig);
    let cbor_plain = l_plain.to_cbor().unwrap();
    let cbor_pq = l_pq.to_cbor().unwrap();
    assert!(
        !cbor_plain.windows(2).any(|w| w == b"pq"),
        "no `pq` key when false"
    );
    assert!(cbor_pq.windows(2).any(|w| w == b"pq"));
    let back = DeviceList::from_cbor(&cbor_pq).unwrap();
    back.verify(&ak.public_key_bytes()).unwrap();
    assert!(back.devices[0].pq);
    let back = DeviceList::from_cbor(&cbor_plain).unwrap();
    back.verify(&ak.public_key_bytes()).unwrap();
    assert!(!back.devices[0].pq);
    // The flag cannot be flipped on the wire: the signature covers it.
    let mut forged = DeviceList::from_cbor(&cbor_plain).unwrap();
    forged.devices[0].pq = true;
    assert!(forged.verify(&ak.public_key_bytes()).is_err());
}

#[clause("RCP-002-SHOULD-013")]
#[test]
fn a_one_time_pq_prekey_is_used_when_the_bundle_has_one() {
    let f = fixed();
    let with = f.bundle(false, true);
    assert_eq!(with.pq.choose().0, PqPreKeyRef::OneTime(11));
    let without = f.bundle(false, false);
    assert_eq!(without.pq.choose().0, PqPreKeyRef::LastResort(3));
    assert_eq!(
        with.pq.key_for(PqPreKeyRef::OneTime(11)),
        Some(&f.pqopk.public)
    );
    assert_eq!(
        with.pq.key_for(PqPreKeyRef::LastResort(3)),
        Some(&f.pqspk.public)
    );
    assert_eq!(with.pq.key_for(PqPreKeyRef::OneTime(12)), None);
    assert_eq!(with.pq.key_for(PqPreKeyRef::LastResort(4)), None);
}

// ── §11.8: the device path ────────────────────────────────────────────────────

struct DeviceSide {
    device: DeviceKeyPair,
    spk: SignedPreKey,
    opk: OneTimePreKeyPair,
    pqspk: PqSignedPreKey,
    pqopk: PqOneTimePreKeyPair,
    cert: DeviceCertificate,
}

fn device_side(account: &IdentityKeyPair, seed: u8) -> DeviceSide {
    let device = DeviceKeyPair::from_secret_bytes(&[seed; 32]);
    let pqspk = PqSignedPreKey::generate(3);
    let spk = SignedPreKey::generate_with_pq_for_device(7, &device, &pqspk).unwrap();
    let opk = OneTimePreKeyPair::generate(9);
    let pqopk = PqOneTimePreKeyPair::generate_for_device(11, &device);
    let cert = DeviceCertificate::sign(account, &device.public_key_bytes(), 1_796_342_400);
    DeviceSide {
        device,
        spk,
        opk,
        pqspk,
        pqopk,
        cert,
    }
}

impl DeviceSide {
    fn bundle(&self, with_opk: bool, with_pqopk: bool) -> PqDevicePreKeyBundle {
        PqDevicePreKeyBundle {
            device_key: self.device.public_key_bytes(),
            signed_prekey: *self.spk.public_key.as_bytes(),
            signed_prekey_id: self.spk.id,
            signed_prekey_sig: self.spk.signature,
            one_time_prekeys: if with_opk {
                vec![OneTimePreKey {
                    id: 9,
                    key: *self.opk.public_key.as_bytes(),
                }]
            } else {
                vec![]
            },
            pq: PqPreKeys {
                kem_id: KEM_ID,
                pqspk: self.pqspk.public.clone(),
                pqspk_id: 3,
                pqopks: if with_pqopk {
                    vec![self.pqopk.published()]
                } else {
                    vec![]
                },
            },
            cert: self.cert.clone(),
        }
    }
}

#[clause(
    "RCP-002-MUST-049",
    "RCP-002-MUST-053",
    "RCP-002-MUST-055",
    "RCP-014-MUST-009"
)]
#[test]
fn devices_agree_through_the_certificate_chain_in_all_four_cases_and_the_vector_keys_match() {
    // The vectors were made with an identity key where a device key would stand: the device
    // path on the same seeds gives the same SK, with the certificate checked in front.
    let v = vector("pqxdh.json");
    let e = at(&v, &["expected"]);
    let account = IdentityKeyPair::from_secret_bytes(&[0x01; 32]);
    let f = fixed();
    let bob_dev = DeviceKeyPair::from_secret_bytes(&[0x42; 32]);
    let alice_dev = DeviceKeyPair::from_secret_bytes(&[0x41; 32]);
    let cert = DeviceCertificate::sign(&account, &bob_dev.public_key_bytes(), 1);
    for (name, with_opk, with_pqopk) in CASES {
        let c = at(e, &["cases", name]);
        let b = f.bundle(with_opk, with_pqopk);
        let bundle = PqDevicePreKeyBundle {
            device_key: b.identity_key,
            signed_prekey: b.signed_prekey,
            signed_prekey_id: b.signed_prekey_id,
            signed_prekey_sig: b.signed_prekey_sig,
            one_time_prekeys: b.one_time_prekeys.clone(),
            pq: b.pq.clone(),
            cert: cert.clone(),
        };
        let alice = DevicePqxdhKeyAgreement {
            device: DeviceKeyPair::from_secret_bytes(&alice_dev.secret_bytes()),
        };
        let (sk, header) = alice
            .initiate_deterministic(&bundle, &account.public_key_bytes(), EK_A_SECRET, ENCAPS_M)
            .unwrap();
        assert_eq!(sk.0, arr::<32>(c, &["sk"]), "{name}: device path SK");
        assert_eq!(
            header.pq_ciphertext.as_bytes().to_vec(),
            hex_at(c, &["pq_ct"])
        );
        let bob = DevicePqxdhKeyAgreement {
            device: DeviceKeyPair::from_secret_bytes(&bob_dev.secret_bytes()),
        };
        let pq_secret = if with_pqopk {
            &f.pqopk.secret
        } else {
            &f.pqspk.secret
        };
        let sk_b = bob
            .respond(
                &header,
                &f.spk.private_key,
                with_opk.then_some(&f.opk.private_key),
                pq_secret,
            )
            .unwrap();
        assert_eq!(sk_b.0, sk.0);
        // Another account's key: the certificate is checked before anything is computed.
        let impostor = IdentityKeyPair::generate();
        assert!(
            alice
                .initiate(&bundle, &impostor.public_key_bytes())
                .is_err()
        );
        // AD under RCP-014 is DK_a || DK_b || kem_id || PQPK_b || aead_algo || H(pq_ct).
        let ad = handshake_ad_init(
            &alice_dev.public_key_bytes(),
            &bob_dev.public_key_bytes(),
            header.kem_id,
            bundle.pq.key_for(header.pq_prekey).unwrap(),
            AEAD_ALGO_CHACHA20_POLY1305,
            &header.pq_ciphertext,
        );
        assert_eq!(ad, hex_at(c, &["ad"]));
    }

    // Fresh devices, random keys, both kinds of pre-key.
    let account = IdentityKeyPair::generate();
    let b = device_side(&account, 0x22);
    for (with_opk, with_pqopk) in [(true, true), (false, true), (true, false), (false, false)] {
        let bundle = b.bundle(with_opk, with_pqopk);
        let alice = DevicePqxdhKeyAgreement {
            device: DeviceKeyPair::generate(),
        };
        let (sk_a, header) = alice
            .initiate(&bundle, &account.public_key_bytes())
            .unwrap();
        let bob = DevicePqxdhKeyAgreement {
            device: DeviceKeyPair::from_secret_bytes(&b.device.secret_bytes()),
        };
        let pq_secret = if with_pqopk {
            &b.pqopk.secret
        } else {
            &b.pqspk.secret
        };
        let sk_b = bob
            .respond(
                &header,
                &b.spk.private_key,
                with_opk.then_some(&b.opk.private_key),
                pq_secret,
            )
            .unwrap();
        assert_eq!(sk_a.0, sk_b.0);
    }
}

#[clause("RCP-002-MUST-052", "RCP-002-MUST-049", "RCP-014-MUST-009")]
#[test]
fn a_stripped_device_bundle_is_refused_on_both_the_crypto_and_the_wire_path() {
    let account = IdentityKeyPair::generate();
    let b = device_side(&account, 0x23);
    let bundle = b.bundle(true, true);
    bundle.verify(&account.public_key_bytes()).unwrap();

    // Stripped in transit: the device bundle without the three fields.
    let stripped = DevicePreKeyBundle {
        device_key: bundle.device_key,
        signed_prekey: bundle.signed_prekey,
        signed_prekey_id: bundle.signed_prekey_id,
        signed_prekey_sig: bundle.signed_prekey_sig,
        one_time_prekeys: bundle.one_time_prekeys.clone(),
        cert: bundle.cert.clone(),
    };
    assert!(stripped.verify(&account.public_key_bytes()).is_err());
    let alice = DeviceX3dhKeyAgreement {
        device: DeviceKeyPair::generate(),
    };
    assert!(
        alice
            .initiate(&stripped, &account.public_key_bytes())
            .is_err()
    );

    // On the wire (RCP-014 §3.4): the LinkBundle carries the fields before `cert`, round-trips,
    // and the stripped map decodes as the classical kind, which fails to verify.
    let link = LinkBundle::from(&bundle);
    assert!(link.is_post_quantum());
    let cbor = link.to_cbor().unwrap();
    let back = LinkBundle::from_cbor(&cbor).unwrap();
    assert_eq!(back, link);
    match back.certified_kind().unwrap() {
        DevicePreKeyBundleKind::PostQuantum(b) => {
            b.verify(&account.public_key_bytes()).unwrap();
        }
        DevicePreKeyBundleKind::Classical(_) => panic!("decoded as classical"),
    }
    let keys: Vec<String> = {
        let v: ciborium::Value = ciborium::from_reader(&cbor[..]).unwrap();
        let ciborium::Value::Map(m) = v else {
            panic!("map")
        };
        m.iter()
            .map(|(k, _)| k.as_text().unwrap().to_string())
            .collect()
    };
    assert_eq!(
        keys,
        [
            "dk", "spk", "spk_id", "spk_sig", "opks", "kem_id", "pqspk", "pqspk_id", "pqopks",
            "cert"
        ]
    );
    let mut stripped_link = link.clone();
    stripped_link.pq = None;
    let back = LinkBundle::from_cbor(&stripped_link.to_cbor().unwrap()).unwrap();
    match back.certified_kind().unwrap() {
        DevicePreKeyBundleKind::Classical(b) => {
            assert!(b.verify(&account.public_key_bytes()).is_err());
        }
        DevicePreKeyBundleKind::PostQuantum(_) => panic!("stripped bundle has no PQ fields"),
    }
    // The classical view of a PQ bundle (`certified`) does not verify either.
    assert!(
        link.certified()
            .unwrap()
            .verify(&account.public_key_bytes())
            .is_err()
    );
}

// ── §11.9: key handling ───────────────────────────────────────────────────────

fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

#[clause("RCP-002-MUST-062")]
#[test]
fn decapsulation_keys_seeds_and_shared_secrets_are_zeroized() {
    assert_zeroize_on_drop::<MlKemDecapsulationKey>();
    assert_zeroize_on_drop::<KemSharedSecret>();
    assert_zeroize_on_drop::<PqSignedPreKey>();
    assert_zeroize_on_drop::<PqOneTimePreKeyPair>();
    assert_zeroize_on_drop::<PqxdhKeyAgreement>();
    assert_zeroize_on_drop::<DevicePqxdhKeyAgreement>();
    assert_zeroize_on_drop::<SharedSecret>();

    let mut dk = MlKemDecapsulationKey::from_seed(&[0x5a; 64]);
    assert_eq!(dk.seed(), &[0x5a; 64]);
    dk.zeroize();
    assert_eq!(dk.seed(), &[0u8; 64]);

    let ik = IdentityKeyPair::generate();
    let mut opk = PqOneTimePreKeyPair::generate(1, &ik);
    let (_, mut ss) = opk.public.encapsulate().unwrap();
    assert_ne!(ss.0, [0u8; 32]);
    ss.zeroize();
    assert_eq!(ss.0, [0u8; 32]);
    opk.zeroize();
    assert_eq!(opk.secret.seed(), &[0u8; 64]);
    assert_eq!(opk.public.0, [0u8; ML_KEM_1024_EK_LEN]);
    assert_eq!(opk.signature, [0u8; 64]);
    assert_eq!(opk.id, 0);

    // Fresh keys are fresh (KeyGen from the generator): no two the same.
    let a = PqSignedPreKey::generate(1);
    let b = PqSignedPreKey::generate(1);
    assert_ne!(a.public, b.public);
    assert_ne!(a.secret.seed(), b.secret.seed());
    // RCP-002 v0.12: kem_id 0x02 is ML-KEM-1024; 0x01 (ML-KEM-768) is retired.
    assert_eq!(KEM_ID, 0x02);
    assert_eq!((ML_KEM_1024_EK_LEN, ML_KEM_1024_CT_LEN), (1568, 1568));
}

// ── Property-style round trips ────────────────────────────────────────────────

proptest! {
    #![proptest_config(ProptestConfig::with_cases(8))]

    // (Covers RCP-002-MUST-053 and MUST-057 across random seeds; the clause tags are on the
    // vector tests above.)
    #[test]
    fn both_paths_agree_for_any_seeds_and_any_pre_key_choice(
        ik_a in any::<[u8; 32]>(),
        ik_b in any::<[u8; 32]>(),
        spk in any::<[u8; 32]>(),
        with_opk in any::<bool>(),
        pqopks in 0usize..=MAX_PQOPKS_PER_BUNDLE,
        seed in any::<[u8; 64]>(),
    ) {
        let alice_id = IdentityKeyPair::from_secret_bytes(&ik_a);
        let bob_id = IdentityKeyPair::from_secret_bytes(&ik_b);
        let pqspk = PqSignedPreKey::from_seed(1, &seed);
        let spk_secret = StaticSecret::from(spk);
        let spk_pub = XPub::from(&spk_secret);
        let spk_key = SignedPreKey {
            id: 2,
            signature: sign_prekeys_v2(&bob_id.signing_key, spk_pub.as_bytes(), 2, &pqspk),
            private_key: spk_secret,
            public_key: spk_pub,
        };
        let opk = with_opk.then(|| OneTimePreKeyPair::generate(3));
        let pqopk_pairs: Vec<PqOneTimePreKeyPair> =
            (0..pqopks as u32).map(|i| PqOneTimePreKeyPair::generate(10 + i, &bob_id)).collect();
        let bundle = PqPreKeyBundle {
            identity_key: bob_id.public_key_bytes(),
            signed_prekey: *spk_key.public_key.as_bytes(),
            signed_prekey_id: 2,
            signed_prekey_sig: spk_key.signature,
            one_time_prekeys: opk.iter().map(|o| OneTimePreKey { id: o.id, key: *o.public_key.as_bytes() }).collect(),
            pq: PqPreKeys {
                kem_id: KEM_ID,
                pqspk: pqspk.public.clone(),
                pqspk_id: 1,
                pqopks: pqopk_pairs.iter().map(|p| p.published()).collect(),
            },
        };
        let alice = PqxdhKeyAgreement { identity: alice_id };
        let (sk_a, header) = alice.initiate(&bundle).unwrap();
        // A one-time key when there is one, any of those offered (security review I-5), else
        // the last-resort key; Bob decapsulates with the key the init names.
        let pq_secret = match header.pq_prekey {
            PqPreKeyRef::OneTime(id) => {
                prop_assert!(pqopks > 0);
                &pqopk_pairs.iter().find(|p| p.id == id).expect("a published key").secret
            }
            PqPreKeyRef::LastResort(id) => {
                prop_assert_eq!((pqopks, id), (0, 1));
                &pqspk.secret
            }
        };
        let bob = PqxdhKeyAgreement { identity: bob_id };
        let sk_b = bob.respond(&header, &spk_key.private_key, opk.as_ref().map(|o| &o.private_key), pq_secret).unwrap();
        prop_assert_eq!(sk_a.0, sk_b.0);
        // The wire round trip keeps the header.
        let init = WireHandshakeInit::post_quantum(&header, &[7; 16], &[0; 16], 1);
        let back = WireHandshakeInit::from_cbor(&init.to_cbor().unwrap()).unwrap().pqxdh_header().unwrap().unwrap();
        prop_assert_eq!(back.pq_prekey, header.pq_prekey);
        prop_assert_eq!(back.pq_ciphertext.0, header.pq_ciphertext.0);
        prop_assert_eq!(back.x3dh.ephemeral_key, header.x3dh.ephemeral_key);
        let sk_b2 = bob.respond(&back, &spk_key.private_key, opk.as_ref().map(|o| &o.private_key), pq_secret).unwrap();
        prop_assert_eq!(sk_a.0, sk_b2.0);
    }
}
