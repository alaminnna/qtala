//! Deterministic property / fuzz-like tests (no extra dependencies).
//!
//! These mirror the cargo-fuzz targets in `fuzz/fuzz_targets/` so the
//! same invariants are checked on stable in ordinary CI, where
//! libFuzzer (nightly + sanitizers) is unavailable:
//!   * `decrypt` never panics on arbitrary / mutated / truncated input
//!     and never returns the original plaintext for a mutated input.
//!   * `encrypt` never panics on an arbitrary / mutated / truncated
//!     public key.
//!   * Random messages round-trip in both suites, padded and not.
//!
//! Randomness is a fixed-seed xorshift64* so failures reproduce
//! byte-for-byte. Iteration counts are deliberately modest: each
//! full-path encrypt/decrypt runs ML-KEM-1024 + X25519 + Classic
//! McEliece 6688128, and key generation is ~seconds, so fixtures are
//! generated once and shared via `OnceLock`.

use qtala_core::*;
use std::sync::OnceLock;

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Rng(seed | 1) // xorshift state must be non-zero
    }
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % n as u64) as usize
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        let mut out = vec![0u8; n];
        for chunk in out.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
        out
    }
    fn byte(&mut self) -> u8 {
        self.next_u64() as u8
    }
}

struct Fixture {
    public: Vec<u8>,
    secret: Vec<u8>,
    ciphertext: Vec<u8>,
    plaintext: Vec<u8>,
}

fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let kp = keypair().unwrap();
        let plaintext = b"property-test plaintext".to_vec();
        let ciphertext = encrypt(&kp.public, &plaintext).unwrap();
        Fixture {
            public: kp.public.clone(),
            secret: kp.secret.clone(),
            ciphertext,
            plaintext,
        }
    })
}

#[test]
fn decrypt_arbitrary_bytes_never_panics_and_never_succeeds() {
    let f = fixture();
    assert_eq!(decrypt(&f.secret, &f.ciphertext).unwrap(), f.plaintext);
    let mut rng = Rng::new(0x5154_414c_4100_0001);
    for i in 0..2_000 {
        let len = rng.below(3_000);
        let mut buf = rng.bytes(len);
        // Half the time, forge a plausible header so parsing gets past
        // the magic/version/suite gate into the length checks.
        if i % 2 == 0 && buf.len() >= 11 {
            buf[..8].copy_from_slice(b"QTALACT1");
            buf[8] = 1;
            buf[9] = SUITE_AES_GCM;
            buf[10] = 0;
        }
        assert!(decrypt(&f.secret, &buf).is_err(), "iteration {i}");
        // Arbitrary secret key bytes against a valid ciphertext too.
        if i % 10 == 0 {
            let sk_len = rng.below(3_000);
            let mut sk = rng.bytes(sk_len);
            if sk.len() >= 10 {
                sk[..8].copy_from_slice(b"QTALASK1");
                sk[8] = 1;
                sk[9] = SUITE_AES_GCM;
            }
            assert!(decrypt(&sk, &f.ciphertext).is_err(), "sk iteration {i}");
        }
    }
}

#[test]
fn decrypt_mutated_ciphertext_never_returns_plaintext() {
    let f = fixture();
    let mut rng = Rng::new(0x5154_414c_4100_0002);
    // Single-byte mutations at pseudo-random positions across the
    // whole ciphertext (header, KEM ciphertexts, nonce, AEAD body).
    // Every region is bound by the transcript hash and/or AEAD AAD,
    // so all of these must fail, not merely differ.
    for i in 0..96 {
        let mut ct = f.ciphertext.clone();
        let pos = rng.below(ct.len());
        ct[pos] ^= rng.byte() | 1;
        let result = decrypt(&f.secret, &ct);
        assert!(result.is_err(), "mutation {i} at byte {pos} succeeded");
    }
    // Multi-byte mutations.
    for i in 0..32 {
        let mut ct = f.ciphertext.clone();
        for _ in 0..2 + rng.below(15) {
            let pos = rng.below(ct.len());
            ct[pos] ^= rng.byte() | 1;
        }
        assert!(decrypt(&f.secret, &ct).is_err(), "multi-mutation {i}");
    }
}

#[test]
fn decrypt_truncated_or_extended_ciphertext_rejected() {
    let f = fixture();
    let mut rng = Rng::new(0x5154_414c_4100_0003);
    // Every header-region prefix, plus sampled longer prefixes.
    let mut cuts: Vec<usize> = (0..64).collect();
    for _ in 0..24 {
        cuts.push(rng.below(f.ciphertext.len()));
    }
    cuts.push(f.ciphertext.len() - 1);
    for cut in cuts {
        assert!(
            decrypt(&f.secret, &f.ciphertext[..cut]).is_err(),
            "truncated to {cut} bytes"
        );
    }
    for extra in [1usize, 16, 256] {
        let mut ct = f.ciphertext.clone();
        ct.extend(rng.bytes(extra));
        assert!(decrypt(&f.secret, &ct).is_err(), "extended by {extra}");
    }
}

#[test]
fn encrypt_arbitrary_public_key_never_panics() {
    let mut rng = Rng::new(0x5154_414c_4100_0004);
    for i in 0..2_000 {
        let len = rng.below(3_000);
        let mut pk = rng.bytes(len);
        if i % 2 == 0 && pk.len() >= 10 {
            pk[..8].copy_from_slice(b"QTALAPK1");
            pk[8] = 1;
            pk[9] = SUITE_AES_GCM;
        }
        // Far shorter than a real (~1 MB) public key: must be a clean
        // error, never a panic or a giant allocation from a forged
        // length prefix.
        assert!(encrypt(&pk, b"x").is_err(), "iteration {i}");
    }
}

#[test]
fn encrypt_mutated_public_key_never_panics() {
    let f = fixture();
    let mut rng = Rng::new(0x5154_414c_4100_0005);
    // Some mutated keys remain well-formed keys for a different
    // recipient, so `Ok` is fine here; the invariant is no panic
    // inside ML-KEM ek validation / X25519 / McEliece encapsulation.
    for _ in 0..48 {
        let mut pk = f.public.clone();
        for _ in 0..1 + rng.below(8) {
            let pos = rng.below(pk.len());
            pk[pos] ^= rng.byte() | 1;
        }
        let _ = encrypt(&pk, b"mutated key");
    }
    // Truncated / extended valid keys must be clean errors.
    for cut in [
        0usize,
        8,
        10,
        100,
        1_578,
        f.public.len() / 2,
        f.public.len() - 1,
    ] {
        assert!(encrypt(&f.public[..cut], b"x").is_err(), "cut {cut}");
    }
    let mut extended = f.public.clone();
    extended.push(0);
    assert!(encrypt(&extended, b"x").is_err());
}

#[test]
fn random_messages_roundtrip_both_suites() {
    let mut rng = Rng::new(0x5154_414c_4100_0006);
    for suite in [SUITE_AES_GCM, SUITE_CHACHA] {
        let kp = keypair_with_suite(suite).unwrap();
        for i in 0..8 {
            let len = [0usize, 1, 15, 16, 255, 256, 1_024, 4_096][i];
            let msg = rng.bytes(len);
            let ct = encrypt(&kp.public, &msg).unwrap();
            assert_eq!(decrypt(&kp.secret, &ct).unwrap(), msg);
            let padded = encrypt_with_options(
                &kp.public,
                &msg,
                EncryptOptions {
                    pad_to_bucket: true,
                },
            )
            .unwrap();
            assert_eq!(decrypt(&kp.secret, &padded).unwrap(), msg);
        }
    }
}
