//! Fuzz `qtala_core::decrypt` parsing.
//!
//! Modes (first input byte):
//!   0: fully arbitrary secret key + arbitrary ciphertext (split point
//!      from the second byte) — exercises `parse_secret` + header parse.
//!   1: valid secret key + fully arbitrary ciphertext.
//!   2: valid secret key + mutated valid ciphertext (mutations driven
//!      by the input) — reaches decapsulation/AEAD paths that raw
//!      random bytes almost never pass the strict header checks for.
//!
//! Invariant: never panic; a mutated ciphertext must never decrypt
//! successfully to the original plaintext (any single mutation breaks
//! the transcript/AAD binding, so success at all is a bug worth
//! crashing on — except a no-op mutation, guarded below).
#![no_main]

use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

struct Fixture {
    secret: Vec<u8>,
    ciphertext: Vec<u8>,
    plaintext: Vec<u8>,
}

fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let kp = qtala_core::keypair().expect("keypair generation");
        let plaintext = b"qtala fuzz fixture plaintext".to_vec();
        let ciphertext = qtala_core::encrypt(&kp.public, &plaintext).expect("fixture encrypt");
        Fixture {
            secret: kp.secret.clone(),
            ciphertext,
            plaintext,
        }
    })
}

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }
    let (mode, rest) = data.split_first().unwrap();
    match mode % 3 {
        0 => {
            // Arbitrary secret + arbitrary ciphertext.
            if rest.is_empty() {
                let _ = qtala_core::decrypt(&[], &[]);
                return;
            }
            let split = (rest[0] as usize) % (rest.len());
            let (secret, ciphertext) = rest[1..].split_at(split.min(rest.len() - 1));
            let _ = qtala_core::decrypt(secret, ciphertext);
        }
        1 => {
            let f = fixture();
            let _ = qtala_core::decrypt(&f.secret, rest);
        }
        _ => {
            let f = fixture();
            let mut ct = f.ciphertext.clone();
            // Apply up to 16 byte mutations described by (pos, xor) pairs.
            let mut changed = false;
            for pair in rest.chunks_exact(2).take(16) {
                let pos = (pair[0] as usize * 251 + pair[1] as usize) % ct.len();
                let delta = pair[1] | 1; // never zero: mutation is real
                ct[pos] ^= delta;
                changed = true;
            }
            // Occasionally truncate instead/as well.
            if rest.len() % 7 == 3 && !ct.is_empty() {
                let keep = (rest.first().copied().unwrap_or(0) as usize) % ct.len();
                ct.truncate(keep);
                changed = true;
            }
            // Mutations can cancel out (same position hit twice with
            // the same delta), so only assert when the ciphertext
            // actually differs from the original.
            let changed = changed && ct != f.ciphertext;
            let result = qtala_core::decrypt(&f.secret, &ct);
            if changed {
                assert!(
                    result.as_deref() != Ok(f.plaintext.as_slice()),
                    "mutated ciphertext decrypted to original plaintext"
                );
            }
        }
    }
});
