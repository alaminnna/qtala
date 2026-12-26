//! Fuzz `qtala_core::encrypt` with attacker-controlled public keys.
//!
//! Modes (first input byte):
//!   0: fully arbitrary public key + arbitrary message (split point
//!      from the second byte) — exercises `parse_public`.
//!   1: mutated valid public key (mutations driven by the input) +
//!      short message — reaches ML-KEM encapsulation-key validation,
//!      the X25519 contributory check, and Classic McEliece
//!      encapsulation with malformed key material, which raw random
//!      bytes almost never reach past the strict length checks.
//!   2: truncated / extended valid public key.
//!
//! Invariant: never panic and never hang on huge declared lengths
//! (header-first length validation). `Ok` is acceptable in mode 1:
//! some mutated keys are still well-formed keys for a different
//! recipient. What must not happen is a panic inside a primitive.
#![no_main]

use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

fn valid_public() -> &'static [u8] {
    static PUBLIC: OnceLock<Vec<u8>> = OnceLock::new();
    PUBLIC.get_or_init(|| {
        qtala_core::keypair()
            .expect("keypair generation")
            .public
            .clone()
    })
}

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }
    let (mode, rest) = data.split_first().unwrap();
    match mode % 3 {
        0 => {
            if rest.is_empty() {
                let _ = qtala_core::encrypt(&[], &[]);
                return;
            }
            let split = ((rest[0] as usize) % rest.len()).min(rest.len() - 1);
            let (public, message) = rest[1..].split_at(split);
            // Cap message size: we fuzz key parsing, not bulk AEAD.
            let message = &message[..message.len().min(1024)];
            let _ = qtala_core::encrypt(public, message);
        }
        1 => {
            let mut public = valid_public().to_vec();
            // Up to 16 byte mutations described by (pos, xor) pairs.
            // Positions are spread over the whole ~1 MB key by scaling.
            for pair in rest.chunks_exact(2).take(16) {
                let frac = ((pair[0] as usize) << 8 | pair[1] as usize) as u64;
                let pos = ((frac * public.len() as u64) / 65536) as usize % public.len();
                public[pos] ^= pair[1] | 1;
            }
            let message: &[u8] = if rest.len() % 5 == 2 {
                b""
            } else {
                b"fuzz message"
            };
            let _ = qtala_core::encrypt(&public, message);
        }
        _ => {
            let public = valid_public();
            let cut = if rest.is_empty() {
                0
            } else {
                ((rest[0] as usize) << 8 | rest.get(1).copied().unwrap_or(0) as usize)
                    % (public.len() + 64)
            };
            if cut <= public.len() {
                let _ = qtala_core::encrypt(&public[..cut], b"x");
            } else {
                let mut extended = public.to_vec();
                extended.resize(cut, 0xAB);
                let _ = qtala_core::encrypt(&extended, b"x");
            }
        }
    }
});
