# QTala test vectors

`qtala-v1.json` is a fixed QTala format-v1 test vector: a fixed
(TEST ONLY — never use) recipient keypair, a sealed-box ciphertext
that must decrypt to the recorded plaintext, and a fixed identity
keypair whose hybrid signature over that plaintext must verify. It pins empty-context derivation
byte-for-byte, so v0.1 sealed ciphertexts remain decryptable in
v0.9.0. It is exercised by `crates/qtala-core/tests/vectors.rs`
(`fixed_vector_decrypts_and_verifies`), which runs in CI via
`cargo test --release --locked`.

NIST FIPS 203 ACVP vectors for ML-KEM-1024 are exercised upstream by
the ml-kem crate test suite; crate-level ACVP vectors inside QTala
itself are still outstanding (see `docs/AUDIT-v1.md`, remaining
before 1.0). Authenticated-mode and session behaviour are covered by
`crates/qtala-core/tests/advanced.rs`, and malformed-input behaviour
by `crates/qtala-core/tests/property.rs` plus the cargo-fuzz targets
in `fuzz/`.
