# QTala Internal Security Audit — v0.9 cycle (2026-12-26)

> **This is an internal self-review, NOT an independent external
> audit.** No third-party auditor has reviewed QTala. Do not use
> QTala to protect sensitive production data until an independent
> audit is complete. Never claim QTala is "unbreakable".

Scope: `qtala-core` (sealed-box, authenticated, session, signatures),
WASM and Python bindings, CLI, format parsing, combiner, nonce
handling, zeroization, error paths, supply chain.

## Verdict
No critical cryptographic break found in the Triple Seal combiner,
transcript/AAD binding, contributory X25519 checks, exact-length
parsing, or implicit-rejection KEM usage. One high-severity
memory-safety bug in the Python binding was found and fixed.
Version is **0.9.0, not 1.0.0**: external audit, DH-ratchet
post-compromise security, and multi-platform release engineering
are still outstanding.

## Findings and fixes

### High
- **H1 Python `clear_buffer` heap OOB write** via non-contiguous
  (strided/reversed) buffer views: `buf_ptr + item_count` wrote past
  the allocation. **Fixed:** C-contiguity required; regression
  verified (`memoryview(bytearray)[::-1]` now raises ValueError).

### Medium
- **M1 Incomplete zeroization.** `zeroize` features were off for
  ml-kem/aes-gcm/chacha20poly1305; derived key not wiped on AEAD
  error paths; keygen Vec realloc copies; padded plaintext copies.
  **Fixed:** features enabled, key wiped on all paths, exact
  pre-sized key buffers, padded plaintext wiped. Residual: HKDF
  crate PRK and caller-held copies cannot be wiped by QTala;
  documented.
- **M2 Decrypt CPU DoS.** Tiny/invalid bodies still paid ~86 ms
  decapsulation. **Fixed:** body < 16 bytes and non-bucket padded
  bodies rejected before decapsulation. Residual: well-formed
  foreign ciphertexts still cost full decapsulation; rate-limit
  decrypt endpoints (documented).
- **M3 No context binding.** Ciphertexts transplantable between
  purposes sharing a keypair. **Fixed:**
  `encrypt_with_context`/`decrypt_with_context` bind context into
  the KDF transcript; empty context preserves v0.1 compatibility
  (fixed test vector still decrypts).
- **M4 Secret blob has no integrity/fingerprint.** **Fixed:**
  `fingerprint(public)` API added; secret blobs are now format v2
  with a 32-byte HMAC-SHA512 integrity tag verified before parsing
  (legacy v1 still accepted, `upgrade_secret_blob()` migrates), plus
  `wrap_secret()`/`unwrap_secret()` authenticated passphrase wrapping.
  Limit: tag key is the blob material itself, so it detects
  corruption/blind modification, not theft.
- **M5 Handle APIs incomplete.** No import-handle or suite choice
  in bindings. **Fixed:** `import_secret_handle`,
  `keypair_with_suite`, context and fingerprint functions added to
  WASM and Python; Python type stubs added.

### Low
- **L1** RNG failure in some layers panics/traps rather than
  returning an error (upstream crate behaviour). Documented;
  not silently claimed otherwise.
- **L2** Padding: zero-padding now verified on decrypt; padded
  body bucket enforced. Metadata (timing/size class) still leaks.
- **L3** Error/timing distinctions reveal only attacker-known
  properties; no layer-validity oracle (implicit rejection).
- **L4** Combiner length checks were `debug_assert` only.
  **Fixed:** release asserts.
- **L5** Non-canonical X25519 encodings accepted (dalek reduces);
  fingerprint confusion only, no decryption impact. Known limit.
- **L6** ~3–4x memory amplification at the 64 MiB cap; lower
  effective limit in WASM. Documented.
- **L7** Test coverage gaps. **Improved:** advanced-mode tests,
  fixed format test vector, fuzz/property tests (see CI).

## New surface reviewed this cycle
- **Authenticated mode (suites 0x03/0x04):** ML-DSA-87 + Ed25519,
  both must verify (`verify_strict`), signature binds recipient
  public-key hash, sender identity hash and the full inner
  ciphertext; verification happens before decryption; inner/outer
  suite mismatch and sender-hash mismatch rejected; transplant to
  another recipient tested and rejected.
- **Session ratchet:** root secret inside Triple Seal handshake,
  direction-separated chains, per-message keys, old chain zeroized
  on advance, strict in-order counters, replay/out-of-order
  rejected, failed AEAD does not advance state (no desync DoS).
  Hybrid DH rekey (ML-KEM-1024 + X25519) added: after a completed
  round-trip a passive attacker with leaked old state cannot derive
  new keys. Limit: active attacker with leaked state can substitute
  rekey keys (offers authenticated only by current chains).
- **CLI:** secret files written 0600 on Unix; secrets zeroized
  after use where held.

## Remaining before 1.0 / production claims
1. Independent external audit of core + bindings.
2. Identity-authenticated rekey offers (active-attacker healing).
3. Recipient fingerprint pre-filter (decrypt DoS hardening).
4. Signed, reproducible release artifacts (manual multi-platform
   wheel + npm release workflow now exists).
5. Longer fuzz campaigns in CI; NIST ACVP vectors at crate level
   (upstream ml-kem tests relied on today).
6. Reserve names (crates.io/npm/PyPI) and publish only on owner
   approval.
