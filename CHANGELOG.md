# Changelog
## 0.10.0 — 2026-12-27
- Selectable difficulty levels (`Level::Lite`, `Compact`, `Balanced`, `Max` default):
  - `Lite` (`0x21`/`0x22`): X25519 only, 32 B pubkey — **NOT quantum-safe**
  - `Compact` (`0x23`/`0x24`): ML-KEM-768 + X25519, ~1.2 KB pubkey, NIST Cat 3
  - `Balanced` (`0x25`/`0x26`): ML-KEM-1024 + X25519, ~1.6 KB pubkey, NIST Cat 5
  - `Max` (default, `0x01`/`0x02`): Triple Seal unchanged (`ML-KEM-1024 + X25519 + Classic McEliece 6688128`)
- `encrypt()` / `decrypt()` and `Session::initiate()` / `Session::accept()` auto-detect level from header
- Legacy v0.9.0 / v0.1.0 ciphertexts continue to decrypt unchanged
- Zero-security-loss performance: parallel KEM (`rayon`, disabled in WASM), single-extract HKDF session ratchet, zero-alloc paths, `opt-level=3`, `lto="fat"`, `codegen-units=1`
- Added `keypair_level(level)` in WASM and Python bindings
- Multi-route static website (`web/`) with difficulty slider, live WASM demo, AI auto-difficulty migration prompt, benchmarks, docs, FAQ, and GitHub Star button on every page
- NOT 1.0: no external audit yet; never claim "unbreakable" or "fastest"
## 0.9.0 — 2026-12-26 (completed 2026-12-27)
- Secret blobs format v2: 32-byte HMAC-SHA512 integrity tag on recipient
  and identity secrets, verified before parsing; legacy v1 accepted,
  `upgrade_secret_blob()` / `upgrade_identity_secret_blob()` migrate
- `wrap_secret()` / `unwrap_secret()`: authenticated passphrase wrapping
  (AES-256-GCM + HKDF-SHA512; high-entropy passphrase only)
- Hybrid DH rekey for sessions (fresh ML-KEM-1024 + X25519 ephemeral
  keys, epoch counter): post-compromise healing vs passive attacker;
  active attacker with leaked state can still substitute rekey keys
- npm package ready in `npm/` (package.json nodejs/web/bundler exports,
  prebuilt WASM artifacts, `scripts/build-npm.sh`); PyPI metadata
  complete; manual release workflow builds multi-platform wheels +
  npm package and publishes only on dispatch with token secrets
- Fuzz: decrypt 2,858 runs/91s and encrypt_arbitrary_pk 19,789 runs/181s,
  no crashes (one fuzz-target false positive fixed: cancelling mutations)
- Tests 27/27; clippy -D warnings, fmt, cargo-audit, cargo-deny clean
- Authenticated sender mode (suites 0x03/0x04): ML-DSA-87 + Ed25519
  hybrid signatures, verify-before-decrypt, recipient binding
- Identity keypair, detached hybrid sign/verify
- Forward-secret sessions: Triple Seal handshake + per-message
  symmetric ratchet, replay/out-of-order rejection
- Context-bound encrypt/decrypt, fingerprint() API
- CLI file encryption (keygen/identity/encrypt/decrypt/auth/sign/verify)
- WASM nodejs+web+bundler builds; Python type stubs; import-handle,
  suite selection, context, fingerprint in both bindings
- Internal audit (docs/AUDIT-v1.md): fixed Python clear_buffer
  heap OOB (H1), zeroization gaps, decrypt DoS cheap-rejects,
  padding verification, combiner release asserts
- Fixed format test vector; clippy -D warnings clean
- NOT 1.0: no external audit yet; see AUDIT-v1.md remaining list
## 0.1.0 — 2026-12-26
- Triple Seal core: ML-KEM-1024 + X25519 + Classic McEliece 6688128
- HKDF-SHA512 combiner with transcript binding
- AES-256-GCM and ChaCha20-Poly1305 suites, versioned format v1
- Rust API, WASM binding, Python (PyO3) binding
- Tests: roundtrip both suites, tamper, wrong key, version/suite
