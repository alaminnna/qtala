# QTala — IDE quality check prompt (paste this to your IDE AI)

You are auditing QTala v0.9.0, a maximum-security post-quantum encryption library
(Rust core + WASM/npm + Python bindings) in this folder. It was built by an AI
assistant; your job is an independent, skeptical quality check. Do not trust the
docs — verify every claim against the code and by running things.

## What was built (claims to verify)
- Triple Seal hybrid KEM, all layers ON by default: ML-KEM-1024 (FIPS 203 Cat 5)
  + X25519 + Classic McEliece (mceliece6688128), HKDF-SHA512 combiner with
  context + public-key hash binding, fail-closed if any layer fails.
- AEAD: AES-256-GCM and ChaCha20-Poly1305 suites (fixed at keygen, no auto-switch).
- Authenticated sender suites: ML-DSA-87 + Ed25519, verify before decrypt.
- Forward-secret sessions: direction-separated chains, per-message ratchet,
  replay/out-of-order rejected. Hybrid DH rekey (ML-KEM-1024 + X25519)
  heals vs a passive attacker after a round-trip; an active attacker
  with leaked state can substitute rekey keys.
- Context binding, key fingerprint, optional bucket padding, CLI `qtala`,
  WASM (nodejs/web/bundler), Python (PyO3), fuzz targets, CI (test/clippy/fmt/
  cargo-audit/cargo-deny), fixed test vector tests/vectors/qtala-v1.json.
- Claimed: 27/27 tests pass, clippy/fmt clean, cargo-audit/deny clean.
- Secret blobs format v2: HMAC-SHA512 integrity tag + wrap_secret()
  passphrase wrapping; legacy v1 accepted with upgrade functions.
- npm package ready in npm/ (prebuilt nodejs/web/bundler WASM);
  PyPI metadata + manual wheel/npm release workflow ready, unpublished.
- Fuzz 2026-12-27: decrypt 2,858 runs/91s, encrypt_arbitrary_pk
  19,789 runs/181s, no crashes.
- Version is 0.9.0, NOT 1.0: no external audit yet. Never claim "unbreakable".

## Known shortcomings (already admitted — confirm or refute)
1. No independent external audit.
2. Rekey offers not identity-authenticated (active-attacker healing).
3. Secret-blob tag keyed by blob material (corruption detection, not
   theft protection); wrap_secret uses HKDF, not password stretching.
4. npm/PyPI packages ready but not published (owner approval + tokens).
5. Fuzzing bounded runs done (see above), not long CI campaigns.
6. Classic McEliece makes public keys ~1 MB — by design (max security).
7. LICENSE-MIT verified complete standard MIT text (2026-12-27).
8. Padding hides length only, not metadata/timing.

## Your tasks
1. Build: cargo build --workspace, cargo test --workspace, clippy, fmt --check.
   Report exact pass/fail counts, not summaries.
2. Read crates/qtala-core/src/lib.rs and advanced.rs fully. Hunt for: nonce
   reuse, combiner mistakes, missing domain separation, panics on untrusted
   input, non-constant-time comparisons, secret material not zeroized,
   error paths that leak or fall back insecurely.
3. Check the wire format (docs/FORMAT.md) against the parser: header-first
   strict parsing, size caps, suite-ID handling, trailing-byte rejection.
4. Verify docs match code (README, docs/SECURITY.md, DESIGN.md, USAGE.md,
   FAQ.md, BENCHMARKS.md, AUDIT-v1.md). List every mismatch.
5. Check WASM and Python bindings: handle-based opaque keys, no raw secret
   exposure, buffer-clearing correctness.
6. Run cargo audit and cargo deny if available.
7. Give a final report: Critical / High / Medium / Low findings with file:line,
   what is genuinely good, what is missing for a safe 1.0, and a clear verdict:
   is 0.9.0 public preview safe to publish, yes or no, and why.
