# Changelog
## 0.11.0 — 2026-12-27 (security hardening: P0 + P1 + P2)
- **P0 — `AuthSession` (`qtala-core/src/auth_session.rs`):** Mutual ML-DSA-87 + Ed25519 identity authentication at session start, running SHA-512 transcript hash `H0`, constant-time HMAC-SHA256 key confirmation MAC verified **before** installing new keys, transcript-bound fast DH/KEM rekey (no signature), and enforced periodic full identity-authenticated re-handshake (`RekeyPolicy { max_messages_before_reauth, max_age_secs }`). Signature or MAC failure closes the session permanently and zeroizes all secret fields.
- **P1.1 — Argon2id passphrase wrapping (`QTALAWP2`):** `wrap_secret()` now emits `QTALAWP2` using Argon2id (`m=64 MiB, t=3, p=4`, validated bounds in `wrap_secret_with_params`) + AES-256-GCM. Legacy `QTALAWP1` (HKDF-SHA512) blobs remain decryptable via `unwrap_secret()`.
- **P1.2 — Chunked streaming AEAD (`qtala-core/src/stream.rs`):** `encrypt_stream` / `decrypt_stream` / `encrypt_chunked` / `decrypt_chunked`. Per-chunk deterministic nonce (`nonce_prefix || index`), per-chunk AAD (`SHA256(header) || index || is_final || chunk_size`), rejects truncation, trailing bytes, reordering, duplication, and tampering fail-closed.
- **P1.3 — Bounded out-of-order session window:** Added opt-in `Session::recv_windowed()` with `MAX_OUT_OF_ORDER_SKIP = 64`. Skipped keys are derived only after AEAD authentication of the target message (DoS-safe), erased immediately after use, and replays remain strictly rejected. Existing `recv()` stays strictly in-order.
- **P1.4 — Combiner verification & X-Wing comparison:** Documented in `docs/DESIGN.md`.
- **P1.5 — Attack regression tests (`crates/qtala-core/tests/hardening_v011.rs`):** Mutual auth, wrong identity, tampered confirmation MAC, deadline enforcement, forged full re-handshake, Argon2id wrap/unwrap/param bounds, stream truncation/trailing/reorder/tamper, out-of-order window/replay/DoS cap.
- **P2 — Scheduled fuzz + audit/deny CI:** Added `.github/workflows/fuzz-scheduled.yml`.
- **Claims:** Maximum-security design, **not yet independently audited**, not `1.0`.

## 0.10.3 — 2026-12-27 (README shipping & CI metadata guards)
- Bumped all crates/packages to `0.10.3` so npm and PyPI republish cleanly with verified READMEs.
- Verified `npm/README.md` (`5.2 kB`) + `LICENSE-MIT` + `LICENSE-APACHE` inside `npm pack --dry-run` tarball.
- Verified `crates/qtala-python/README.md` inside sdist (`qtala-0.10.3/README.md`) and wheel `METADATA` (`Description-Content-Type: text/markdown; charset=UTF-8; variant=GFM`).
- Added explicit CI guards in `.github/workflows/release.yml`: fail publish if `npm/README.md` is missing from tarball or if `twine check --strict` fails on wheel/sdist.

## 0.10.2 — 2026-12-27 (performance optimizations, native/FFI bindings, publish prep)
- **Cached immutable handles (`qtala-core/src/handles.rs`):** `PublicKeyHandle` (hashes ~1 MB `max` public key once + boxes McEliece key once — **14.8x** faster Max encrypt on Ryzen 7 PRO 3700U, `3,481.65 µs` → `235.05 µs` median), `SecretKeyHandle` (expanded decaps keys, zeroized on drop), `IdentityHandle` (`sign` **-33%**, `1,451.95 µs` → `971.50 µs`), `IdentityPublicHandle` (`verify` **2.19x**, `606.05 µs` → `277.10 µs`). Max auth-enc with both handles: `14,759 µs` → **`1,498.85 µs` (9.85x)**.
- **Session ratchet suites `0x13`/`0x14` (opt-in):** AES-256-GCM / ChaCha20-Poly1305 with HKDF-SHA256 ratchet and disjoint domain strings. Default `0x11`/`0x12` (HKDF-SHA512) unchanged; `accept()` auto-detects all four.
- **Level parallel (native only):** `rayon::join` for Balanced ML-KEM-1024 ‖ X25519 behind `parallel` feature; WASM remains serial (`--no-default-features`).
- **Opt-in `LiteEphemeralPool`:** `lite` only (NOT quantum-safe). Single-use, zeroized on consume/drop, capped at `4,096`, fail-closed on exhaustion (`172 µs` → **`5.30 µs`** median).
- **WASM v0.10.2 rebuilt** (`wasm-pack 0.13.1`, `--release`, `wasm-opt`, `lto="fat"`, `codegen-units=1`) into `npm/nodejs/`, `npm/web/`, `npm/bundler/`, and `web/assets/wasm/` (`qtala_bg.wasm`: **`498,911`** bytes, SHA-256 `E5B1A1F05DE52CF4D5421EDAA516A031366D093BB27794CA40862E8E9BF08507`). Exposes `PublicKeyHandle`, `IdentityHandle`, `IdentityPublicHandle`, `LiteEphemeralPool`, and `session_initiate_with_suite`.
- **Native Node.js (`napi-rs`):** `crates/qtala-napi` + `npm/loader.js` (`qtala/native` prefers `@qtala/native-*` optional platform packages, falls back cleanly to WASM). Measured on Node v22.22.0 `win32-x64`: Balanced enc **3.12x**, Balanced dec **3.40x**, Session **1.99x** vs WASM.
- **Python v0.10.2:** `PublicKeyHandle`, `IdentityHandle`, `IdentityPublicHandle`, `LiteEphemeralPool`, `session_initiate_with_suite` exposed in PyO3 + wheel/sdist verified in clean venv.
- **C FFI + Go cgo:** `crates/qtala-ffi` (`qtala.h`, opaque zeroize-on-free handles) + `bindings/go` with per-`GOOS`/`GOARCH` `cgo_flags.go`, `build-libs.sh`, and `windows-amd64` static lib.
- NOT 1.0: no independent external audit yet; never claim "unbreakable" or "fastest".

## 0.10.1 — 2026-12-27 (security self-audit fixes)
- **H1 fixed:** `Session::accept()` enforces a process-local bounded replay cache (`16,384` entries, fail-closed on duplicate or full) plus a random 32-bit `nonce_prefix` per `Session`, preventing `(key, nonce)` reuse on replayed handshakes while keeping ~1.0–1.1 µs steady-state speed.
- **H2 fixed:** `encrypt_authenticated` / `decrypt_authenticated` use a disjoint internal signature domain (`"QTala v1 internal auth-ct signature context"`) so public `sign()` can never be used as an oracle to forge authenticated ciphertext envelopes.
- **H3 fixed:** Leveled `encrypt_leveled` / `decrypt_leveled` now properly thread `FLAG_PADDED` and verify/strip padding via `unpad()`. Added `Level::rank()`, `encrypt_with_min_level()`, and `decrypt_with_min_level()` to reject downgrades fail-closed.
- **H4 fixed:** CLI `write_file_safe()` creates secret files atomically with `create_new(true)` and Unix mode `0o600` at creation time, rejects symlinks, requires `--force` to overwrite, rejects `in == out`, and zeroizes sensitive buffers on error paths.
- **H5 fixed:** Expanded `SecretKeyHandle` (WASM) and `SecretKey` (Python) with `decrypt_with_context`, `decrypt_with_min_level`, `decrypt_authenticated`, and `session_accept`; marked `export_secret()` deprecated for runtime use.
- **H6 resolved (rebuilt & verified 2026-12-27):** Production WASM rebuilt from `v0.10.1` source with `wasm-pack 0.13.1` (`--release`, `wasm-opt`, `lto="fat"`, `codegen-units=1`) into `npm/nodejs/`, `npm/web/`, `npm/bundler/`, and `web/assets/wasm/` (`qtala_bg.wasm`: `446,596` bytes, SHA-256 `2DC4AA69D5556F1670D499A93F37807D918C071A66C0D00B34EC2B636261E1E5`). Symbol-surface check added to `.github/workflows/release.yml` and passed locally (11/11 exports + full Node round-trip across `lite`/`compact`/`balanced`/`max`, handle API, context, min-level downgrade rejection, duplicate `session_accept` rejection).
- **New audit fixes:** `MAX_PUBLIC_KEY_LEN` / `MAX_SECRET_KEY_LEN` / `MAX_CIPHERTEXT_LEN` bounds checks in `levels.rs` (N1), constant-time `sender_hash` comparison in `decrypt_authenticated` (N2), explicit zeroization of rekey plaintext/seeds (N3).
- Regression tests added in `crates/qtala-core/tests/audit_regressions.rs`.
- NOT 1.0: no independent external audit yet; never claim "unbreakable" or "fastest".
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
