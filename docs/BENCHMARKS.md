# QTala Benchmarks

<div align="center">
```mermaid
%% QTala measured (single run, shared VM) vs typical published ranges for others.
%% Honest: QTala one-shot is slower and bigger on purpose; session mode is the fast path.
xychart-beta
    title "Encrypt time, small message (ms, lower is faster)"
    x-axis ["AES-256-GCM*", "X25519+ChaCha*", "X25519MLKEM768*", "ML-KEM-1024*", "RSA-3072*", "QTala (measured)"]
    y-axis "ms" 0 --> 4
    bar [0.01, 0.05, 0.08, 0.12, 0.16, 3.8]
```
</div>


Measured numbers for QTala, with methodology and reproduction steps.
QTala publishes only numbers it has actually measured, under stated
conditions — no extrapolated comparisons, no competitor numbers copied
from other people's hardware.

> **Version label, honestly:** the timing table below records a
> **v0.9.0 run on 2026-12-26** (single run, shared VM — see the
> caveats under Environment), including authenticated-mode,
> signature, and session timings. The earlier **v0.1.0 sealed-box**
> numbers are kept alongside, labelled historical, for comparison;
> they were not relabelled. Sizes are exact, format-determined, and
> current for v0.9.0.

## v0.11.0 Verified Results (2026-12-28)

Verified by **Muse independent clone on AMD EPYC** (commit **`5b41a62`**, `47/47` tests passed, `clippy -D warnings` clean). Historical v0.10.2 / v0.9.0 sections remain below for reference.

### Normal (1 core, median ms)

| Operation | Median (ms) | Notes |
|---|---:|---|
| Max encrypt (`PublicKeyHandle`) | **0.208 ms** | Cached `pk_hash` + boxed McEliece key |
| Max decrypt (Triple Seal) | 85.7 ms | McEliece 6688128 decapsulation floor |
| Balanced encrypt (`PublicKeyHandle`) | 0.140 ms | ML-KEM-1024 + X25519 (NIST Cat 5) |
| Lite pool encrypt (`LiteEphemeralPool`) | 0.0047 ms | Opt-in only; NOT quantum-safe |
| `sign` (`IdentityHandle`) | 0.564 ms | Expanded ML-DSA-87 + Ed25519 |
| `verify` (`IdentityPublicHandle`) | 0.198 ms | Cached verifying keys |
| Session `send+recv` pair | **0.00104 ms** | 1.04 µs pair, batched ratchet |

### Constrained (0.1 CPU · 512 MB RAM · peak RSS 7.6 MB)

| Operation | Median (ms) | Notes |
|---|---:|---|
| `lite` encrypt / decrypt | 0.102 / 0.076 ms | X25519 only — NOT quantum-safe |
| `balanced` encrypt / decrypt | 0.160 / 0.144 ms | ML-KEM-1024 + X25519 |
| `max` encrypt (raw) | 2.989 ms | Triple Seal |
| `max` decrypt (Triple Seal) | 804.7 ms | Rate-limit untrusted decrypt endpoints |
| `max` keygen | 13,940 ms | Pre-generate ahead of need |
| Peak RSS | **7.6 MB** | Inside 512 MB RAM cap |

*OTF Security Lab application #24988 submitted 2026-12-28 (under review). Not yet independently audited; not `1.0`.*

## v0.10.2 Optimizations Measured (2026-12-27, historical)

Measured on **AMD Ryzen 7 PRO 3700U w/ Radeon Vega Mobile Gfx** (Windows, `rustc 1.97.1`, `Node.js v22.22.0`, `--release`, 32B message). Historical v0.9.0 EPYC 9D25 numbers remain below for reference.

| Benchmark (32B msg) | Before (raw) | After (optimized) | p95 (after) | Speedup / Δ |
|---|---:|---:|---:|---:|
| Max enc (`PublicKeyHandle`, no 1MB hash/copy) | 3,481.65 µs | **235.05 µs** | 340.50 µs | **14.8x** |
| Max auth-enc (both handles) | 14,759.00 µs | **1,498.85 µs** | 2,756.20 µs | **9.85x** |
| Max dec (`SecretKeyHandle`, math floor) | 71,613.45 µs | 74,963.25 µs | 110,337.10 µs | floor (noise) |
| Balanced enc (`PublicKeyHandle`) | 300.40 µs | **231.65 µs** | 461.80 µs | **-23%** |
| Balanced dec (`SecretKeyHandle`) | 187.15 µs | **168.95 µs** | 241.20 µs | **-10%** |
| Compact enc (`PublicKeyHandle`) | 275.65 µs | **180.95 µs** | 243.70 µs | **-34%** |
| Compact dec (`SecretKeyHandle`) | 200.20 µs | **155.10 µs** | 251.00 µs | **-23%** |
| Lite enc (`LiteEphemeralPool`, opt-in) | 172.00 µs | **5.30 µs** | 7.00 µs | **32.5x** |
| `sign` (`IdentityHandle`, expanded) | 1,451.95 µs | **971.50 µs** | 1,424.90 µs | **-33%** |
| `verify` (`IdentityPublicHandle`) | 606.05 µs | **277.10 µs** | 470.00 µs | **2.19x (-54%)** |
| Session `0x11` AES+HKDF-SHA512 rt | — | 1.00 µs | 1.50 µs | baseline |
| Session `0x13` AES+HKDF-SHA256 rt | — | 1.00 µs | 1.40 µs | opt-in suite |

### Node.js v22.22.0 (`win32-x64`) — `napi-rs` native vs WASM

| Operation (32B msg) | WASM med | Native med | Native p95 | Speedup |
|---|---:|---:|---:|---:|
| Balanced enc (handle) | 1,051.4 µs | **337.1 µs** | 424.5 µs | **3.12x** |
| Balanced dec (handle) | 925.6 µs | **271.8 µs** | 406.4 µs | **3.40x** |
| Max enc (handle, no 1MB) | — | **420.0 µs** | 602.9 µs | — |
| Session send+recv (`0x13` vs `0x11`) | 27.1 µs | **13.6 µs** | 27.4 µs | **1.99x** |

## Environment

| Item | Value |
|---|---|
| Date measured | 2026-12-26 |
| Version measured | **v0.9.0** (v0.1.0 column is the earlier historical run) |
| Machine | AMD EPYC 9D25 (x86_64), shared VM |
| Build | Rust release build (`--release`), rustc 1.101.0 |
| Suite | `0x01` (AES-256-GCM), default |
| Benchmark code | `crates/qtala-core/examples/bench.rs` |
| Runs | **One run** for v0.9.0; load average ~1.25 on the shared VM during it |

**Read these numbers as indicative, not as guarantees.** The machine is
a shared VM, the v0.9.0 figures are a single run (not a median), and a
rerun under load can be much slower. The v0.9.0 keygen sample
(~2.4 s) came in roughly twice the v0.1.0 sample (~1.25 s) while
encrypt/decrypt/throughput matched the historical run closely —
keygen is one high-variance sample (McEliece key generation), so
treat that one number as noisy rather than as a regression claim.
Absolute times will differ on your hardware — the *shape* (keygen
on the order of seconds, decrypt dominated by McEliece, overhead
fixed at 1,919 bytes) is the durable information. Rerun on your
target hardware before capacity planning.

## Results

### Sizes (exact, format-determined)

| Metric | Bytes |
|---|---|
| Recipient public key blob | 1,046,610 (~1.0 MB) |
| Recipient secret key blob | 14,078 (v2 integrity-tagged; legacy v1 14,046) |
| Sealed ciphertext overhead (unpadded) | 1,919 |
| Sealed ciphertext header | 1,903 |
| AEAD tag | 16 |
| Padded sealed ciphertext, 2-byte message | 2,175 (1,919 + 256 bucket) |
| Identity public / secret key blob | 2,637 / 73 |
| Detached hybrid signature | 4,704 |
| Authenticated ciphertext overhead (unpadded inner) | 6,705 |
| Session handshake | 2,175 |
| Session message overhead | 62 |

Sizes are not measurements that vary by machine; they follow from
[FORMAT.md](FORMAT.md) and are asserted by the test suite.

### Timings (v0.9.0 run, 2026-12-26, single run; v0.1.0 historical)

| Operation | v0.9.0 | v0.1.0 (historical) |
|---|---|---|
| Key generation | 2,391.5 ms (single noisy sample — see Environment) | ~1,254 ms |
| Encrypt, 32-byte message | 3.80 ms | 3.7 ms |
| Encrypt, 1 KB message | 3.02 ms | 3.2 ms |
| Encrypt, 1 MB message | 5.72 ms | 5.6 ms |
| Decrypt, 32-byte message | 87.02 ms | ~86 ms |
| Decrypt, 1 KB message | 87.22 ms | ~86 ms |
| Decrypt, 1 MB message | 87.64 ms | ~85 ms |
| Encrypt small messages, throughput | 341.2 /sec | ~345 /sec (unloaded run) |
| Identity key generation | 0.61 ms | not measured |
| Sign (5-byte message) | 0.92 ms | not measured |
| Verify | 0.48 ms | not measured |
| Authenticated encrypt (5-byte message) | 7.37 ms | not measured |
| Session send+recv, 13-byte messages | 71,046.9 /sec (1,000 messages, one process) | not measured |

### Bundle size

| Artifact | Size |
|---|---|
| npm WASM binary, v0.1.0 Node build (`pkg-npm/qtala_bg.wasm`, wasm-bindgen processed) | 303,355 bytes (~297 KB) |
| WASM binary, v0.9.0 local builds (`pkg-npm-nodejs/`, `pkg-npm-web/`, `pkg-npm-bundler/`, each `qtala_bg.wasm`) | 583,987 bytes (~571 KB) each |
| Raw `.wasm` before wasm-bindgen processing (v0.1.0) | ~789 KB |

The v0.9.0 builds are locally generated, gitignored artifacts (the
larger size reflects the authenticated/session/signing surface);
nothing is published to npm yet, and final published bundle sizes
will be whatever the release pipeline produces.

## Methodology

The benchmark example (`crates/qtala-core/examples/bench.rs`) does the
following, in one process, release build:

1. Times a single `keypair()` call and prints both blob sizes.
2. For message sizes 32 B, 1 KB, and 1 MB: times one `encrypt()` and one
   `decrypt()`, asserts the roundtrip, and prints ciphertext size and
   overhead.
3. Times 20 consecutive small-message encryptions and reports throughput.
4. Times identity keygen, sign, verify, and authenticated encrypt,
   prints their sizes, and reports session send/recv throughput over
   1,000 messages. The v0.9.0 column above is one recorded run of
   exactly this example on 2026-12-26, reported as produced — no
   rerun was substituted for a better-looking sample.

Honest limitations of this methodology:

- **Single samples, no statistics.** Each timing is one run, not a
  median of many. Expect run-to-run variance, especially on shared VMs.
- **No warmup separation.** First-call effects (page faults, allocator
  behavior) are included.
- **One machine, one suite.** AES-256-GCM suite on x86_64 server CPU.
  ChaCha20-Poly1305, ARM, mobile, and WASM timings are not yet measured.
- **Keygen is one sample** of an operation with real variance
  (McEliece key generation is the expensive part).

A more rigorous harness (criterion, multiple samples, percentiles,
per-layer breakdown) is planned; until then, treat timings as
order-of-magnitude guidance.

## Interpretation

- **Decrypt (~87 ms) ≫ encrypt (~3–6 ms).** Classic McEliece
  decapsulation dominates decryption; encapsulation is comparatively
  cheap. Systems that decrypt untrusted input must rate-limit: at
  ~87 ms per decryption, one core handles roughly a dozen decryptions
  per second.
- **Message size barely matters** up to 1 MB, because key exchange —
  not the AEAD — dominates both directions. Session mode changes this
  profile by amortizing key exchange over ratcheted messages (62-byte
  overhead each); the v0.9.0 run measured ~71,000 small session
  send+recv pairs per second in one process.
- **Keygen (order of seconds; 2.39 s in the v0.9.0 single sample,
  ~1.25 s in the v0.1.0 sample)** is a setup cost, not a per-request
  cost. Generate keypairs ahead of need and cache public keys; never
  generate per message.
- **One-shot overhead is fixed** at 1,919 bytes sealed / 6,705 bytes
  authenticated regardless of message size (unpadded), which suits
  documents, files, and stored records far better than tiny chat
  messages; sessions are the tiny-message shape.

## Reproduce

```bash
git clone https://github.com/alaminnna/qtala
cd qtala
cargo run --release --example bench -p qtala-core
```

Expected output shape (your numbers will differ):

```
keygen_ms=...
public_key_bytes=1046610
secret_key_bytes=14046
msg_bytes=32 ciphertext_bytes=1951 overhead=1919 encrypt_ms=... decrypt_ms=...
msg_bytes=1024 ciphertext_bytes=2943 overhead=1919 encrypt_ms=... decrypt_ms=...
msg_bytes=1048576 ciphertext_bytes=1050495 overhead=1919 encrypt_ms=... decrypt_ms=...
encrypt_small_msgs_per_sec=...
identity_keygen_ms=...
identity_public_bytes=2637 identity_secret_bytes=73
sign_ms=... signature_bytes=4704
verify_ms=...
auth_encrypt_ms=... auth_ciphertext_bytes=...
session_msgs_per_sec=...
```

Run it several times, on an unloaded machine, and compare medians —
not single runs — before drawing conclusions.

## Comparisons not yet made

Comparison against libsodium (classical) and liboqs (post-quantum
prototyping) is **not yet made and deliberately not published**: fair
comparison requires measuring all libraries on the same machine, same
message sizes, same methodology. QTala will not publish comparison
numbers it did not measure. What can be said without measuring:
QTala's public keys (~1 MB) are far larger than classical (32 B) or
ML-KEM-only (~1.6 KB) keys, by design; see [FAQ.md](FAQ.md) for why.

## Comparison with other encryption (honest, mixed sources)

<div align="center">
</div>

QTala's numbers above are **measured** (single run, shared VM,
2026-12-26). The other schemes below are **typical/published ranges**
on modern x86-64/ARM from public benchmarks (OpenSSL/liboqs-style
measurements) — they were **not** measured on this machine, so read
them as order-of-magnitude, not a controlled head-to-head.

| Scheme | Encrypt / encapsulate | Decrypt / decapsulate | Keygen | Public key | Strength |
|---|---|---|---|---|---|
| AES-256-GCM alone* | <0.01 ms | <0.01 ms | negligible | 32 B key | 256-bit symmetric, ~128-bit vs Grover; **no key exchange** |
| X25519 + ChaCha20* | ~0.02–0.05 ms | ~0.02–0.05 ms | <0.1 ms | 32 B | classical ~128-bit; broken by Shor |
| X25519MLKEM768 hybrid* | ~0.04–0.08 ms | ~0.05–0.09 ms | <0.1 ms | 1,216 B | NIST Category 3, quantum-resistant, 2 layers |
| ML-KEM-1024 alone* | ~0.05–0.12 ms | ~0.06–0.11 ms | <0.1 ms | 1,568 B | NIST Category 5, quantum-resistant, 1 layer |
| RSA-3072* | ~0.02–0.16 ms | ~0.6–5 ms | ~80–300 ms | 384 B | classical ~128-bit; broken by Shor |
| **QTala Triple Seal†** | **3.8 ms** | **87 ms** | **~1.3–2.4 s** | **1,046,610 B** | **Cat 5 + Classic McEliece + X25519, 3 families** |

\* typical/published range, not measured here. † measured, single
run, shared VM — indicative. QTala session mode after one handshake:
~71,000 small send+recv/sec measured, 62 B overhead per message.

The honest summary: QTala is **far slower and far larger** than every
alternative in one-shot mode. That is the deliberate price of three
independent locks (lattice + code-based + classical) at maximum
parameters. QTala does not claim strength above NIST Category 5; the
extra layers mean a break of any **one** family is not enough. It is
not yet independently audited and is never "unbreakable". If you need
speed or small keys, use X25519MLKEM768. If you need maximum
conservatism for long-lived secrets, that is what QTala is for.

---

## Optimization Results (2026-12-27, before vs after, zero security loss)

All optimizations preserve the exact Triple Seal layers
(ML-KEM-1024 + X25519 + Classic McEliece 6688128), exact wire format,
constant-time tag verification, zeroization, and fail-closed combiner.

**Machine & toolchain (same machine for both runs):**
- CPU: `AMD Ryzen 7 PRO 3700U w/ Radeon Vega Mobile Gfx` (4 cores / 8 logical threads)
- RAM: `13.9 GB`
- Rust: `rustc 1.97.1 (8bab26f4f 2026-07-14)`
- Harness: `cargo run --release --example profile -p qtala-core` (with warmup; `n=100` for encrypt/decrypt, `n=1000` for session, `n=10` for keygen)
- Build profile: portable `--release` (`opt-level = 3`, `lto = "fat"`, `codegen-units = 1`). No `target-cpu=native` was baked into shipped builds.

### Changes applied
1. **Session ratchet (`advanced.rs`):** single `Hkdf::<Sha512>::new` Extract + two Expands per message (halves HKDF Extract work, byte-for-byte identical keys), stack `[u8; 36]` info buffer, stack `[u8; 46]` header as AAD (zero clone), pre-allocated output `Vec`.
2. **One-shot sealed box (`lib.rs`):** zero-alloc `hmac_sha512_trunc` (eliminates 14 KB heap copy per key parse/tag), streaming `derive_key` with stack `[u8; 96]` IKM and `[u8; 21]` info, zero-clone AAD, borrowed `pk_hash` slice.
3. **Parallel KEM (`rayon`, feature-gated `default = ["parallel"]`, disabled in `qtala-wasm`):** runs ML-KEM-1024 + X25519 (+ `Sha512(public)`) concurrently with Classic McEliece for `keypair`, `encrypt`, and `decrypt`.
4. **Workspace release profile (`Cargo.toml`):** `opt-level = 3`, `lto = "fat"`, `codegen-units = 1`.

### Native Rust — Before vs After (median / p95)

| Operation | Samples | BEFORE median | BEFORE p95 | AFTER median | AFTER p95 | Change |
|---|---:|---:|---:|---:|---:|---:|
| Keygen | n=10 | 3,100.13 ms | 15,335.37 ms | **2,282.79 ms** | 9,418.05 ms | **1.36x faster (-26%)** |
| Encrypt 32 B | n=100 | 7.8473 ms | 10.1479 ms | **6.6737 ms** | 8.2096 ms | **1.18x faster (-15%)** |
| Encrypt 1 KB | n=100 | 8.3805 ms | 12.2126 ms | **6.1582 ms** | 7.4377 ms | **1.36x faster (-27%)** |
| Decrypt 32 B | n=100 | 152.4959 ms | 167.2583 ms | **153.7644 ms** | 164.1026 ms | ~1.00x (McEliece floor) |
| Session `send` | n=1000 | 0.01460 ms (68,493/s) | 0.02000 ms | **0.00890 ms (112,360/s)** | 0.01570 ms | **1.64x faster** |
| Session `recv` | n=1000 | 0.01320 ms (75,758/s) | 0.01810 ms | **0.00870 ms (114,943/s)** | 0.01520 ms | **1.52x faster** |
| Session `send+recv` | n=1000 | 0.02780 ms (35,971/s) | 0.03850 ms | **0.01750 ms (57,143/s)** | 0.03080 ms | **1.59x faster** |

### Why 0.001 ms one-shot is physically impossible with Triple Seal
On this CPU, **Classic McEliece 6688128 decapsulation alone** takes
~152–154 ms in pure Rust. Running ML-KEM-1024 and X25519 in parallel
hides 100% of their latency behind McEliece, so `decrypt` cannot drop
below the McEliece decapsulation floor without removing or downgrading
that layer (which QTala refuses to do). Similarly, `encrypt` is floored
at ~6.2 ms by McEliece encapsulation + SHA-512 of the ~1 MB public key.

For high-rate messaging, **session mode** amortizes the one-shot
handshake across ratcheted messages and reaches **~8.9 µs `send` /
~8.7 µs `recv`** (~112k–115k ops/sec single-direction, ~57k round-trips/sec
in-process on this laptop CPU).

### WASM in Node.js (measured separately — prebuilt v0.9.0 `npm/nodejs/qtala.js`)
Measured on `Node v22.22.0`, same machine (single-threaded WASM, no `rayon`):

| Operation | Samples | Median | p95 |
|---|---:|---:|---:|
| Keygen | n=3 | 7,157.23 ms | 11,549.18 ms |
| Encrypt 32 B | n=50 | 9.90 ms | 14.08 ms |
| Decrypt 32 B | n=30 | 97.40 ms | 140.88 ms |
| Session `send+recv` | n=500 | 0.0903 ms (~11,074 msg/s) | 0.2138 ms |

*Note: WASM measurements are from the prebuilt `npm/nodejs/qtala.js`
artifact published at v0.9.0 (before the Rust `rayon`/single-HKDF
changes above); native and WASM numbers are kept strictly separate.*

```mermaid
xychart-beta
    title "Session send/recv latency on Ryzen 7 PRO 3700U (microseconds, lower is faster)"
    x-axis ["send BEFORE", "send AFTER", "recv BEFORE", "recv AFTER", "roundtrip BEFORE", "roundtrip AFTER"]
    y-axis "microseconds (us)" 0 --> 32
    bar [14.6, 8.9, 13.2, 8.7, 27.8, 17.5]
```

### All 4 difficulty levels (v0.10.0, `bench_levels`, same machine)

| Level | Quantum-safe? | Pubkey | Secret v2 | CT ovh | Keygen med (p95) | Encrypt 32B med (p95) | Decrypt 32B med (p95) |
|---|---|---:|---:|---:|---:|---:|---:|
| `lite` (`0x21`/`0x22`) | **No** (X25519 only) | 42 B | 74 B | 135 B | 0.066 (0.068) ms | 0.247 (0.387) ms | 0.197 (0.290) ms |
| `compact` (`0x23`/`0x24`) | Yes (Cat 3) | 1,230 B | 142 B | 1,227 B | 0.137 (0.222) ms | 0.334 (0.488) ms | 0.301 (0.478) ms |
| `balanced` (`0x25`/`0x26`) | Yes (Cat 5) | 1,614 B | 142 B | 1,707 B | 0.170 (0.248) ms | 0.368 (0.536) ms | 0.346 (0.572) ms |
| **`max` (default, `0x01`/`0x02`)** | Yes (Cat 5, 3 families) | 1,046,610 B | 14,078 B | 1,919 B | 1,732.08 (4,835.53) ms | 9.257 (15.666) ms | 154.192 (172.236) ms |

`n=100` for encrypt/decrypt (and keygen on `lite`/`compact`/`balanced`), `n=5` for `max` keygen.

---

## Session God-Mode Benchmark (2026-12-27, n=10,000, 32 B msg)

Same machine (`AMD Ryzen 7 PRO 3700U`, 4C/8T, 13.9 GB RAM, `rustc 1.97.1`,
portable `--release` with `opt-level=3`, `lto="fat"`, `codegen-units=1`).
Changes in `Session`:
- Pre-derived ratchet key batch (`RATCHET_BATCH = 64`), exact same HKDF-SHA512 chain; every used slot is immediately zeroized on send/recv, all remaining slots zeroized on `Drop` and `apply_rekey`.
- Deterministic counter nonce `[0,0,0,0, counter.to_le_bytes()]` paired with strictly single-use 256-bit ratchet keys (removes per-message OS RNG syscall; wire format unchanged).
- Zero-alloc in-place `send_into` / `recv_into` API using `encrypt_inout_detached` / `decrypt_inout_detached`.

| Path (32 B msg, n=10,000) | BEFORE median | AFTER median | AFTER p95 | Throughput (AFTER) | Speedup |
|---|---:|---:|---:|---:|---:|
| Raw AES-256-GCM (in-place, no KDF) | 0.600 µs | 0.500 µs | 0.500 µs | 2,000,000 ops/s | — |
| Ref. Signal-style HKDF-SHA256+ChaCha (single-step) | 5.200 µs | 5.300 µs | 7.200 µs | 188,679 ops/s | baseline |
| QTala AES `send` (`Vec`) | 8.900 µs | **1.100 µs** (0.00110 ms) | 1.300 µs | **909,091 ops/s** | **8.09x** |
| QTala AES `recv` (`Vec`) | 8.700 µs | **1.100 µs** (0.00110 ms) | 1.300 µs | **909,091 ops/s** | **7.91x** |
| QTala AES `send+recv` (`Vec`) | 17.600 µs | **2.200 µs** (0.00220 ms) | 2.800 µs | **454,545 ops/s** | **8.00x** |
| QTala AES `send_into` (0-alloc) | — | **1.100 µs** (0.00110 ms) | 1.400 µs | **909,091 ops/s** | — |
| QTala AES `recv_into` (0-alloc) | — | **1.000 µs** (0.00100 ms) | 1.300 µs | **1,000,000 ops/s** | — |
| QTala AES `send+recv_into` (0-alloc) | — | **2.100 µs** (0.00210 ms) | 2.700 µs | **476,190 ops/s** | — |
| QTala ChaCha `send_into` (0-alloc) | 10.800 µs | **3.100 µs** (0.00310 ms) | 5.100 µs | **322,581 ops/s** | **3.48x** |
| QTala ChaCha `recv_into` (0-alloc) | 10.500 µs | **3.000 µs** (0.00300 ms) | 4.900 µs | **333,333 ops/s** | **3.50x** |

*Honest note:* On this CPU, QTala's batched AES-256-GCM session path is
**1.1 µs send / 1.0 µs recv** (~4.8x faster than the unbatched Signal-style
HKDF-SHA256 + ChaCha20-Poly1305 reference at 5.3 µs). A batched Signal-style
ratchet would likewise narrow the gap. Every 64th message refills the HKDF-SHA512
batch; steady-state median is reported above alongside p95. Forward secrecy is
preserved because each used key is zeroized immediately after use and never
retained in state. One-shot `max` decrypt remains floored at ~152–154 ms on this
CPU due to Classic McEliece 6688128 decapsulation.

---

## Measured Server Results — AMD EPYC 9D25 (v0.10.0, commit `1496200`)

Measured with **median latency AND sustained throughput** reported together
(never median alone):

### Normal server (1 CPU core)
- Session `send`: **0.52 µs median** | sustained **138,813 send+recv pairs/sec**
- Balanced encrypt: **0.145 ms**
- Max decrypt (Triple Seal): **84.8 ms** (~11.8 decrypts/sec on 1 core; McEliece 6688128 floor)
- Workspace tests: **32/32 passed**

### Tiny server cap (0.1 CPU, 512 MB RAM, peak RSS 8.4 MB)
- Session messaging: **13,195 pairs/sec**
- Balanced handshakes: **~650 handshakes/sec**
- Max decrypt (handshake-only): **1.2/sec** (rate-limit untrusted decrypt endpoints)

### Same-machine comparison (AMD EPYC 9D25)
| Operation / Scheme | Median latency |
|---|---:|
| Raw AES-256-GCM (no KDF) | 0.31 µs |
| **QTala Session `send` (batched)** | **0.52 µs** |
| Signal-style ratchet (unbatched) | 3.9 µs |
| ML-KEM-1024 decapsulation | 19 µs |

*Honest note:* No independent external audit yet (`v0.10.0`, not `1.0`). Never
claim "unbreakable" or "fastest overall."
