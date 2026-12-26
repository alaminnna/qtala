# QTala Benchmarks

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
