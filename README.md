<div align="center">

<img src="assets/cover.png" alt="QTala — Three locks. Three lines of code. Maximum security, no compromise." width="100%">

<img src="assets/logo-final.png" alt="QTala periodic-table element logo — QT, three locks" width="180">

# QTala

### Maximum-security post-quantum encryption.
### Three locks. Three lines of code.

**ML-KEM-1024 + X25519 + Classic McEliece** — a triple-hybrid key exchange
feeding an authenticated message layer, in Rust, npm (WASM: Node.js,
browser, and bundler builds), Python, and a CLI.

[![Version: v0.11.0](https://img.shields.io/badge/version-v0.11.0-f7d847)](CHANGELOG.md)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-green)](LICENSE-MIT)
[![Rust core](https://img.shields.io/badge/core-Rust-dea584)](crates/qtala-core)
[![npm: 0.11.0](https://img.shields.io/npm/v/qtala?color=f7d847)](https://www.npmjs.com/package/qtala)
[![PyPI: 0.11.0](https://img.shields.io/pypi/v/qtala?color=f7d847)](https://pypi.org/project/qtala/)
[![Go](https://img.shields.io/badge/Go-cgo%20FFI-00add8)](bindings/go)
[![C](https://img.shields.io/badge/C-qtala.h-555555)](crates/qtala-ffi)
[![GitHub Stars](https://img.shields.io/github/stars/alaminnna/qtala?style=social)](https://github.com/alaminnna/qtala)
[![Website](https://img.shields.io/badge/website-qtala.vercel.app-e0231a)](https://qtala.vercel.app/)
[![CI](https://img.shields.io/badge/CI-GitHub%20Actions-blue)](.github/workflows/ci.yml)
[![Status: not yet independently audited](https://img.shields.io/badge/status-not%20yet%20independently%20audited-orange)](docs/SECURITY.md)

</div>

> **First live integration (evaluation):** [Kotha](https://github.com/alaminnna/kotha) — anonymous 1-on-1 browser chat using QTala v0.11.0 `AuthSession` (Balanced · NIST Cat 5) via `qtala-wasm` with ephemeral identities, bounded out-of-order receive window, periodic full re-handshake, and ciphertext-only relay.

> **⚠️ Audit status — read this first.**
> QTala v0.11.0 has **not** been independently audited, and it is **not
> 1.0**. An internal self-review exists ([docs/AUDIT-v1.md](docs/AUDIT-v1.md)),
> but no third party has reviewed QTala. Do **not** use it to protect
> sensitive production data until it has had external review.
> It is published for evaluation, experimentation, and review.
> See [docs/SECURITY.md](docs/SECURITY.md).

---

<div align="center">
<img src="assets/demo-animated.svg" alt="QTala animated demo — three locks closing" width="800">
</div>

## What is QTala?

QTala is an encryption library built for one goal: **maximum security,
even against a future quantum computer, with no compromise on strength.**
Size and speed costs are accepted deliberately; simplicity of API is not
compromised.

Every message key is derived from **three independent key exchanges**
resting on three unrelated families of mathematics, combined with
HKDF-SHA512 and full transcript binding. This composition is called the
**QTala Triple Seal**:

| Layer | Algorithm | Mathematics | Standard / origin |
|---|---|---|---|
| 1 | **ML-KEM-1024** | Module lattices (Module-LWE) | NIST FIPS 203, Category 5 |
| 2 | **X25519** | Elliptic curves (Curve25519) | RFC 7748 |
| 3 | **Classic McEliece 6688128** | Error-correcting codes | McEliece, 1978 |

The derived 32-byte key then encrypts the message with an AEAD cipher:
**AES-256-GCM** or **ChaCha20-Poly1305**, chosen when the recipient
keypair is generated.

QTala has three modes, as distinct APIs — never silent flags on each
other:

| Mode | Suites | Sender known? | Shape |
|---|---|---|---|
| **Sealed box** (default `encrypt()`) | `0x01` AES-256-GCM, `0x02` ChaCha20-Poly1305 | **No — anonymous by design** | One-shot message to a static keypair |
| **Authenticated sender** (`encrypt_authenticated()`) | `0x03` AES-256-GCM, `0x04` ChaCha20-Poly1305 | Yes — ML-DSA-87 + Ed25519 hybrid signature, verified before decryption | One-shot message, recipient-bound |
| **Session** (`Session` / `session_initiate()`) | internal `0x11`/`0x12` | No — handshake is a sealed box (see limits) | Triple Seal handshake, then per-message symmetric ratchet, in-order only |

Plus: detached hybrid `sign()`/`verify()` with an identity keypair,
context-bound encryption (`encrypt_with_context()`), bucket padding,
and a `fingerprint()` helper for out-of-band public-key verification.

### Selectable difficulty levels (v0.10.0)

Default is always **`max`** (Triple Seal). Smaller profiles use distinct suite IDs;
`encrypt()`, `decrypt()`, and `Session` auto-detect the level from the header, and
legacy v0.9.0 / v0.1.0 ciphertexts still decrypt unchanged.

| Level | Algorithms | Quantum-safe? | Public key | Keygen med. | Decrypt 32B med. |
|---|---|---|---:|---:|---:|
| `lite` (`0x21`/`0x22`) | X25519 only | **No — NOT quantum-safe** | 42 B | 0.066 ms | 0.197 ms |
| `compact` (`0x23`/`0x24`) | ML-KEM-768 + X25519 | Yes (Cat 3) | 1,230 B | 0.137 ms | 0.301 ms |
| `balanced` (`0x25`/`0x26`) | ML-KEM-1024 + X25519 | Yes (Cat 5) | 1,614 B | 0.170 ms | 0.346 ms |
| **`max` (default, `0x01`/`0x02`)** | **ML-KEM-1024 + X25519 + Classic McEliece 6688128** | **Yes (Cat 5, 3 families)** | **1,046,610 B** | **1,732.08 ms** | **154.192 ms** |

*(Measured on AMD Ryzen 7 PRO 3700U, 4C/8T, `rustc 1.97.1`, portable `--release` with `opt-level=3`, `lto="fat"`, `codegen-units=1`. Batched zero-alloc `Session` AES-256-GCM: **1.1 µs send / 1.0 µs recv**, ~1M ops/sec single-direction vs 5.3 µs unbatched Signal-style HKDF-SHA256+ChaCha reference. See [docs/BENCHMARKS.md](docs/BENCHMARKS.md) for p95, caveats, and separate WASM numbers.)*

### Why three locks?

A single algorithm is a single point of failure. History is blunt about
this: SIKE reached the final round of NIST's post-quantum process and was
broken in about an hour on a laptop in 2022. If a breakthrough tomorrow
weakens lattice cryptography, QTala's elliptic-curve and code-based layers
still stand. If quantum computers arrive, the X25519 layer falls but the
other two hold. **Breaking QTala must require breaking three unrelated
maths problems at once** — that is the honest claim. QTala is not
"unbreakable"; no honest library claims that.

### How it works

<div align="center">
<img src="assets/architecture-animated.svg" alt="QTala Triple Seal architecture (animated)" width="100%">

```mermaid
flowchart LR
    MSG["Plaintext"] --> AEAD["AES-256-GCM<br/>or ChaCha20-Poly1305"]
    subgraph TRIPLE["Triple Seal — all three layers ON by default"]
        ML["ML-KEM-1024<br/>NIST FIPS 203 · Category 5"]
        X["X25519<br/>classical ECDH"]
        MC["Classic McEliece<br/>code-based · ~1 MB key"]
    end
    ML --> HKDF["HKDF-SHA512 combiner<br/>context + public-key hash<br/>fail-closed"]
    X --> HKDF
    MC --> HKDF
    HKDF --> KEY["Session / message key"]
    KEY --> AEAD
    AEAD --> CT["Ciphertext<br/>+1,919 B overhead"]
    style TRIPLE fill:#f5efe0,stroke:#141310
    style ML fill:#f7d847,stroke:#141310
    style MC fill:#141310,color:#f5efe0
```
</div>

```mermaid
flowchart LR
    subgraph Sender
        M[Message] --> AEAD[AEAD encrypt<br/>AES-256-GCM or<br/>ChaCha20-Poly1305]
        K1[ML-KEM-1024<br/>encapsulate] --> C[HKDF-SHA512<br/>combiner]
        K2[X25519<br/>ephemeral DH] --> C
        K3[Classic McEliece<br/>encapsulate] --> C
        C -->|32-byte message key| AEAD
    end
    AEAD --> CT[Ciphertext blob<br/>versioned, suite-tagged,<br/>header = associated data]
    CT --> D[Recipient decrypts<br/>with secret key]
```

The combiner input is the fixed-length concatenation of the three 32-byte
shared secrets; the HKDF salt binds a context string and the full
transcript (public-key hash + all three key-exchange components), and the
info string binds the suite. If **any** layer fails, the whole operation
fails — QTala never silently derives a key from a subset of layers
(fail-closed). Full construction: [docs/DESIGN.md](docs/DESIGN.md).
Byte-level format: [docs/FORMAT.md](docs/FORMAT.md).

## Quick start

Three functions, the same in every language: `keypair()`, `encrypt()`,
`decrypt()`.

<div align="center">
```mermaid
sequenceDiagram
    participant A as Alice
    participant B as Bob
    B->>B: keypair() — Triple Seal keys
    B-->>A: public key (~1 MB)
    A->>A: encrypt(public_key, "hello")
    Note over A: ML-KEM-1024 + X25519 + McEliece<br/>→ HKDF-SHA512 → AES-256-GCM
    A->>B: ciphertext
    B->>B: decrypt(secret_key, ciphertext)
    Note over B: all three layers must open<br/>one lock falling is not enough
```
</div>

### Rust

```rust
let kp = qtala::keypair()?;
let ct = qtala::encrypt(&kp.public, b"hello")?;
let pt = qtala::decrypt(&kp.secret, &ct)?;
assert_eq!(pt, b"hello");
```

### JavaScript / TypeScript (npm, WASM)

```js
const { keypair, encrypt, decrypt } = require("qtala");

const kp = keypair();
const ct = encrypt(kp.public, Buffer.from("hello"));
const pt = decrypt(kp.secret, ct);
console.log(Buffer.from(pt).toString()); // "hello"
```

### Python

```python
import qtala

public, secret = qtala.keypair()
ct = qtala.encrypt(public, b"hello")
pt = qtala.decrypt(secret, ct)
assert pt == b"hello"
```

> **Important:** the default `encrypt()` is an **anonymous sealed box**.
> Anyone who has the recipient's public key can encrypt to them, and the
> recipient **cannot tell who sent** a message. When sender identity
> matters, use the separate authenticated mode below — it is a distinct
> API and suite (`0x03`/`0x04`), never a silent flag on the sealed box.
> See [docs/SECURITY.md](docs/SECURITY.md).

### Authenticated sender

The sender holds an **identity keypair** (ML-DSA-87 + Ed25519; both
signatures must verify). The recipient must already know the sender's
identity public key through a trusted channel — QTala proves the
message came from that key, not who its owner is in the real world.

```rust
let sender_id = qtala::identity_keypair()?;
let ct = qtala::encrypt_authenticated(&recipient.public, &sender_id.secret, b"hello")?;
// Recipient: signature is verified before any decryption is attempted.
let pt = qtala::decrypt_authenticated(
    &recipient.secret, &recipient.public, &sender_id.public, &ct)?;
```

### Forward-secret session

One Triple Seal handshake delivers a root secret; after that, messages
use a per-message symmetric ratchet (direction-separated chains, old
chain keys zeroized as they advance). Messages must arrive **in order**
— replayed or out-of-order messages are rejected.

```rust
let (mut alice, handshake) = qtala::Session::initiate(&bob.public)?;
// ... deliver `handshake` to Bob ...
let mut bob_session = qtala::Session::accept(&bob.secret, &handshake)?;
let ct = alice.send(b"hello")?;
let pt = bob_session.recv(&ct)?;
```

> **Session limit, plainly:** a hybrid DH rekey
> (`rekey_offer` / `recv_rekey_offer` / `recv_rekey_response`, fresh
> ML-KEM-1024 + X25519 ephemeral keys) heals the session after a state
> leak against a **passive** attacker (post-compromise security after a
> completed round-trip). An **active** attacker holding leaked state can
> substitute their own rekey keys, because rekey offers are authenticated
> only by the current session chains, not identity signatures. Rekey
> periodically and after any suspected leak; quiesce normal messages
> during the round-trip. The handshake itself is an anonymous sealed
> box, so `accept()` does not authenticate who initiated the session.
> See [docs/SECURITY.md](docs/SECURITY.md).

## Installation

QTala v0.9.0 is built and tested locally; **packages are not yet published**
to crates.io, npm, or PyPI (publishing waits on owner approval and a
release pipeline — see the roadmap). The commands below are the planned
install paths once published; until then, build from source.

### Rust (planned)

```toml
[dependencies]
qtala = "0.9"
```

From source today:

```bash
git clone https://github.com/alaminnna/qtala
cd qtala
cargo test --release --locked
cargo run --release --example bench -p qtala-core
```

### npm (planned)

```bash
npm install qtala
```

The npm package is ready in `npm/` (`package.json` with
nodejs/web/bundler exports, types, README, licenses; prebuilt
`npm/nodejs/`, `npm/web/`, `npm/bundler/` WASM artifacts included, and
`scripts/build-npm.sh` rebuilds them with wasm-pack). It is **not yet
published** — publishing waits on owner approval and an npm token. The
browser (`qtala/web`) build requires the usual wasm-bindgen `init()`
call before use.

### Python (planned)

```bash
pip install qtala
```

The Python package is a PyO3 extension built with maturin, with type
stubs (`crates/qtala-python/qtala.pyi`) and complete PyPI metadata
(`crates/qtala-python/pyproject.toml`). The manual release workflow
(`.github/workflows/release.yml`) builds Linux/macOS/Windows wheels +
sdist and publishes only when dispatched with a PyPI token secret.
Nothing is on PyPI yet.

## API reference

### Core API (all languages)

| Function | Description |
|---|---|
| `keypair()` | Generate a recipient keypair (default suite `0x01`, AES-256-GCM) |
| `keypair_with_suite(suite)` | Generate a keypair for suite `0x01` (AES-256-GCM) or `0x02` (ChaCha20-Poly1305). The suite is fixed in the keypair; there is no per-message cipher selection and no automatic hardware-based switching |
| `encrypt(public, message)` | Anonymous sealed-box encryption to a public key (suites `0x01`/`0x02`) |
| `decrypt(secret, ciphertext)` | Decrypt a sealed-box ciphertext. Authenticated ciphertexts (`0x03`/`0x04`) are rejected here — use `decrypt_authenticated` |
| `encrypt_padded(public, message)` | Like `encrypt`, but pads plaintext to a bucket size to hide exact length (JS/Python; in Rust use `encrypt_with_options`) |
| `identity_keypair()` | Generate a sender identity keypair (ML-DSA-87 + Ed25519) |
| `sign(identity_secret, message)` / `verify(identity_public, message, signature)` | Detached hybrid signature; both signatures must verify |
| `encrypt_authenticated(recipient_public, sender_identity_secret, message)` | Authenticated-sender encryption (suites `0x03`/`0x04`); signature binds recipient key, sender identity, and the full inner ciphertext |
| `decrypt_authenticated(recipient_secret, recipient_public, sender_identity_public, ciphertext)` | Verify sender signature first, then decrypt |
| `session_initiate(recipient_public)` / `session_accept(recipient_secret, handshake)` | Start/accept a forward-secret session (Rust: `Session::initiate` / `Session::accept`); then `send()` / `recv()`, strictly in order |
| `encrypt_with_context(public, context, message)` / `decrypt_with_context(secret, context, ciphertext)` | Bind a caller context (e.g. `b"backup-v1"`) into key derivation; same context required to decrypt |
| `fingerprint(public)` | 64-byte SHA-512 fingerprint of a public key blob, for out-of-band verification |
| `wrap_secret(secret, passphrase)` / `unwrap_secret(wrapped, passphrase)` | Authenticated passphrase wrapping of a secret blob (AES-256-GCM + HKDF-SHA512; high-entropy passphrase only — HKDF is not password stretching) |
| `upgrade_secret_blob(secret)` | Migrate a legacy v1 secret blob to integrity-tagged v2 |
| `session.rekey_offer()` / `recv_rekey_offer(wire)` / `recv_rekey_response(wire)` | Hybrid DH rekey (ML-KEM-1024 + X25519) for post-compromise healing vs a passive attacker; `session.epoch` counts completed rekeys |
| `clear_buffer(buf)` | Overwrite a caller-held buffer with zeros |

### Rust-only

| Item | Description |
|---|---|
| `encrypt_with_options(public, message, EncryptOptions { pad_to_bucket })` | Sealed-box encryption with options (currently: bucket padding) |
| `encrypt_authenticated_with_options(...)` | Authenticated encryption with the same options |
| `Session::initiate_with_suite(public, sealed_suite)` | Session handshake in suite `0x02` instead of the AES default |
| `Keypair { public, secret }`, `IdentityKeypair { public, secret }` | Key blobs; `secret` is zeroized on drop |
| `Error` | `InvalidFormat`, `UnsupportedVersion`, `UnsupportedSuite`, `InvalidKey`, `DecryptionFailed`, `RandomFailed` |
| Suite constants | `SUITE_SEALED_AES_GCM` (`0x01`), `SUITE_SEALED_CHACHA` (`0x02`), `SUITE_AUTH_AES_GCM` (`0x03`), `SUITE_AUTH_CHACHA` (`0x04`) |

### JavaScript / TypeScript extras

| Item | Description |
|---|---|
| `kp.take_secret_handle()` | Move the secret into an opaque `SecretKeyHandle`; secret bytes stay inside WASM memory and are zeroized on `free()`/`clear()`/drop. **Preferred** over reading `kp.secret`, which copies raw bytes into JS |
| `handle.decrypt(ciphertext)` | Decrypt without exposing the secret |
| `handle.export_secret()` | Explicitly export raw secret bytes (only when you must persist the key) |
| `import_secret_handle(secret)` | Wrap previously persisted secret bytes in a handle |
| `session_initiate(public)` → `InitiatedSession` | `.handshake` bytes to deliver, `.take_session()` for the `Session` |

### Python extras

| Item | Description |
|---|---|
| `keypair_handle()` | Returns `(public, SecretKey)` where `SecretKey` is an opaque handle, zeroized on `close()`, context-manager exit, or drop |
| `SecretKey.decrypt(ciphertext)` | Decrypt without exposing the secret |
| `SecretKey.export_secret()` | Explicitly export raw secret bytes |
| `import_secret_handle(secret)` | Wrap previously persisted secret bytes in a `SecretKey` handle |
| `clear_buffer(bytearray)` | Zero a writable, C-contiguous buffer in place |
| `session_initiate(public)` | Returns `(Session, handshake_bytes)` |

### CLI

File encryption from the terminal (secret files written `0600` on Unix):

```bash
cargo run --release -p qtala-cli -- keygen recipient.pub recipient.secret
cargo run --release -p qtala-cli -- encrypt recipient.pub in.bin out.qtala [--pad]
cargo run --release -p qtala-cli -- decrypt recipient.secret out.qtala in.bin
cargo run --release -p qtala-cli -- identity sender.pub sender.secret
cargo run --release -p qtala-cli -- encrypt-auth recipient.pub sender.secret in.bin out.qtala
cargo run --release -p qtala-cli -- decrypt-auth recipient.secret recipient.pub sender.pub out.qtala in.bin
cargo run --release -p qtala-cli -- sign sender.secret in.bin in.sig
cargo run --release -p qtala-cli -- verify sender.pub in.bin in.sig
```

Full guide with key-storage guidance and common mistakes:
[docs/USAGE.md](docs/USAGE.md).

## Sizes and performance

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

Timings measured 2026-12-26 on an AMD EPYC 9D25 (x86_64, shared VM),
Rust release build, **on v0.1.0 sealed-box code** — the sealed-box path
is unchanged in 0.9.0, but no 0.9.0 timing run is recorded yet, so
these are labelled with the version they were measured on. Sizes are
exact and format-determined. Indicative, not a promise — methodology
and reproduction steps in [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

| Metric | Value |
|---|---|
| Key generation | ~1,254 ms |
| Public key | 1,046,610 bytes (~1.0 MB) |
| Secret key | 14,078 bytes (v2, integrity-tagged) |
| Ciphertext overhead | 1,919 bytes (any message size) |
| Encrypt 32 B / 1 KB / 1 MB | 3.7 / 3.2 / 5.6 ms |
| Decrypt 32 B / 1 KB / 1 MB | ~86 / 86 / 85 ms |
| Encrypt small messages | ~345 /sec (unloaded run) |
| Identity public / secret key | 2,637 / 73 bytes (exact) |
| Hybrid signature | 4,704 bytes (exact) |
| Authenticated ciphertext overhead | 6,705 bytes (exact, unpadded) |
| Session handshake | 2,175 bytes (exact) |
| Session message overhead | 62 bytes (exact) |

The ~1 MB public key is the Classic McEliece layer. That is the price of
a code-based lock that has resisted cryptanalysis since 1978, and QTala
pays it on purpose. Decrypt time is dominated by McEliece decapsulation.
Session mode amortizes key exchange across many messages: after one
2,175-byte handshake, each message carries 62 bytes of overhead.

<div align="center">
```mermaid
sequenceDiagram
    participant A as Alice
    participant B as Bob
    A->>B: session messages (per-message ratchet)
    Note over A,B: ~71,000 messages/sec · replay rejected
    A->>B: rekey_offer() — fresh ML-KEM-1024 + X25519
    B->>A: rekey response
    Note over A,B: new epoch — old leaked state becomes useless<br/>(post-compromise healing vs passive attacker)
    A->>B: session messages (new epoch)
```
</div>

Honest comparison: QTala measured (single run, shared VM) vs
typical/published ranges for other schemes — full table and caveats in
[docs/BENCHMARKS.md](docs/BENCHMARKS.md). QTala is slower and larger
by design; session mode runs ~71,000 messages/sec after handshake.

<div align="center">

</div>

## Security model in one page

**QTala protects against:**
- A network attacker recording ciphertexts today to decrypt later
  ("harvest now, decrypt later"), including with a future quantum computer
- Tampering: any modification of header or body fails AEAD verification
- A breakthrough against any **one** of the three key-exchange layers

**QTala does not protect against:**
- A compromised device, leaked secret key, or phishing — if the endpoint
  or key is gone, encryption cannot help
- Sender impersonation in sealed-box mode: it is anonymous by design.
  Authenticated mode proves possession of a sender identity key; it
  does not prove who owns that key in the real world, and session
  handshakes are anonymous
- Traffic analysis: message timing, frequency, and endpoints are visible;
  optional padding hides exact length only; recipient/sender key hashes
  in headers are recognizable to anyone who knows those keys
- Replay of one-shot (sealed/authenticated) ciphertexts: a captured
  ciphertext can be re-sent; add your own freshness (timestamps/nonces
  inside the plaintext) if you need it. Session messages reject replay
  and out-of-order delivery
- Loss of forward secrecy after static secret-key compromise: past
  one-shot ciphertexts to that keypair become decryptable if the secret
  key leaks. Sessions protect past messages; a leaked current session
  state exposes future messages until a hybrid DH rekey round-trip
  completes (passive-attacker healing; see honest limits)

**Design rules:** no home-grown primitives — only maintained crates
(`ml-kem`, `ml-dsa`, `x25519-dalek`, `ed25519-dalek`,
`classic-mceliece-rust`, `aes-gcm`, `chacha20poly1305`, `hkdf`, `sha2`,
`zeroize`), composed our way. (The crates are maintained; QTala's
composition is what has not been independently audited.)
Internal nonce generation (never caller-supplied), zeroized secrets,
header-first strict parsing with exact length checks before large
allocations, fail-closed combiner, unknown version/suite rejected,
`cargo-audit` + `cargo-deny` in CI with a pinned `Cargo.lock`.

Full threat model and disclosure policy: [docs/SECURITY.md](docs/SECURITY.md).
Design rationale and alternatives: [docs/DESIGN.md](docs/DESIGN.md).
Common questions: [docs/FAQ.md](docs/FAQ.md).

## Honest limits

- **Not "unbreakable."** No honest library claims that. The claim is:
  breaking QTala must require breaking three unrelated maths problems
  at once.
- **Not yet independently audited, not 1.0.** Do not protect sensitive
  production data with v0.9.0 until external review. An internal audit
  ([docs/AUDIT-v1.md](docs/AUDIT-v1.md)) lists what remains.
- **Big keys.** ~1 MB public keys and ~1.9 KB one-shot ciphertext
  overhead (~6.7 KB authenticated) make QTala wrong for
  bandwidth-starved use. Sessions reduce per-message overhead to 62
  bytes after the handshake. It is a maximum-security library, not a
  lightweight one.
- **Anonymous by default.** Sealed-box mode and session handshakes
  cannot prove who sent a message; authenticated mode can, for a sender
  identity key you already trust.
- **Post-compromise security needs a rekey.** Sessions have a symmetric
  ratchet plus a hybrid DH rekey (ML-KEM-1024 + X25519). Current-state
  compromise exposes future messages until a rekey round-trip completes,
  and only heals against a passive attacker (an active attacker with the
  leaked state can substitute rekey keys). Past messages stay protected.
- **Secret blobs are integrity-tagged (format v2)** with a 32-byte
  HMAC-SHA512 tag; tampered blobs are rejected before decapsulation.
  Honest limit: anyone holding the whole blob can recompute the tag, so
  it detects corruption/blind modification, not theft. For protection
  at rest use `wrap_secret()` with a high-entropy passphrase (HKDF is
  not password stretching) or an external KMS/HSM. Legacy v1 blobs still
  decrypt; migrate with `upgrade_secret_blob()`. Verify public keys by
  `fingerprint()`.

## Roadmap

| Version | Scope |
|---|---|
| v0.1.0 | Triple Seal sealed-box core, Rust + npm (WASM/Node) + Python bindings, format v1, bucket padding, handle APIs |
| **v0.9.0 (current)** | Authenticated suites `0x03`/`0x04` (ML-DSA-87 + Ed25519), identity keys + detached signatures, forward-secret sessions (symmetric ratchet + hybrid DH rekey), integrity-tagged secret blobs (v2) + passphrase wrap, context binding, `fingerprint()`, CLI, npm package (nodejs+web+bundler) and PyPI metadata ready, manual release workflow (wheels + npm), Python type stubs, fixed test vector, fuzz/property tests, internal audit ([docs/AUDIT-v1.md](docs/AUDIT-v1.md)) |
| Pre-1.0 | Independent external audit; signed/reproducible release artifacts; longer fuzz campaigns in CI; reserve names and publish only on owner approval |
| v1.0 | External review complete, stable format guarantee, docs site |
| v2.x | Enterprise layer: hosted key management, compliance, support |

## Repository layout

```
crates/qtala-core/    pure Rust core: all crypto composition, no I/O
crates/qtala/         public Rust API (re-exports core)
crates/qtala-cli/     command-line file encryption
crates/qtala-wasm/    wasm-bindgen binding for npm (nodejs/web/bundler)
crates/qtala-python/  PyO3 binding for PyPI (+ qtala.pyi type stubs)
docs/                 FORMAT, SECURITY, DESIGN, BENCHMARKS, USAGE, FAQ, AUDIT-v1
examples/             rust / node / python
fuzz/                 cargo-fuzz targets (decrypt, encrypt_arbitrary_pk)
tests/vectors/        fixed QTala format test vector + notes
```

## Contributing

Issues and pull requests are welcome. Because this is cryptography,
contributions follow stricter rules than a typical library:

- **Never invent primitives.** New algorithms enter only as new suites,
  using maintained crates, with a written design note first.
- **Format changes are forever.** Any change to [docs/FORMAT.md](docs/FORMAT.md)
  needs a version/suite bump and a migration story for old data.
- **Tests are mandatory:** roundtrip, tamper, wrong-key, and malformed-input
  cases for every change. `cargo test --release --locked` must pass
  (includes property/mutation tests and the fixed format vector); CI
  also builds the cargo-fuzz targets and runs `cargo-audit` and
  `cargo-deny`.
- **Honest claims only.** Documentation must name the real algorithms and
  state limits plainly. "Unbreakable" and similar claims will be rejected.
- Security vulnerabilities: report privately first — see
  [docs/SECURITY.md](docs/SECURITY.md). Do not open a public issue.

## Author

Built by **Al A Min ([@alaminnna](https://github.com/alaminnna))** — Dhaka, Bangladesh.
- Personal site: [alaminnna.ami.bd](https://alaminnna.ami.bd)
- QTala live demo & docs: [qtala.vercel.app](https://qtala.vercel.app)
- npm: [npmjs.com/package/qtala](https://www.npmjs.com/package/qtala)
- PyPI: [pypi.org/project/qtala](https://pypi.org/project/qtala/)
- GitHub: [github.com/alaminnna/qtala](https://github.com/alaminnna/qtala)

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.

Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in QTala by you shall be dual-licensed as above,
without any additional terms or conditions.

---

<div align="center">

**QTala** — Q for quantum, *tala* (তালা) for lock.
Three locks, three lines of code.

</div>
