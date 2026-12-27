# QTala Design

<div align="center">
<img src="../assets/architecture-animated.svg" alt="QTala architecture (animated)" width="100%">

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


This document explains *why* QTala is built the way it is: the layer
choices, the combiner construction, the failure philosophy, the known
limits of each mechanism, and the alternatives that were considered and
rejected. The byte-level contract is [FORMAT.md](FORMAT.md); the threat
model is [SECURITY.md](SECURITY.md).

## Design goals, in priority order

1. **Maximum security, no compromise.** Strength first; size and speed
   costs are accepted. This is a deliberate product decision, not an
   oversight: QTala is for users who would rather pay 1 MB keys than
   wonder whether one algorithm will hold.
2. **Survive a breakthrough.** No single mathematical assumption should
   be load-bearing. A future result against lattices, elliptic curves,
   *or* code-based cryptography must not, by itself, expose plaintexts.
3. **Quantum resistance today.** Ciphertexts recorded now must stay
   sealed against a future quantum computer (harvest-now-decrypt-later).
4. **Misuse resistance.** A three-function API with no caller-supplied
   nonces, no algorithm negotiation, and no dangerous options. The
   easiest way to use QTala must also be the safe way.
5. **Honesty.** Real algorithm names everywhere; limits stated plainly;
   never "unbreakable".
6. **Future-proof structure.** Versioned, suite-tagged formats so
   algorithms can rotate without breaking old data (crypto agility).

Non-goals: lightweight/small keys, metadata protection, and being a
full messaging protocol (no groups, multi-device, PKI, or out-of-order
delivery — see [Alternatives](#alternatives-considered)). Sender
authentication and session forward secrecy were added in v0.9.0 as
distinct modes, with a hybrid DH rekey for post-compromise healing
against a passive attacker; identity-authenticated rekey offers remain
a pre-1.0 decision in [AUDIT-v1.md](AUDIT-v1.md).
QTala 0.9.0 is not 1.0 and has not been independently audited.

## Why three layers

| Layer | Assumption | If it falls… |
|---|---|---|
| ML-KEM-1024 | Module-LWE over lattices is hard, classically and quantumly | X25519 + McEliece still protect the key |
| X25519 | Elliptic-curve discrete log is hard classically | Expected to fall to a large quantum computer (Shor); ML-KEM + McEliece still protect the key |
| Classic McEliece 6688128 | Decoding random linear codes is hard | ML-KEM + X25519 still protect the key |

The three assumptions come from unrelated mathematics, with different
attack surfaces and different histories:

- **ML-KEM-1024** is the NIST-standardized (FIPS 203) post-quantum KEM at
  the highest category (Category 5, comparable to AES-256 key search).
  It is the modern, scrutinized default the whole industry is migrating
  to — but lattice cryptography is comparatively young, and its
  long-term cryptanalysis record is still being written.
- **X25519** is the battle-tested classical layer: tiny keys, fast,
  extremely widely reviewed. It is quantum-vulnerable, and QTala treats
  it as defense-in-depth for the classical world, never as the sole
  protection.
- **Classic McEliece** is the conservative elder: proposed in 1978, it
  has resisted nearly five decades of cryptanalysis, including the
  quantum era's attention. Its cost is the famous one — a ~1 MB public
  key — which is precisely why mainstream libraries skip it and why
  QTala, optimizing for maximum security, includes it.

Any *two* of these would already be a defensible hybrid. QTala uses all
three because its stated goal is the top of the strength scale, and
because the failure modes are genuinely independent: there is no known
technique that simultaneously breaks Module-LWE, Curve25519, and
Goppa-code decoding.

### Why ML-KEM-1024 and not ML-KEM-768?

NIST recommends ML-KEM-768 as the general default. QTala's goal is not
"general default" but maximum margin: Category 5 (1024) is the parameter
set required for US national-security systems under CNSA 2.0, and the
size/speed delta over 768 is small next to the McEliece layer QTala
already pays for. When the product promise is "top level, no compromise",
shipping the middle parameter set would contradict it.

### Why a KEM combiner instead of encrypting with each layer?

Encrypting the message three times (once per layer) would triple
ciphertext handling and create three separate authentication surfaces.
Instead, each layer contributes a 32-byte shared secret to a single
HKDF derivation, producing one message key for one AEAD encryption.
This is the standard hybrid-KEM pattern (cf. TLS hybrid key exchange):
security holds if **at least one** component KEM remains secure, provided
the combiner is sound — which is why the combiner gets its own section.

## Combiner construction

```
transcript = SHA512(public_key_blob) || mlkem_ct || x25519_eph_pk || mceliece_ct
salt       = SHA512("QTala v1 Triple Seal sealed-box context" || transcript)
ikm        = mlkem_ss || x25519_ss || mceliece_ss      (32 + 32 + 32 bytes)
info       = "QTala v1 message key" || suite_byte
message_key = HKDF-SHA512(ikm, salt, info, 32)
```

Design points, and why each is there:

- **Fixed-length concatenation.** Every shared secret is exactly 32
  bytes, so concatenation is unambiguous without length prefixes. An
  attacker cannot shift bytes between layers to create a colliding IKM.
- **Transcript in the salt.** Binding the recipient public-key hash and
  all three key-exchange components means the derived key is specific to
  this recipient and this exact exchange. Component substitution,
  cross-recipient replay, and mix-and-match across messages all derive
  the wrong key and fail AEAD verification. This also gives a form of
  key-compromise impersonation resistance for the sealed box: ciphertexts
  are bound to the intended recipient key.
- **Context string.** `"QTala v1 Triple Seal sealed-box context"`
  domain-separates this derivation from any other protocol that might
  ever use the same shared secrets. Authenticated mode deliberately
  reuses this exact sealed-box derivation for its inner ciphertext and
  adds authentication as an outer signature wrapper, so the inner
  layer has one construction to review, not two.
- **Caller context.** An optional caller context is appended to the
  transcript (`"QTala ctx" || u64_le(len) || context`), binding the
  derived key to a purpose. Empty context adds nothing, keeping v0.1
  ciphertexts decryptable — compatibility by construction, pinned by
  the fixed test vector.
- **Suite in the info string.** AES-256-GCM and ChaCha20-Poly1305 suites
  derive independent keys even from identical shared secrets, and a
  ciphertext relabeled with another suite cannot verify.
- **HKDF-SHA512** (not SHA-256) to match the 256-bit security target with
  margin, and because the transcript hash is already SHA-512.
- **Header as associated data.** The entire ciphertext header (magic
  through nonce) is AEAD associated data, so header fields — version,
  suite, flags, key fingerprint, component lengths — are authenticated,
  not just the body.

### Fail-closed, always

If any layer fails — ML-KEM encapsulation key failing FIPS 203 input
checks, X25519 producing a non-contributory (small-order) result,
McEliece decapsulation error, RNG failure — the operation returns an
error. QTala **never** derives a key from a subset of layers, never falls
back to a weaker suite, and never releases partial plaintext. Silent
degradation is how hybrid schemes die; the error paths are part of the
security design, and the test suite covers tamper, wrong-key,
bad-version/suite, authenticated-suite-passed-to-sealed-decrypt,
truncation, corrupted-length, impersonation/transplant, session
replay/reordering, property/mutation, and fixed-vector cases.

## Message layer: two AEADs, chosen at keygen

Suite `0x01` uses AES-256-GCM; suite `0x02` uses ChaCha20-Poly1305. Both
are 256-bit-key AEADs with 12-byte nonces and 16-byte tags, so the format
is identical apart from the suite byte.

The suite is fixed in the keypair rather than negotiated per message or
auto-selected by hardware detection. Negotiation is a downgrade surface;
auto-selection makes behavior differ silently across devices and
complicates the format. A recipient who prefers ChaCha20 (e.g. no AES
hardware) generates a suite-`0x02` keypair once, and every sender follows
automatically. Both ciphers are quantum-resistant at 256-bit keys
(Grover's algorithm at most halves effective strength, leaving ~128-bit
security).

Nonces are generated internally from OS randomness for every message,
and every message also gets a fresh derived key, so nonce reuse across
messages is not a practical concern and callers cannot cause it.

## Authenticated mode: hybrid signatures as an outer wrapper

Sender identity is a second hybrid: **ML-DSA-87** (FIPS 204, Category
5, post-quantum) + **Ed25519** (classical, strict verification). Both
must verify — the same "no single load-bearing assumption" rule as the
Triple Seal, applied to authentication. Signatures sign a
domain-separated SHA-512 digest, never raw messages.

Authenticated ciphertexts (suites `0x03`/`0x04`) wrap an ordinary
sealed-box inner ciphertext; the signature binds the recipient public
key hash, the sender identity hash, and the full inner ciphertext.
Design consequences, deliberately chosen:

- **Verify before decrypt.** Forged-sender input never reaches the
  expensive McEliece decapsulation, and no decryption oracle is exposed
  to unauthenticated senders.
- **No transplant.** Binding the recipient hash stops re-addressing a
  ciphertext to another recipient; binding the sender hash and inner
  bytes stops substitution.
- **One inner construction.** The sealed-box combiner/format is reused
  unchanged; the new surface is the wrapper parsing and signature
  verification, both fail-closed.
- **Cost is explicit:** 4,786 bytes of wrapper+signature over the
  inner ciphertext (6,705 + len(message) total unpadded), and the
  sender identity hash is visible in the header.

What it does not do: prove real-world identity (key distribution is
out of band), provide freshness (replay still decrypts), or add
forward secrecy against static-key compromise.

## Session mode: symmetric ratchet, honestly bounded

A session root secret (32 random bytes + 16-byte session ID) is
delivered inside a padded Triple Seal handshake, then two
direction-separated HKDF chains ratchet per message: each message key
and next chain value are HKDF outputs of the current chain, and the
old chain is zeroized. This gives forward secrecy for **past**
messages against current-state compromise, strict in-order delivery
with replay/reordering rejection, and 62-byte per-message overhead.

The bound, stated plainly: a hybrid DH rekey (fresh ML-KEM-1024 + X25519 ephemeral keys) heals a
leaked session against a passive attacker after a completed round-trip;
an active attacker holding leaked state can substitute rekey keys
(offers are authenticated only by the current chains).
A leaked recipient static key still opens a recorded handshake. The
handshake is an anonymous sealed box, so sessions do not authenticate
their initiator. A failed `recv` does not advance state, so garbage
cannot desynchronize a session. Identity-authenticated rekey offers
remain a pre-1.0 decision
([AUDIT-v1.md](AUDIT-v1.md)). This is a deliberately small session
construction, not a Signal/MLS replacement.

## Parsing: header-first, exact, bounded

McEliece-sized components make naive parsing a denial-of-service vector:
a forged length field could force megabyte allocations per request.
QTala therefore parses defensively (full rules in
[FORMAT.md](FORMAT.md#parsing-rules)):

1. Total input size caps are checked before anything else.
2. Magic, version, and suite are validated from the first 10 bytes.
3. Each declared component length must **exactly** equal the suite's
   fixed size, checked before allocating or copying that component.
4. Trailing bytes in key blobs, unknown flag bits, and truncation are
   errors.

The result: hostile input is rejected in microseconds with bounded
memory, and there is exactly one valid encoding of any key or ciphertext
(no malleable alternate encodings).

## Handle APIs and their honest limits

In JavaScript (WASM) and Python, secret keys can be held as **opaque
handles** (`SecretKeyHandle` / `SecretKey`) so raw secret bytes never
enter JS/Python memory during normal use. Handles zeroize on
drop/close/free, and `clear_buffer` helpers zero caller-held copies.

The limit, stated plainly: handles **reduce** exposure, they do not
eliminate it. Persisting a key requires exporting raw bytes
(`export_secret()`), and at that moment the bytes exist in caller memory
and storage, governed by the caller's security. A compromised JS/Python
process can also simply *use* a handle to decrypt, even without reading
the key. Handles protect against accidental leakage (logging, stray
copies, GC-retained buffers), not against a fully compromised runtime.
Documentation says so wherever handles are introduced.

## Padding and its honest limits

Optional bucket padding (`encrypt_padded`) frames plaintext to the next
bucket size (256 B … 64 MiB) inside the AEAD, hiding exact message
length. It does not hide timing, frequency, endpoints, total volume, or
the recipient fingerprint in the header. It is a length-hiding tool, not
traffic-analysis protection, and it is opt-in because it costs
bandwidth; whether it becomes default will be decided after user testing
and documented either way. Session handshakes are always padded;
session messages are not padded by QTala.

## Crypto agility

Every blob carries a version byte; ciphertext/key/session blobs also
carry a suite byte. New algorithms, modes, or parameter sets arrive as
new suites (or a new version for layout changes); old blobs stay
readable; unknown values are rejected. Suites `0x03`/`0x04`
(authenticated sender, shipped in v0.9.0) and `0x11`/`0x12` (session
messages) have fixed meanings no future release may redefine. This
structure is what lets QTala rotate a layer if cryptanalysis ever
demands it, without orphaning existing ciphertexts.

## Dependencies and supply chain

Primitives come only from maintained crates; QTala's own code is
composition, format, and parsing:

| Crate | Role |
|---|---|
| `ml-kem` (RustCrypto) | ML-KEM-1024 (FIPS 203) |
| `ml-dsa` (RustCrypto) | ML-DSA-87 (FIPS 204) |
| `x25519-dalek` | X25519 |
| `ed25519-dalek` | Ed25519 (strict verification) |
| `classic-mceliece-rust` | Classic McEliece 6688128 |
| `aes-gcm`, `chacha20poly1305` | AEAD message layer |
| `hkdf`, `sha2` | Combiner / transcript hashing |
| `zeroize` | Secret wiping |
| `getrandom` / `rand` (OsRng) | OS randomness |

`Cargo.lock` is pinned and CI builds with `--locked`; CI runs tests
(including property/mutation tests and the fixed format vector),
clippy `-D warnings`, and a cargo-fuzz target build; `cargo-audit`
checks known vulnerabilities and `cargo-deny` enforces license
allowlisting and denies yanked crates and unknown registries/sources.
Longer fuzz campaigns in CI remain pre-1.0 work.
Brand names never hide algorithms: "Triple Seal" always appears with the
three real algorithm names in documentation.

## Alternatives considered

- **Single post-quantum KEM (ML-KEM only).** Simpler and smaller, and
  what most migration guides recommend. Rejected for QTala's goal: one
  assumption becomes load-bearing, against design goal 2.
- **Double hybrid (ML-KEM + X25519).** The current industry pattern
  (e.g. TLS hybrid groups, Signal's PQXDH). Strong and practical, but
  both layers are comparatively young/classical; adding McEliece's
  five-decade record is QTala's differentiator and its stated
  maximum-security position.
- **Home-grown algorithm or MTProto-style custom protocol.** Rejected
  outright. New primitives have no cryptanalysis record; SIKE's fate is
  the standing warning. QTala composes audited pieces in its own
  arrangement — the same legitimate move Telegram made with AES/RSA —
  rather than inventing mathematics.
- **Classic McEliece alone.** Extremely conservative, but no NIST
  standard, huge keys, and a single assumption again. As one of three
  layers it contributes exactly what it is best at.
- **liboqs as the core.** A fine prototyping library, but C-based, broad
  rather than opinionated, and its own README advises against production
  use for sensitive data. QTala is a small, opinionated Rust composition
  with bindings, not a catalogue of algorithms.
- **libsodium-style classical only.** Excellent library, but classical:
  X25519/XChaCha alone does not address harvest-now-decrypt-later.
- **Full messaging protocol (Signal Protocol / MLS).** The right tool
  for interactive chat with forward secrecy, post-compromise security,
  sender authentication, groups, and out-of-order delivery — but a
  protocol, not a drop-in encryption library. QTala's session mode and
  authenticated suites (v0.9.0) provide a bounded subset of those
  properties without pretending to be that protocol.

## Known costs

- **~1 MB public keys** — distribution and storage must be planned
  (cache keys; do not attach them to every message).
- **1,919-byte one-shot ciphertext overhead** (6,705 authenticated) —
  poor fit for tiny high-frequency messages; session mode amortizes
  key exchange (2,175-byte handshake, then 62 bytes/message).
- **~86 ms one-shot decrypt** (measured on v0.1.0 sealed-box code,
  shared VM) — McEliece decapsulation dominates; rate-limit
  unauthenticated decryption.
- **~1.25 s keygen** (measured, v0.1.0) — generate keypairs ahead of
  need, not per request.

Numbers, their version labels, and methodology:
[BENCHMARKS.md](BENCHMARKS.md).

## Architecture review incorporation (2026-12-26)

An external architecture review proposed six production hardening
measures. Status as of v0.9.0:

**Implemented**
1. Dual-mode suite separation: sealed `0x01`/`0x02` and authenticated
   `0x03`/`0x04` both implemented as distinct APIs; default `encrypt()`
   documented as anonymous sealed-box only.
2. Opaque secret-key handles in WASM/Python with zeroize-on-drop,
   import-handle, and `clear_buffer` helpers (limits documented above).
3. Header-first strict parsing: size caps and exact component lengths
   validated before large allocations; cheap rejects before
   decapsulation.
4. Fixed-length combiner with public-key hash, transcript, context
   string, and optional caller-context binding in HKDF-SHA512;
   fail-closed on any layer error.
5. Optional bucket padding flag (limits documented above).
6. `cargo-audit` + `cargo-deny` in CI, pinned `Cargo.lock`,
   maintained crates only.
7. Beyond the review: identity keys + detached hybrid signatures,

## Combiner verification & X-Wing comparison (v0.11.0)

QTala's Triple Seal combiner (`derive_key` in `crates/qtala-core/src/lib.rs`) uses:
- `salt = SHA-512("QTala v1 Triple Seal sealed-box context" || pk_hash || mlkem_ct || eph_pk || mc_ct [|| "QTala ctx" || u64_le(len) || context])`
- `ikm  = ss_mlkem (32B) || ss_x25519 (32B) || ss_mceliece (32B)` (fixed-length 96B concatenation)
- `info = "QTala v1 message key" || suite_byte`
- `key  = HKDF-SHA512(salt, ikm, info, 32)`

| Property | X-Wing (`draft-connolly-cfrg-xwing-kem`) | QTala Triple Seal (`0x01`/`0x02`) |
|---|---|---|
| KEM layers | 2 (ML-KEM-768 + X25519) | 3 (ML-KEM-1024 + X25519 + Classic McEliece 6688128) |
| Hash / Combiner | SHA3-256 (`\.//^\` label) | HKDF-SHA512 with full SHA-512 transcript salt |
| Binds shared secrets | Yes (`ss_M \|\| ss_X`) | Yes (`ss1 \|\| ss2 \|\| ss3`, each asserted 32B) |
| Binds ciphertexts & PK | Yes (`ct_X \|\| pk_X`) | Yes (`pk_hash \|\| mlkem_ct \|\| eph_pk \|\| mc_ct`) |
| Binds suite & caller ctx | Fixed X-Wing label | Yes (`suite_byte` in `info`, optional `context` in `salt`) |
| Public key size | 1,216 B | 1,046,610 B (~1 MB, McEliece layer) |
| Security families | 2 (lattice + ECC) | 3 (lattice + ECC + error-correcting codes) |
   forward-secret sessions (symmetric ratchet), `fingerprint()`, CLI,
   WASM nodejs/web/bundler builds, Python type stubs, fixed format
   test vector, fuzz/property tests, internal audit
   ([AUDIT-v1.md](AUDIT-v1.md)).

**Remaining before 1.0**
- Independent external audit of core + bindings.
- Identity-authenticated rekey offers (active-attacker healing).
- Signed, reproducible release artifacts (manual wheel/npm release
  workflow exists); publish only on owner approval.
- Longer fuzz campaigns in CI; crate-level NIST ACVP vectors.
- Constant-time review of glue code, with the external audit.
- Padding-by-default decision after user testing.
