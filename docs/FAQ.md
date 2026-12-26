# QTala FAQ

<div align="center">
</div>


## What is QTala, in one sentence?

A maximum-security post-quantum encryption library (Rust core, npm/WASM
and Python bindings, CLI) where every one-shot message key comes from
three independent key exchanges — ML-KEM-1024, X25519, and Classic
McEliece — so breaking it should require breaking three unrelated
maths problems at once. It offers an anonymous sealed box (default),
an authenticated-sender mode (ML-DSA-87 + Ed25519), and forward-secret
sessions with a per-message ratchet. Version 0.9.0, not yet
independently audited.

## Why is the public key 1 MB?!

Classic McEliece. Its public key is essentially a large error-correcting
code matrix: 1,044,992 bytes for the 6688128 parameter set. That size is
exactly why mainstream libraries skip McEliece — and exactly the cost
QTala accepts on purpose. In exchange you get a code-based lock that has
resisted cryptanalysis since 1978, independent of both lattice and
elliptic-curve assumptions.

Practical consequences: cache public keys, don't attach them to messages,
plan storage (~1 GB per 1,000 users), and prefer QTala for data at rest,
documents, key wrapping, and high-value messages over tiny high-frequency
chat traffic. Session mode amortizes the handshake: one 2,175-byte
handshake, then 62 bytes of overhead per message (the ~1 MB public key
is still needed once per recipient).

If 1 MB keys are a deal-breaker for your use case, QTala is the wrong
library — a ML-KEM-768 + X25519 hybrid will serve you better, at a
lower maximum-security margin. That trade-off is the product decision,
stated plainly.

## Why three layers? Isn't ML-KEM enough?

Probably — and "probably" is the point. ML-KEM is NIST-standardized and
the right default for most of the industry. But single-algorithm
confidence has failed before: SIKE was a NIST finalist and fell in about
an hour on a laptop in 2022. QTala's goal is maximum security with no
single load-bearing assumption:

- Lattices break → X25519 + McEliece hold.
- Quantum computer arrives → X25519 falls, ML-KEM + McEliece hold.
- Code-based cryptanalysis breakthrough → ML-KEM + X25519 hold.

All three shared secrets are mandatory HKDF inputs; there is no fallback
to a subset. See [DESIGN.md](DESIGN.md).

## Why ML-KEM-1024 instead of the recommended ML-KEM-768?

NIST recommends 768 as the general default. QTala is not aiming at the
general default: 1024 is Category 5 (AES-256-comparable), the parameter
set required for US national-security systems under CNSA 2.0, and its
extra cost is small next to the McEliece layer already being paid.
Maximum margin is the product promise.

## Is QTala "unbreakable" / quantum-proof?

No honest library claims "unbreakable", and QTala never will. The claim
is: breaking QTala should require breaking three unrelated maths
implementation bugs. Two of the three
layers (ML-KEM, McEliece) are post-quantum; the message ciphers
(AES-256-GCM, ChaCha20-Poly1305) retain ~128-bit security even under
Grover's algorithm, and sender authentication pairs post-quantum
ML-DSA-87 with classical Ed25519 (both must be forged). Implementation
bugs are addressed by tests, property/fuzz testing, an internal audit
([AUDIT-v1.md](AUDIT-v1.md)), and a planned external audit — none of
which make "unbreakable" a word anyone should use.

## When will quantum computers break today's encryption?

Nobody knows, and anyone who gives you a date is guessing. What is
known: a sufficiently large fault-tolerant quantum computer running
Shor's algorithm would break RSA and elliptic-curve key exchange
(including X25519 alone), and attackers can record ciphertexts **now**
to decrypt **then** (harvest-now-decrypt-later). NIST has standardized
post-quantum replacements (FIPS 203/204/205, 2024) and published
deprecation timelines for classical key establishment (deprecated after
2030, disallowed after 2035 in NIST IR 8547). If your data must stay
secret for a decade or more, migrating key exchange to post-quantum —
QTala or otherwise — is already the prudent move.

## How does QTala compare to libsodium?

libsodium is an excellent, mature, classical cryptography library:
X25519, XChaCha20-Poly1305, tiny keys, fast, heavily reviewed. It does
not provide post-quantum key exchange. QTala trades libsodium's size
and speed for post-quantum, triple-hybrid maximum security — and gives
up libsodium's maturity and audit history. If you need classical
encryption in production today, use libsodium. If you need post-quantum
protection and can accept QTala 0.9.0's audit status (internal review
only, not independently audited), evaluate QTala. Head-to-head
benchmarks have not been measured yet; QTala does not publish
comparison numbers it has not measured.

## How does QTala compare to liboqs?

liboqs (Open Quantum Safe) is a C library cataloguing many post-quantum
algorithms for prototyping and experimentation; its own documentation
advises caution for production use protecting sensitive data. QTala is
the opposite shape: one opinionated composition (Triple Seal), a
three-function basic API plus authenticated/session modes, Rust core
with npm/Python bindings and a CLI, and a versioned format — a
product-shaped library rather than an algorithm catalogue.

## How does QTala compare to Signal / PQXDH?

Signal Protocol (with PQXDH, its post-quantum handshake) is a full
messaging **protocol**: sender authentication, forward secrecy,
post-compromise security, group messaging, out-of-order delivery.
QTala 0.9.0 is an encryption **library** with protocol-like pieces —
authenticated-sender mode and sessions with a symmetric per-message
ratchet — but it is not a messaging protocol: sessions are strictly
in-order, handshakes are anonymous, post-compromise healing needs a
hybrid DH rekey round-trip and only holds against a passive attacker,
and there are no groups, multi-device, or
identity/PKI layers. For interactive chat today, use Signal Protocol
or MLS. QTala's niche is maximum-strength encryption of data and
messages — stored records, file/key wrapping, high-value payloads,
and simple in-order session channels.

## Can the recipient tell who sent a message?

In sealed-box mode (the default `encrypt()`), no — it is anonymous by
design, and anyone with the public key can encrypt to it. In
authenticated mode (`encrypt_authenticated`, suites `0x03`/`0x04`),
yes: the recipient verifies an ML-DSA-87 + Ed25519 hybrid signature
against the sender identity public key they already hold, before
decrypting. That proves the message came from whoever holds that
identity secret key; establishing whose key it is remains your job
(trusted channel / fingerprint). Session handshakes are sealed boxes,
so a session alone does not authenticate its initiator. Never present
a sealed-box message as verified-sender.

## What happens if my secret key leaks?

Everything one-shot encrypted to that keypair — past and future —
becomes decryptable by whoever has the key, and a recorded session
handshake to it can be opened to recover that session's root.
Sessions do protect past messages against compromise of the current
session state, but a leaked current state exposes future messages in
that session until a hybrid DH rekey round-trip completes (passive
attacker only). Rotate to a
fresh keypair immediately, start fresh sessions, re-encrypt data that
must stay protected, and securely delete retired secret keys. Deleting
old secret keys is what protects old one-shot ciphertexts.

## Is QTala production-ready?

**Not yet for sensitive production data.** v0.9.0 is built, tested
(roundtrip, tamper, wrong-key, malformed-input, authenticated-mode,
session, property/mutation, and fixed-vector cases), fuzz targets
build in CI, and an internal audit exists
([AUDIT-v1.md](AUDIT-v1.md)) — but it has **not** been independently
audited, it is not 1.0, and packages are not yet published to
crates.io/npm/PyPI (npm package and wheel release workflow are ready;
publishing waits on owner approval). Remaining before 1.0: external
audit, identity-authenticated rekey offers, signed/reproducible
artifacts, longer fuzz campaigns. Evaluate and integrate now;
protect crown jewels after external review.

## Why AES-256-GCM *and* ChaCha20-Poly1305?

Both are strong 256-bit AEADs. AES-256-GCM is fastest where AES hardware
exists (most modern servers and phones); ChaCha20-Poly1305 is fast and
constant-time in pure software everywhere else. The recipient chooses at
keypair generation (suite `0x01` or `0x02`); senders follow automatically
(authenticated
suites `0x03`/`0x04` follow the same choice). There is no negotiation
and no automatic switching — deliberate choices to avoid downgrade
surfaces and silent cross-device differences.

## Why is decryption slower than encryption?

Classic McEliece decapsulation (~86 ms measured on v0.1.0 sealed-box
code; no 0.9.0 timing run recorded yet) dominates one-shot decryption,
while encapsulation is cheap. Rate-limit decryption of untrusted
input, and cache results where appropriate. Session mode makes
per-message cost symmetric after one handshake (session timings are
not yet in the published benchmark table).
See [BENCHMARKS.md](BENCHMARKS.md).

## Can I encrypt large files?

Up to 64 MiB per message. The CLI (`qtala-cli`) encrypts files
directly — sealed or authenticated — within that limit. For larger
data, use envelope encryption: random file key + streaming AEAD for
the file, QTala for the file key. See
[USAGE.md](USAGE.md#worked-example-encrypting-a-file-for-a-recipient).

## Does padding make my traffic anonymous?

No. Optional bucket padding hides exact message length only. Timing,
frequency, endpoints, total volume, the recipient fingerprint hash in
the sealed header, the sender identity hash in the authenticated
header, and session ID/counter in session headers remain visible.
Metadata protection needs a transport designed for it. See
[SECURITY.md](SECURITY.md#traffic-analysis-and-metadata).

## What does "QTala" mean?

Q for quantum, *tala* (তালা) — Bengali for lock. Three locks, three
lines of code.

## What license?

MIT OR Apache-2.0, at your option. See LICENSE-MIT and LICENSE-APACHE.
