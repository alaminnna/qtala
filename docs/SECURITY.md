# QTala Security Policy

## Audit status — read this first

**QTala v0.11.0 has not been independently audited, and it is not 1.0.**

Do **not** use it to protect sensitive production data until it has had
external review. v0.9.0 is for evaluation, experimentation, integration
testing, and — especially — review by cryptographers. An internal
self-review has been done ([AUDIT-v1.md](AUDIT-v1.md): findings, fixes,
and what remains before 1.0), but that is **not** an independent audit.
The underlying primitives come from maintained crates, but the
*composition* (Triple Seal combiner, authenticated mode, session
ratchet, format, parsing, bindings, CLI) is new code that has not yet
had independent eyes on it.

QTala is not "unbreakable", and will never claim to be. The claim is
narrower and checkable: breaking QTala should require breaking three
unrelated maths problems at once (module lattices, elliptic curves, and
error-correcting codes), or breaking the implementation. Implementation
bugs are exactly what audits and fuzzing exist to find; until those have
happened, treat v0.9.0 accordingly.

## Reporting a vulnerability

Please report vulnerabilities **privately** before any public disclosure:

- Preferred: GitHub Security Advisories on `alaminnna/qtala`
  ("Report a vulnerability" under the Security tab), once the repository
  is public.
- Include: affected version, a description, and ideally a reproduction
  (input blobs, code, or test case). Malformed-input crashes and parsing
  issues count — please report those too.
- Please allow reasonable time for a fix and coordinated disclosure.
  Reporters who wish to be credited will be named in the changelog and
  advisory.

Do not open a public issue for a suspected vulnerability.

## Threat model

### QTala is designed to protect against

1. **Harvest-now-decrypt-later (HNDL).** An attacker records ciphertexts
   today and tries to decrypt them years later, including with a
   cryptographically relevant quantum computer. ML-KEM-1024 and Classic
   McEliece are post-quantum layers; X25519 alone would fall to Shor's
   algorithm, which is why it is never the only layer.
2. **A breakthrough against one layer.** A new attack on lattices,
   elliptic curves, or code-based cryptography weakens one lock; the
   other two still protect the message key. All three shared secrets are
   required inputs to HKDF — there is no fallback path that derives a key
   from a subset (fail-closed).
3. **Tampering and substitution.** The ciphertext header is AEAD
   associated data, and key derivation binds the recipient public-key
   hash and all key-exchange components. Modifying any byte, swapping
   components between messages, or relabeling the suite causes
   authentication failure. With `encrypt_with_context`, derivation also
   binds a caller context, so ciphertexts cannot be transplanted
   between purposes sharing a keypair.
4. **Sender impersonation — in authenticated mode only.** Suites
   `0x03`/`0x04` carry an ML-DSA-87 + Ed25519 hybrid signature (both
   must verify) over the recipient key hash, sender identity hash, and
   full inner ciphertext, verified **before** decryption. A ciphertext
   cannot be transplanted to another recipient or attributed to a
   different sender identity key. This proves possession of that
   identity key — not the real-world identity of its owner, which you
   must establish out of band.
5. **Replay and reordering — in session mode only.** Session messages
   carry strictly increasing counters; replayed or out-of-order
   messages are rejected and do not advance state.
6. **Malformed-input denial of service (bounded).** Header-first strict
   parsing validates total size caps and exact component lengths before
   allocating large buffers, so forged length fields cannot force
   unbounded allocation. Tiny or non-bucket padded bodies are rejected
   before the expensive decapsulation. See
   [FORMAT.md](FORMAT.md#parsing-rules).

### QTala does not protect against

1. **Compromised endpoints.** Malware, a stolen unlocked device, a
   malicious app with access to plaintext or keys — encryption cannot
   help once the endpoint is lost.
2. **Leaked or weak-stored secret keys.** The secret blob is raw key
   material. Anyone who obtains it can decrypt everything addressed to
   that keypair, past and future. Store it like a private key, because
   it is one ([USAGE.md](USAGE.md#storing-secret-keys)).
3. **Sender impersonation in sealed-box mode and session handshakes.**
   Sealed-box mode is anonymous by design: anyone with the public key
   can produce a valid ciphertext, and the recipient cannot tell who
   sent it. Session handshakes are sealed boxes, so `Session::accept`
   likewise does not authenticate who initiated a session. If your
   application needs to know *who* sent a message, use authenticated
   mode (`0x03`/`0x04`) with a sender identity key you obtained through
   a trusted channel. Never present a sealed-box message or an
   unauthenticated session to users as verified-sender.
4. **Public-key substitution.** If an attacker replaces the recipient
   public key you encrypt to, they receive the plaintext; likewise a
   substituted sender identity key makes authenticated mode verify the
   attacker. QTala does not include a PKI; distribute keys over trusted
   channels or verify the full `fingerprint()` out of band. (Secret
   blobs are integrity-tagged in format v2, so corruption/blind
   modification is rejected before decapsulation; anyone holding the
   whole blob can recompute the tag, so it is not theft protection —
   use `wrap_secret()`/KMS at rest.)
5. **Replay of one-shot ciphertexts.** A captured sealed or
   authenticated ciphertext can be re-delivered and will decrypt again
   (authenticated mode proves who sent it, not that it is fresh). If
   freshness matters, include timestamps or unique IDs inside the
   plaintext and enforce them in your application. Session mode
   rejects replay/reordering itself.
6. **Traffic analysis and metadata.** See below.
7. **Side channels beyond crate mitigations.** QTala relies on its
   underlying crates for constant-time operations where they provide
   them. The glue code has not had a dedicated constant-time audit;
   cache-timing, power, and fault attacks on shared hardware are out of
   scope for v0.9.0.
8. **Denial of service by volume.** Parsing is bounded and malformed
   bodies are cheap-rejected, but decrypting a well-formed foreign
   ciphertext is intentionally expensive (~86 ms measured on v0.1.0
   sealed-box code, dominated by McEliece decapsulation) and public
   keys are ~1 MB. Authenticated mode verifies signatures before
   decrypting, which avoids decapsulation for forged senders but still
   costs signature verification. A service that decrypts
   unauthenticated input from the internet must rate-limit and cap
   concurrency itself; QTala's size caps bound memory, not CPU or
   bandwidth abuse.

### Forward secrecy — current state, honestly

One-shot modes (sealed and authenticated): each encryption uses fresh
key-exchange randomness and a fresh message key, so ciphertexts are
unlinkable to each other. However, all three exchanges terminate at the
recipient's **static** keypair. If that secret key is later
compromised, previously recorded one-shot ciphertexts to it become
decryptable. **One-shot QTala therefore does not provide forward
secrecy against secret-key compromise.** Rotate keypairs for sensitive
uses, and delete secret keys when they are no longer needed.

Session mode: the root secret arrives in one Triple Seal handshake,
then direction-separated chain keys ratchet per message and old chain
values are zeroized. Compromise of the **current** session state does
not expose **past** messages. A hybrid DH rekey (fresh ML-KEM-1024 + X25519 ephemeral keys) heals a
leaked session against a passive attacker after a completed round-trip;
an active attacker holding leaked state can substitute rekey keys
(offers are authenticated only by the current chains);
until that round-trip completes, a leaked current state exposes
**future** messages in that session. Likewise,
if the recipient's static secret key leaks, a recorded handshake can
be opened and that session's root recovered — sessions protect past
messages against session-state compromise, not against static-key
compromise of a recorded handshake. Start a fresh session (and rotate
static keys) after any suspected exposure.

### Traffic analysis and metadata

QTala encrypts message *content*. It does not hide:

- who is communicating with whom, or when, or how often;
- ciphertext sizes — except that optional bucket padding
  (`encrypt_padded`) hides the exact plaintext length, revealing only a
  bucket (256 B, 1 KB, 4 KB, …);
- the recipient key fingerprint hash embedded in every sealed
  ciphertext header (SHA-512 of the public key blob), which lets an
  observer who knows a public key recognize ciphertexts addressed to
  it;
- in authenticated mode, the sender identity hash in the outer header,
  recognizable to anyone who knows that identity key;
- in session mode, the session ID and message counter in every message
  header, which link a session's messages together and reveal message
  count/order (session message lengths are exact unless you pad at the
  application layer).

If metadata protection matters for your use case, QTala must be combined
with a transport designed for it. Padding alone is not metadata
protection.

## Safe usage rules

1. **Treat the secret blob as a private key.** Secure storage only;
   never log it, commit it, or send it over a network in plaintext.
2. **Prefer handle APIs** in JavaScript/Python
   (`take_secret_handle()` / `keypair_handle()`, `import_secret_handle()`
   for persisted keys), so secret bytes stay out of JS/Python memory.
   Export raw secret bytes only to persist them into secure storage,
   then clear your copies (`clear_buffer`).
3. **Verify public keys** — recipient and sender-identity alike —
   through a trusted channel or full `fingerprint()` comparison before
   encrypting anything sensitive to them or trusting a sender.
4. **Do not assume sender identity** from a sealed-box ciphertext or a
   session handshake. Use authenticated mode when identity matters.
5. **Add freshness** inside the plaintext of one-shot ciphertexts if
   replay would harm you; use context binding
   (`encrypt_with_context`) to separate purposes sharing a keypair.
6. **Use padding** when message length itself is sensitive, knowing its
   limits above.
7. **Rate-limit decryption** of untrusted input; cap message sizes at
   your application layer below QTala's 64 MiB maximum where possible.
8. **Rotate and retire keys.** Generate fresh keypairs for new purposes
   or epochs; securely delete secret keys that are no longer needed.
9. **Keep dependencies updated** and pin versions; watch this repository
   for security advisories.

## Design rules (how QTala tries to stay safe)

- **No home-grown primitives.** Only maintained crates: `ml-kem` and
  `ml-dsa` (RustCrypto), `x25519-dalek`, `ed25519-dalek`,
  `classic-mceliece-rust`, `aes-gcm`, `chacha20poly1305`, `hkdf`,
  `sha2`, `zeroize`. QTala's own code is composition, formatting, and
  parsing — the parts this document and [DESIGN.md](DESIGN.md)
  describe for reviewers.
- **Misuse-resistant API.** Three functions for the basic case; modes
  are distinct APIs, never flags. Nonces are generated internally from
  OS randomness and are never caller-supplied; there are no dangerous
  options to misconfigure. The suite is fixed at keypair generation —
  no negotiation, no downgrade path.
- **Fail-closed everywhere.** Any layer failure, unknown version/suite/
  flag, wrong length, or authentication failure returns an error. No
  partial plaintext, no subset key derivation, no silent fallback.
- **Header-first strict parsing** with exact lengths and size caps
  checked before large allocations ([FORMAT.md](FORMAT.md)).
- **Zeroization.** Secret material QTala controls is zeroized on drop
  (including session chain keys as they advance); handle APIs zeroize
  on close/free; the CLI writes secret files `0600` on Unix. Residual
  limits (HKDF PRK, caller-held copies) are documented in
  [AUDIT-v1.md](AUDIT-v1.md). Caller-held copies are the caller's
  responsibility — `clear_buffer` helpers are provided.
- **Supply-chain guards.** `Cargo.lock` is pinned (`--locked` in CI);
  CI runs tests (including property/mutation tests and a fixed format
  vector), clippy with `-D warnings`, a cargo-fuzz target build,
  `cargo-audit` (known vulnerabilities), and `cargo-deny` (licenses,
  yanked crates, unknown registries/sources denied). Longer fuzz
  campaigns are not yet run in CI.
- **Honest documentation.** Brand names (Triple Seal) never hide the
  underlying algorithms; limits are stated where users will see them,
  starting with the README.

## Known gaps and roadmap to production readiness

From the internal audit ([AUDIT-v1.md](AUDIT-v1.md)), remaining before
1.0 / production claims:

| Gap | Plan |
|---|---|
| No independent external audit | External review of core + bindings before v1.0 |
| Rekey offers not identity-authenticated | Hybrid DH rekey heals vs passive attacker; sign offers with identity keys before v1.0 for active-attacker healing |
| Secret blob tag is not theft protection | v2 HMAC tag rejects tampering; `wrap_secret()` (high-entropy passphrase) or KMS/HSM for at-rest protection |
| Release engineering | Manual release workflow builds multi-platform wheels + npm package; signed/reproducible artifacts and publishing still outstanding (owner approval) |
| Fuzzing depth | Fuzz/property tests and cargo-fuzz targets exist and build in CI; longer scheduled fuzz campaigns and crate-level NIST ACVP vectors still outstanding |
| Glue code not constant-time audited | Dedicated review with external audit |
| Padding opt-in, not default | Decide after user testing; documented either way |
| Metadata (timing, size class, header key hashes, session ID/counter) | Documented limits above; transport-level protection is out of scope |

## v0.11.0 security hardening notes

- **Audit status:** OTF Security Lab application **#24988** submitted
  2026-12-28 (under review — **not** an approval or completed audit).
  QTala remains a maximum-security design, **not yet independently audited**,
  and not `1.0`.
- **`AuthSession` (mutual identity auth + active-MITM recovery):** Uses
  disjoint domains for initial handshake (`"QTala v2 AuthSession handshake"`),
  fast rekey (`"QTala v2 AuthSession fast rekey"`), and full re-handshake
  (`"QTala v2 AuthSession full rehandshake"`). Both sides verify a
  constant-time HMAC-SHA256 key confirmation MAC **before** activating new
  keys. `RekeyPolicy` enforces mandatory periodic full identity-authenticated
  re-handshakes; any signature or MAC failure closes the session permanently
  and zeroizes all secret state.
- **Argon2id passphrase wrapping (`QTALAWP2`):** `wrap_secret()` now derives
  its AES-256-GCM key using Argon2id (`m=64 MiB, t=3, p=4`, cost parameters
  bounded and validated in `wrap_secret_with_params`). Legacy `QTALAWP1`
  (HKDF-SHA512) blobs remain decryptable via `unwrap_secret()`.
- **Chunked streaming AEAD (`QTALASTR`):** Per-chunk deterministic nonces
  (`nonce_prefix || index`) and AAD binding `SHA256(header) || index || is_final || chunk_size`
  detect truncation, trailing bytes, reordering, duplication, and tampering
  fail-closed.
- **Bounded out-of-order session window (`recv_windowed`):** Opt-in skipped-key
  cache capped at `MAX_OUT_OF_ORDER_SKIP = 64`. Candidate keys are derived
  only after AEAD verification of the target message (DoS-safe) and erased
  immediately on consumption. Replays remain strictly rejected.
- **Replay & freshness (app-layer note):** One-shot sealed/authenticated
  ciphertexts can be re-delivered unless your application enforces message
  IDs, timestamps, or nonces inside the plaintext.

## v0.10.2 performance & memory security notes

- **`PublicKeyHandle` (`pk_hash` + parsed KEM cache):** Public keys are
  immutable and non-secret. Hashing the ~1 MB Max public key and boxing the
  Classic McEliece public key once at import has zero security cost and
  eliminates repeated 1 MB SHA-512 hashing and copying on every `encrypt()`.
- **`SecretKeyHandle` and `IdentityHandle` (expanded-key cache):** Expanded
  secret material (`DecapsulationKey*`, `StaticSecret`,
  `classic_mceliece_rust::SecretKey`, `MlSk<MlDsa87>`, `EdSk`) stays in
  process memory for the lifetime of the handle (larger live secret
  footprint than storing only the seed). All secret fields are zeroized on
  drop. Prefer short-lived handles in high-risk environments.
- **Session ratchet suites `0x13`/`0x14` (HKDF-SHA256, opt-in):** New
  explicit suite IDs `0x13` (AES-256-GCM + HKDF-SHA256) and `0x14`
  (ChaCha20-Poly1305 + HKDF-SHA256) use disjoint domain strings from the
  default `0x11`/`0x12` (HKDF-SHA512) suites. HKDF-SHA256 retains a full
  256-bit security margin for the symmetric per-message chain while
  reducing compression cost on non-AVX-512 CPUs. Existing `0x11`/`0x12`
  sessions remain unchanged and default.
- **`LiteEphemeralPool` (opt-in only, never default):** Precomputing
  X25519 ephemeral exchanges for `Level::Lite` (which is itself **not**
  quantum-safe) introduces a forward-secrecy risk: if the pool memory is
  compromised before entries are consumed, forward secrecy is lost for all
  messages encrypted with those leaked entries. Each entry is strictly
  single-use, zeroized on consume and on drop, capped at
  `MAX_EPHEMERAL_POOL_SIZE` (4,096), and fails closed on exhaustion.
- **Native `parallel` feature:** Runs independent KEM/X25519 layers
  concurrently via `rayon::join` on native targets only. WASM builds use
  `default-features = false` and remain strictly serial.

## Supported versions

| Version | Supported |
|---|---|
| 0.11.x | ✅ Security fixes |
| < 0.11 | ❌ (superseded; v1 sealed ciphertexts remain decryptable) |

Pre-1.0, security fixes land in the latest 0.11.x release. Format v1
blobs will remain decryptable by future versions; see
[FORMAT.md](FORMAT.md#versioning-and-crypto-agility).
