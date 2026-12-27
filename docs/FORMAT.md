# QTala Format Specification — Version 1

This document specifies the exact byte layout of every QTala blob:
recipient public/secret keys, sealed-box ciphertexts, identity keys,
signatures, authenticated ciphertexts, and session handshake/message
blobs. It is normative for QTala **v0.11.0** (format version 1 + v0.11.0
additions below): an implementation that follows it byte-for-byte
interoperates with the reference implementation in `crates/qtala-core`.
QTala 0.11.0 is a maximum-security design, not 1.0, and has not been
independently audited (OTF Security Lab application #24988 submitted
2026-12-28, under review) — see [SECURITY.md](SECURITY.md) and
[AUDIT-v1.md](AUDIT-v1.md).

**Stability promise:** format version 1 blobs will remain readable by
future QTala versions. New algorithms arrive as new suite IDs or a new
format version — never as silent reinterpretation of existing bytes
(crypto agility). Unknown versions, suites, or flag bits are always
rejected, never guessed.

## Conventions

- All multi-byte integers are **little-endian**.
- `u8` = 1 byte, `u32` = 4 bytes little-endian.
- A *length-prefixed blob* is `len u32 || bytes[len]`.
- Every blob begins with an 8-byte ASCII magic and a version byte;
  ciphertext, key, and session blobs then carry a suite byte.
  Identity and signature blobs have no suite byte (the algorithms are
  fixed: ML-DSA-87 + Ed25519).
- Sizes in this document are exact. There are no optional fields in v1.

## Suites

The suite byte identifies **both** the mode and the message cipher.
Modes are never mixed: a sealed-box ciphertext can never be reinterpreted
as an authenticated one, because the suite is bound into key derivation
and into the AEAD associated data.

| Suite | Mode | Message cipher | Status |
|---|---|---|---|
| `0x01` | Sealed box (anonymous sender) | AES-256-GCM | **Default**, implemented |
| `0x02` | Sealed box (anonymous sender) | ChaCha20-Poly1305 | Implemented |
| `0x03` | Authenticated sender | AES-256-GCM | Implemented (outer wrapper around a `0x01` inner ciphertext; uses disjoint internal domain `"QTala v1 internal auth-ct signature context"` since v0.10.1) |
| `0x04` | Authenticated sender | ChaCha20-Poly1305 | Implemented (outer wrapper around a `0x02` inner ciphertext; disjoint internal signature domain) |
| `0x21`/`0x22` | Sealed box — `Lite` | AES-256-GCM / ChaCha20 | X25519 only — **NOT quantum-safe** (supports `FLAG_PADDED` since v0.10.1) |
| `0x23`/`0x24` | Sealed box — `Compact` | AES-256-GCM / ChaCha20 | ML-KEM-768 + X25519, NIST Cat 3 (supports `FLAG_PADDED` since v0.10.1) |
| `0x25`/`0x26` | Sealed box — `Balanced` | AES-256-GCM / ChaCha20 | ML-KEM-1024 + X25519, NIST Cat 5 (supports `FLAG_PADDED` since v0.10.1) |
| `0x04` | Authenticated sender | ChaCha20-Poly1305 | Implemented (outer wrapper around a `0x02` inner ciphertext) |
| `0x11` | Session message | AES-256-GCM + HKDF-SHA512 ratchet | Implemented (**default**); session blobs only, never a keypair suite |
| `0x12` | Session message | ChaCha20-Poly1305 + HKDF-SHA512 ratchet | Implemented; session blobs only, never a keypair suite |
| `0x13` | Session message | AES-256-GCM + HKDF-SHA256 ratchet | Implemented (v0.10.2, opt-in faster ratchet); disjoint domain strings |
| `0x14` | Session message | ChaCha20-Poly1305 + HKDF-SHA256 ratchet | Implemented (v0.10.2, opt-in faster ratchet); disjoint domain strings |
| other | — | — | Rejected (`UnsupportedSuite`) |

All implemented suites use the same key exchange, the **QTala Triple
Seal**: ML-KEM-1024 (NIST FIPS 203, Category 5) + X25519 (RFC 7748) +
Classic McEliece 6688128, combined with HKDF-SHA512 (see
[Key derivation](#key-derivation)).

The recipient keypair suite (`0x01` or `0x02`) is chosen at **keypair
generation** and stored in both key blobs; key blobs never carry
`0x03`/`0x04`. `encrypt` uses the suite from the recipient's public
key; `decrypt` requires the sealed ciphertext suite to equal the
secret key's suite, and rejects authenticated suites `0x03`/`0x04`
(those go through `decrypt_authenticated`, which checks the outer
suite against the inner sealed suite). Session suite `0x11`/`0x12` is
chosen at session initiation and carried in the handshake. There is no
per-message cipher negotiation in v1, and no automatic hardware-based
cipher switching.

> **Anonymous sender:** suites `0x01`/`0x02` are sealed boxes. Anyone with
> the public key can encrypt; the recipient cannot determine who sent a
> message. Sender authentication is suites `0x03`/`0x04` with a hybrid
> signature layer, as a distinct API — never a flag on the sealed box.
> Session handshakes are sealed boxes too, so a session does not by
> itself authenticate its initiator.

## Component sizes

Fixed sizes for the recipient-key suites `0x01`/`0x02` and the identity/
signature components. Parsers must check declared lengths
against these **exactly**, before allocating or copying the component
(header-first strict parsing — see [Parsing rules](#parsing-rules)).

| Component | Size (bytes) | Notes |
|---|---|---|
| ML-KEM-1024 encapsulation key | 1,568 | FIPS 203 |
| ML-KEM-1024 ciphertext | 1,568 | FIPS 203 |
| ML-KEM-1024 decapsulation seed | 64 | Seed form; full key re-derived from seed |
| X25519 public / secret / ephemeral | 32 | RFC 7748 |
| Classic McEliece 6688128 public key | 1,044,992 | The ~1 MB layer |
| Classic McEliece 6688128 secret key | 13,932 | |
| Classic McEliece 6688128 ciphertext | 208 | |
| Each shared secret | 32 | All three layers |
| SHA-512 public-key hash | 64 | In ciphertext header |
| AEAD nonce | 12 | Random, internally generated |
| AEAD tag | 16 | Appended to AEAD ciphertext |
| Derived message key | 32 | AES-256 or ChaCha20 key |
| ML-DSA-87 verifying key | 2,592 | FIPS 204, Category 5 |
| ML-DSA-87 signature | 4,627 | FIPS 204 |
| ML-DSA-87 seed (in identity secret) | 32 | Key re-derived from seed |
| Ed25519 verifying key / seed | 32 / 32 | RFC 8032 |
| Ed25519 signature | 64 | RFC 8032 |
| Session ID | 16 | Random, in handshake and every session message |
| Session counter | 8 | u64 little-endian, strictly increasing from 0 |

Resulting blob sizes:

| Blob | Total size (bytes) |
|---|---|
| Recipient public key | **1,046,610** |
| Recipient secret key | **14,078** (v2; legacy v1 14,046) |
| Sealed ciphertext | **1,919 + len(message)** (unpadded) |
| Sealed ciphertext, padded | 1,919 + bucket size (see [Padding](#padding)) |
| Identity public key | **2,637** |
| Identity secret key | **106** (v2; legacy v1 73) |
| Detached signature | **4,704** |
| Authenticated ciphertext | **6,705 + len(message)** (unpadded inner) |
| Session handshake (sealed, padded) | **2,175** |
| Session message | **62 + len(message)** |

## Public key blob

Total: 1,046,610 bytes.

| Offset | Size | Field |
|---|---|---|
| 0 | 8 | Magic: ASCII `QTALAPK1` |
| 8 | 1 | Version: `0x01` |
| 9 | 1 | Suite: `0x01` or `0x02` |
| 10 | 4 | `mlkem_ek_len` u32 — must equal 1,568 |
| 14 | 1,568 | ML-KEM-1024 encapsulation key |
| 1,582 | 32 | X25519 public key |
| 1,614 | 4 | `mceliece_pk_len` u32 — must equal 1,044,992 |
| 1,618 | 1,044,992 | Classic McEliece public key |

Public keys are not secret, but their **authenticity** matters: encrypting
to an attacker's substituted public key gives the attacker the plaintext.
Distribute public keys over a channel you trust, or verify the
`fingerprint()` value — SHA-512 of the blob, the same hash embedded in
ciphertext headers — out of band. Compare the **full** 64-byte
fingerprint, not a prefix.

## Secret key blob

Total: 14,078 bytes (format v2; legacy v1 was 14,046 without the tag).

| Offset | Size | Field |
|---|---|---|
| 0 | 8 | Magic: ASCII `QTALASK1` |
| 8 | 1 | Version: `0x02` (v1 legacy accepted, see below) |
| 9 | 1 | Suite: `0x01` or `0x02` (must match ciphertext suite) |
| 10 | 4 | `mlkem_seed_len` u32 — must equal 64 |
| 14 | 64 | ML-KEM-1024 decapsulation seed |
| 78 | 32 | X25519 secret key |
| 110 | 4 | `mceliece_sk_len` u32 — must equal 13,932 |
| 114 | 13,932 | Classic McEliece secret key |
| 14,046 | 32 | Integrity tag (v2 only): HMAC-SHA512 truncated to 32 bytes, keyed by `"QTala v2 secret blob integrity" \|\| body[10..]`, over the whole preceding body |

The tag is verified (constant-time) before any component is parsed, so a
corrupted or blindly modified v2 blob is rejected with `InvalidKey`
before decapsulation. Legacy v1 blobs (version `0x01`, no tag) are still
accepted for compatibility; `upgrade_secret_blob()` re-tags them.
**Honest limit:** the tag key is derived from the blob material itself,
so anyone holding the whole blob can recompute it — this is integrity
against corruption/blind modification, not theft protection.

The secret blob is **raw key material** — by itself it is not encrypted
or password-protected. For authenticated protection at rest,
`wrap_secret(secret, passphrase)` produces a `QTALAWP1` blob
(magic ‖ version ‖ 32-byte salt ‖ 12-byte nonce ‖ AES-256-GCM
ciphertext, key = HKDF-SHA512(passphrase, salt)); wrong passphrase or
tampering is rejected. HKDF is not password stretching: use a
high-entropy passphrase or an external KMS/HSM. Callers must still store
blobs in secure storage. See [USAGE.md](USAGE.md#storing-secret-keys).

## Ciphertext blob

Total: 1,919 + len(message) bytes unpadded. The header is 1,903 bytes;
the AEAD body is len(message) + 16-byte tag.

| Offset | Size | Field |
|---|---|---|
| 0 | 8 | Magic: ASCII `QTALACT1` |
| 8 | 1 | Version: `0x01` |
| 9 | 1 | Suite: `0x01` or `0x02` |
| 10 | 1 | Flags (bit 0 = padded; all other bits must be 0) |
| 11 | 64 | `SHA512(public_key_blob)` — recipient key fingerprint |
| 75 | 4 | `mlkem_ct_len` u32 — must equal 1,568 |
| 79 | 1,568 | ML-KEM-1024 ciphertext |
| 1,647 | 32 | X25519 ephemeral public key |
| 1,679 | 4 | `mceliece_ct_len` u32 — must equal 208 |
| 1,683 | 208 | Classic McEliece ciphertext |
| 1,891 | 12 | AEAD nonce (random, internally generated) |
| 1,903 | variable | AEAD ciphertext ‖ 16-byte tag |

Everything before the AEAD body — magic through nonce, inclusive — is the
**header**, and the header is the AEAD **associated data**. Modifying any
header byte therefore fails authentication.

## Identity key blobs

Sender identity is a hybrid signature keypair: **ML-DSA-87** (FIPS 204,
Category 5) + **Ed25519**. Both signatures must verify everywhere
(fail-closed); forging sender authentication requires forging both.

Identity public key, total 2,637 bytes:

| Offset | Size | Field |
|---|---|---|
| 0 | 8 | Magic: ASCII `QTALAIDP` |
| 8 | 1 | Version: `0x01` |
| 9 | 4 | `mldsa_vk_len` u32 — must equal 2,592 |
| 13 | 2,592 | ML-DSA-87 verifying key |
| 2,605 | 32 | Ed25519 verifying key |

Identity secret key, total 106 bytes (v2; legacy v1 was 73) — raw key
material, same storage rules and integrity tag as the recipient secret
blob:

| Offset | Size | Field |
|---|---|---|
| 0 | 8 | Magic: ASCII `QTALAIDS` |
| 8 | 1 | Version: `0x02` (v1 legacy accepted) |
| 9 | 1 | Flags: `0x00` (v2 only; keeps tag header layout uniform) |
| 10 | 32 | ML-DSA-87 seed |
| 42 | 32 | Ed25519 seed |
| 74 | 32 | Integrity tag (v2 only, as above) |

`upgrade_identity_secret_blob()` migrates legacy v1 identity secrets.

## Detached signature blob

Total: 4,704 bytes. Produced by `sign()`, checked by `verify()`.

| Offset | Size | Field |
|---|---|---|
| 0 | 8 | Magic: ASCII `QTALASIG` |
| 8 | 1 | Version: `0x01` |
| 9 | 4 | `mldsa_sig_len` u32 — must equal 4,627 |
| 13 | 4,627 | ML-DSA-87 signature |
| 4,640 | 64 | Ed25519 signature |

Both signatures sign the same domain-separated digest, never the raw
message:

```
digest = SHA512("QTala v1 hybrid signature context"
              || u64_le(len(message)) || message)
```

Ed25519 verification uses strict verification (small-order and
non-canonical points rejected). If either signature fails, the whole
verification fails.

## Authenticated ciphertext blob (suites `0x03`/`0x04`)

An authenticated ciphertext is an outer wrapper around an ordinary
sealed-box ciphertext (the *inner* ciphertext, suite `0x01` for outer
`0x03`, `0x02` for outer `0x04`) plus a hybrid signature over it.
Total: 6,705 + len(message) bytes with an unpadded inner ciphertext
(4,786 bytes of wrapper + signature over the inner blob).

| Offset | Size | Field |
|---|---|---|
| 0 | 8 | Magic: ASCII `QTALAACT` |
| 8 | 1 | Version: `0x01` |
| 9 | 1 | Outer suite: `0x03` or `0x04` |
| 10 | 64 | `SHA512(sender_identity_public_blob)` |
| 74 | 4 | `inner_len` u32 — length of the inner sealed ciphertext |
| 78 | variable | Inner sealed-box ciphertext (suite `0x01`/`0x02`) |
| 78+inner | 4 | `sig_len` u32 — must parse as a 4,704-byte signature blob |
| 82+inner | 4,704 | Detached hybrid signature (layout above) |

The signed bytes are:

```
signed = "QTala v1 authenticated ciphertext"
       || SHA512(recipient_public_blob)
       || SHA512(sender_identity_public_blob)
       || inner_ciphertext
```

Binding the recipient key hash prevents transplanting the ciphertext
to a different recipient; binding the sender identity hash and the
full inner ciphertext prevents substitution. `decrypt_authenticated`
requires the expected sender identity public key as an input (obtained
out of band), checks the header sender hash against it, checks the
inner suite matches the outer suite, and **verifies both signatures
before attempting decryption**. The sender hash in the header is
visible to observers: anyone who knows a sender identity key can
recognize its authenticated ciphertexts (see
[SECURITY.md](SECURITY.md#traffic-analysis-and-metadata)).

## Session blobs

A session starts with a **handshake**: a 58-byte initiation plaintext
delivered inside a bucket-padded sealed-box ciphertext (2,175 bytes
total on the wire):

```
initiation = "QTALASES" || version 0x01 || session_suite (0x11/0x12)
           || session_id (16 random bytes) || root_secret (32 random bytes)
```

The root secret derives two direction-separated chain keys:

```
salt        = SHA512(session_id)
chain_A     = HKDF-SHA512(ikm = root_secret, salt, info = "QTala v1 session chain A", 32)
chain_B     = HKDF-SHA512(ikm = root_secret, salt, info = "QTala v1 session chain B", 32)
initiator sends on A, receives on B; acceptor the reverse
```

Each message ratchets its direction's chain. For suites `0x11`/`0x12`
(default, HKDF-SHA512):

```
message_key = HKDF-SHA512(ikm = chain, salt = empty,
                          info = "QTala v1 session message key" || u64_le(counter), 32)
next_chain  = HKDF-SHA512(ikm = chain, salt = empty,
                          info = "QTala v1 session chain next", 32)
```

For v0.10.2 opt-in suites `0x13`/`0x14` (HKDF-SHA256, disjoint domain
strings so keys can never collide across suites):

```
message_key = HKDF-SHA256(ikm = chain, salt = empty,
                          info = "QTala v1 sha256 session msg key" || u64_le(counter), 32)
next_chain  = HKDF-SHA256(ikm = chain, salt = empty,
                          info = "QTala v1 sha256 session chain", 32)
```

The old chain value is zeroized when the chain advances, so past
message keys cannot be re-derived from current state (forward secrecy
for past messages). A leaked current state exposes future messages
until a **hybrid DH rekey** round-trip completes:

```
offer    (session message, plaintext) = "QTALARKO" || 0x01
           || u64_le(epoch+1) || u32_le(1568) || mlkem_ek || x25519_pk
response (session message, plaintext) = "QTALARKR" || 0x01
           || u64_le(epoch+1) || u32_le(1568) || mlkem_ct || x25519_eph_pk
new_root = HKDF-SHA512(ikm = mlkem_ss || x25519_ss,
           salt = SHA512("QTala v1 session rekey" || session_id
                         || u64_le(epoch+1)),
           info = "QTala v1 session rekey root", 32)
chains re-derived from new_root exactly as at handshake;
counters keep increasing across epochs
```

The responder switches chains immediately after sending its response
(on the old chains); the initiator switches on receiving it. Quiesce
normal messages during the round-trip. Healing holds against a passive
attacker with leaked old state; an active attacker holding leaked state
can substitute rekey keys, since offers are authenticated only by the
current chains, not identity signatures (see [SECURITY.md](SECURITY.md)).

Session message blob, total 62 + len(message) bytes. The 46-byte header
is the AEAD associated data:

| Offset | Size | Field |
|---|---|---|
| 0 | 8 | Magic: ASCII `QTALAMSG` |
| 8 | 1 | Version: `0x01` |
| 9 | 1 | Session suite: `0x11` (AES/SHA-512), `0x12` (ChaCha/SHA-512), `0x13` (AES/SHA-256), `0x14` (ChaCha/SHA-256) |
| 10 | 16 | Session ID |
| 26 | 8 | Counter, u64 little-endian, starting at 0 |
| 34 | 12 | AEAD nonce (random, internally generated) |
| 46 | variable | AEAD ciphertext ‖ 16-byte tag |

`recv` is **strictly in-order**: the counter must equal the next
expected counter, so replayed and out-of-order messages are rejected,
and a failed AEAD check does not advance the chain (garbage cannot
desynchronize a session). Session ID and counter are visible in the
header — session traffic is linkable by session ID.

## Key derivation

Each encryption performs three fresh key exchanges against the recipient's
static public key, producing three 32-byte shared secrets. The message
key is:

```
transcript = SHA512(public_key_blob)
           || mlkem_ct            (1,568 bytes)
           || x25519_ephemeral_pk  (32 bytes)
           || mceliece_ct          (208 bytes)
           [ || "QTala ctx" || u64_le(len(context)) || context ]
             -- only when a non-empty context is supplied
                (encrypt_with_context / decrypt_with_context)

salt = SHA512("QTala v1 Triple Seal sealed-box context" || transcript)

ikm  = mlkem_ss (32) || x25519_ss (32) || mceliece_ss (32)

info = "QTala v1 message key" || suite_byte

message_key = HKDF-SHA512(ikm, salt, info, output_len = 32)
```

Properties this construction is designed to guarantee:

- **Unambiguous combiner input.** Each shared secret is exactly 32 bytes,
  so fixed-length concatenation needs no length prefixes and cannot be
  repartitioned between layers.
- **Transcript binding.** The salt binds the recipient public key (via its
  hash) and every key-exchange component. Substituting any component, or
  replaying components against a different recipient key, derives a
  different message key and fails AEAD verification.
- **Suite binding.** The info string includes the suite byte, so keys are
  domain-separated between AES-256-GCM and ChaCha20-Poly1305 suites (and
  from any future suite).
- **Context separation.** The salt context string separates QTala v1
  sealed-box derivation from any other use of the same shared secrets.
- **Caller context binding.** A non-empty caller context is appended to
  the transcript, so a ciphertext made for one purpose (e.g.
  `b"backup-v1"`) cannot be decrypted under another context sharing the
  same keypair. Empty context (the default `encrypt`/`decrypt`) adds
  nothing, which keeps v0.1 ciphertexts — including the fixed test
  vector — decryptable. The context is not stored in the blob; both
  sides must supply it out of band, and it is not secret.
- **Fail-closed.** If any layer fails — invalid encapsulation key,
  non-contributory X25519 result (small-order point), decapsulation
  error — the whole operation returns an error. A key is **never**
  derived from a subset of the three secrets.

The nonce is 12 random bytes from the operating system RNG, generated
internally on every encryption. Callers never supply nonces; nonce reuse
across messages is prevented by fresh randomness plus a fresh message key
per message.

## Padding

Flag bit 0 (`0x01`) indicates bucket padding, requested via
`encrypt_padded` (JS/Python), `EncryptOptions { pad_to_bucket: true }`
(Rust, sealed and authenticated), or the CLI `--pad` flag. Padding is
**opt-in**; session handshakes are always padded (the initiation
plaintext pads to the 256-byte bucket).

When padded, the AEAD plaintext is framed as:

```
u32_len (little-endian message length) || message || zero bytes
```

with total framed length equal to the smallest bucket that fits
`4 + len(message)`:

```
256, 1,024, 4,096, 16,384, 65,536, 262,144, 1,048,576,
4,194,304, 16,777,216, 67,108,864 bytes
```

Example: a 2-byte message pads to a 256-byte bucket, giving a ciphertext
of 1,919 + 256 = 2,175 bytes.

Padding hides the **exact** message length, revealing only the bucket.
It does not hide timing, frequency, endpoints, or total volume — see
[SECURITY.md](SECURITY.md#traffic-analysis-and-metadata).

Before decapsulation, decryption of a padded ciphertext checks that
the body length minus the 16-byte tag is exactly one of the bucket
sizes, and rejects anything else cheaply. After AEAD verification it
reads the length prefix, verifies `4 + len ≤ framed_len`, verifies
that every padding byte after the message is zero, and returns
exactly `len` bytes. Non-zero padding is rejected with the same
generic decryption error as an AEAD failure. (The AEAD tag already
authenticates the frame, so this is strictness against a
non-conforming encryptor, not a confidentiality boundary.)

## Size limits

Checked **before** parsing components, to bound memory use on hostile
input:

| Input | Maximum |
|---|---|
| Recipient public key blob | 1,100,000 bytes |
| Recipient secret key blob | 20,000 bytes |
| Identity public key blob | 8,192 bytes |
| Identity secret key blob | 1,024 bytes |
| Sealed / session ciphertext blob | 64 MiB + 4 KiB (67,112,960 bytes) |
| Authenticated ciphertext blob | 64 MiB + 20 KiB (67,129,344 bytes) |
| Message (plaintext) | 64 MiB (67,108,864 bytes) |

## Parsing rules

Implementations must reject, with an error and no partial output:

1. **Oversized input** — total length above the caps above, checked first,
   before any component allocation.
2. **Bad magic** — first 8 bytes not exactly the expected magic for the
   blob type (`InvalidFormat`).
3. **Unknown version** — version byte ≠ `0x01` (`UnsupportedVersion`).
4. **Unknown suite for the blob type** — recipient key and sealed
   ciphertext suites not in {`0x01`, `0x02`}; authenticated outer suite
   not in {`0x03`, `0x04`}; session suite not in {`0x11`, `0x12`}
   (`UnsupportedSuite`). In particular, sealed `decrypt` rejects
   `0x03`/`0x04` — authenticated ciphertexts must go through
   `decrypt_authenticated`.
5. **Suite mismatch** — sealed ciphertext suite ≠ secret key suite;
   authenticated inner suite not matching the outer suite
   (`0x03`↔`0x01`, `0x04`↔`0x02`); session message suite ≠ the
   session's suite (`UnsupportedSuite`).
6. **Unknown flag bits** — any flag bit other than bit 0 set
   (`InvalidFormat`).
7. **Wrong component length** — any declared length not exactly equal to
   the fixed size in the table above (`InvalidFormat`). The declared
   length is validated **before** allocating or copying that component;
   this is what prevents a forged 1 MB McEliece length field from forcing
   large allocations (DoS resistance).
8. **Truncation** — blob ends before any field is complete
   (`InvalidFormat`).
9. **Trailing bytes** — extra bytes after the last field of a key,
   identity, signature, authenticated, or session-initiation blob
   (`InvalidFormat`). (Sealed/session ciphertext bodies are
   variable-length by design.)
10. **Invalid key material** — e.g. an ML-KEM encapsulation key that
    fails FIPS 203 input checks, or a non-contributory X25519 result
    (`InvalidKey`).
11. **Authentication failure** — AEAD tag mismatch for any reason,
    including wrong secret key or any tampered byte
    (`DecryptionFailed`). No plaintext, partial or otherwise, is released.
12. **Cheap rejects before expensive work** — a sealed body shorter
    than the 16-byte tag, or a padded body whose length is not a
    bucket size, is rejected before McEliece decapsulation. Well-formed
    foreign ciphertexts still cost a full decapsulation; rate-limit
    decrypt endpoints (see [SECURITY.md](SECURITY.md)).
13. **Authenticated-mode order** — sender-hash mismatch, inner/outer
    suite mismatch, or either signature failing is rejected before any
    decryption is attempted (`DecryptionFailed` / `UnsupportedSuite`).
14. **Session order** — wrong session ID, or a counter that is not
    exactly the next expected counter (replay or out-of-order), is
    rejected without advancing session state (`DecryptionFailed`).

Error values are deliberately coarse. Decryption failures do not reveal
which layer or check failed beyond the categories above, to avoid giving
an attacker an oracle.

## Versioning and crypto agility

- The **version byte** covers the blob layout and derivation construction.
- The **suite byte** covers mode + algorithms within a version.
- Suites `0x03`/`0x04` mean authenticated-sender AES-256-GCM /
  ChaCha20-Poly1305 (shipped in v0.9.0 as specified above) and will
  never be redefined; a materially different authenticated design would
  take new suite IDs. The same applies to session suites `0x11`/`0x12`.
- Empty-context derivation is byte-identical to v0.1, so v0.1 sealed
  ciphertexts remain decryptable in v0.9.0; the fixed test vector in
  `tests/vectors/` pins this.
- Future algorithm rotation (e.g. replacing a weakened layer) will use
  new suite IDs; v1 sealed-box blobs must remain decryptable.
- Parsers must never "guess" unknown values or fall back to a weaker
  suite. Downgrade resistance comes from suite binding in key derivation
  plus header authentication: relabeling a ciphertext's suite changes
  both the derived key and the associated data, so verification fails.

## Worked size example

Encrypting `"hello"` (5 bytes), unpadded, suite `0x01`:

- Header: 1,903 bytes
- AEAD body: 5 + 16 = 21 bytes
- **Ciphertext total: 1,924 bytes** (overhead 1,919)

The same message padded: 1,919 + 256 = **2,175 bytes**.

The same message authenticated (unpadded inner): 6,705 + 5 =
**6,710 bytes**. As a session message after the 2,175-byte handshake:
62 + 5 = **67 bytes**.

## v0.11.0 format additions

### Passphrase-wrapped secret key (`QTALAWP2`, Argon2id)

`wrap_secret()` emits `QTALAWP2` (legacy `QTALAWP1` HKDF-SHA512 remains readable via `unwrap_secret()`):

| Offset | Size | Field |
|---|---|---|
| 0 | 8 | Magic: ASCII `QTALAWP2` |
| 8 | 1 | Version: `0x02` |
| 9 | 4 | `m_cost_kib` u32 LE (default `65536`; allowed `8192..=262144`) |
| 13 | 4 | `t_cost` u32 LE (default `3`; allowed `1..=16`) |
| 17 | 4 | `p_cost` u32 LE (default `4`; allowed `1..=16`) |
| 21 | 32 | Random salt |
| 53 | 12 | Random AES-256-GCM nonce |
| 65 | variable | AES-256-GCM ciphertext ‖ 16-byte tag (AAD = bytes `0..65`) |

### Chunked streaming AEAD (`QTALASTR`)

Header: `"QTALASTR"` (8B) ‖ version `0x01` (1B) ‖ suite `0x01`/`0x02` (1B) ‖ `chunk_size u32` LE (`1024..=16 MiB`) ‖ `nonce_prefix` (4B) ‖ `wrapped_key_len u32` LE ‖ QTala sealed-box ciphertext wrapping a random 32B stream key.

Each chunk: `index u64` LE (8B, strictly `0, 1, ...`) ‖ `is_final u8` (`0` or `1`) ‖ `ct_len u32` LE ‖ AEAD ciphertext ‖ 16B tag.
- Nonce: `nonce_prefix (4B) || index u64 LE (8B)`.
- AAD: `SHA256(header) (32B) || index u64 LE (8B) || is_final (1B) || chunk_size u32 LE (4B)`.
- Truncation, trailing bytes, reordering, duplication, and tampering all fail closed.

### Identity-authenticated sessions (`AuthSession`)

Uses disjoint domains `"QTala v2 AuthSession handshake"`, `"QTala v2 AuthSession fast rekey"`, and `"QTala v2 AuthSession full rehandshake"`:
- `QTALAAHS` (v2): initiator signed offer (wrapped `QTALAAI1` init payload + hybrid ML-DSA-87/Ed25519 signature over `H0`).
- `QTALAAAC` (v2): responder HMAC-SHA256 key confirmation MAC + hybrid signature.
- `QTALAAMG` (v2, suite `0x31`): session message (46B header AAD + AES-256-GCM + 16B tag).
- `QTALAFRO` / `QTALAFRR` (v2): fast ephemeral X25519 + ML-KEM-1024 rekey with confirmation MAC (**no identity signature** — trades signature cost for periodic re-auth).
- `QTALARA1` / `QTALARA2` (v2): full identity-authenticated re-handshake enforced by `RekeyPolicy { max_messages_before_reauth, max_age_secs }`.

**Security boundary:** Fast rekey mixes fresh ephemeral X25519 + ML-KEM-1024 secrets with `old_root` and the running transcript hash, confirmed via constant-time HMAC-SHA256 MAC **before** switching keys, but does not re-verify identity signatures. Periodic full identity re-handshake (`QTALARA1`/`QTALARA2`) is therefore mandatory to heal from leaked state against an active MITM; the receiver enforces the message/age deadline fail-closed, and any signature or confirmation MAC failure permanently closes the session and zeroizes all secret material.
