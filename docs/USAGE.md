# QTala Usage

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
 Guide

Detailed usage for Rust, JavaScript/TypeScript (npm/WASM), Python, and
the CLI: key generation, sealed-box / authenticated / session modes,
padding, context binding, handle APIs, key storage, and the mistakes
to avoid.

> **Before you build on QTala:** v0.9.0 is not independently audited
> and is not 1.0 (internal review: [AUDIT-v1.md](AUDIT-v1.md)). Do not
> protect sensitive production data with it yet. Default `encrypt()`
> is an **anonymous sealed box** — the recipient cannot tell who sent
> a message; use authenticated mode when that matters. Read
> [SECURITY.md](SECURITY.md) for the full threat model.

## Concepts in 60 seconds

- A **keypair** is two blobs: a **public key** (1,046,610 bytes, share
  freely but authentically) and a **secret key** (14,078 bytes, guard
  like a private key — it is one).
- `encrypt(public, message)` produces a **ciphertext blob**
  (message length + 1,919 bytes) that only the matching secret key can
  open.
- The **suite** (AES-256-GCM `0x01` default, or ChaCha20-Poly1305
  `0x02`) is chosen at keypair generation and fixed in the keypair.
  Senders follow the recipient's suite automatically; authenticated
  mode maps to suites `0x03`/`0x04` accordingly.
- An **identity keypair** (public 2,637 bytes, secret 73 bytes;
  ML-DSA-87 + Ed25519) identifies a sender for authenticated mode and
  detached signatures. It is separate from the recipient keypair.
- A **session** is one Triple Seal handshake (2,175 bytes) followed by
  ratcheted messages (62 bytes overhead each), strictly in order.
- Messages up to **64 MiB**. For larger data, encrypt a random file key
  with QTala and the file with a streaming AEAD. The CLI encrypts
  files up to the same limit.
- Every one-shot encryption is fresh: new key-exchange randomness, new
  message key, new nonce. Encrypting the same message twice gives
  unrelated ciphertexts.

## Rust

### Basic

```rust
fn main() -> Result<(), qtala::Error> {
    let kp = qtala::keypair()?;
    let ct = qtala::encrypt(&kp.public, b"hello qtala")?;
    let pt = qtala::decrypt(&kp.secret, &ct)?;
    assert_eq!(pt, b"hello qtala");
    Ok(())
}
```

`Keypair.secret` is zeroized on drop. `kp.public` / `kp.secret` are
`Vec<u8>` blobs in the [format](FORMAT.md) layout; persist them as bytes.

### Choosing ChaCha20-Poly1305

```rust
let kp = qtala::keypair_with_suite(qtala::SUITE_SEALED_CHACHA)?;
```

Choose this when target devices lack AES hardware. There is no
per-message or automatic cipher switching — the recipient's keypair
decides for everyone. `keypair_with_suite(1 | 2)` is available in
Rust, JS, and Python.

### Padding (hide exact message length)

```rust
let ct = qtala::encrypt_with_options(
    &kp.public,
    b"hi",
    qtala::EncryptOptions { pad_to_bucket: true },
)?;
// ct.len() == 1919 + 256 == 2175, whatever the short message was
```

### Authenticated sender and detached signatures

```rust
let sender_id = qtala::identity_keypair()?;
let ct = qtala::encrypt_authenticated(&kp.public, &sender_id.secret, b"hello")?;
// Recipient supplies the sender identity public key they trust;
// both signatures verify before decryption is attempted.
let pt = qtala::decrypt_authenticated(&kp.secret, &kp.public, &sender_id.public, &ct)?;

let sig = qtala::sign(&sender_id.secret, b"document bytes")?;
qtala::verify(&sender_id.public, b"document bytes", &sig)?;
```

`encrypt_authenticated_with_options` adds bucket padding. Authenticated
ciphertexts are 6,705 + len(message) bytes unpadded. The signature
proves possession of the identity secret key; you must obtain the
identity public key through a trusted channel (see
[Distributing public keys](#distributing-public-keys)).

### Sessions

```rust
let (mut alice, handshake) = qtala::Session::initiate(&bob_public)?;
// deliver `handshake` (2,175 bytes) to Bob over any channel
let mut bob = qtala::Session::accept(&bob_secret, &handshake)?;
let ct = alice.send(b"hello")?;        // 62 + len overhead
let pt = bob.recv(&ct)?;               // strictly in order
let reply = bob.send(b"hi back")?;     // directions are independent chains
let pt2 = alice.recv(&reply)?;
```

Rules that will bite if ignored:

- **In-order delivery is mandatory.** Replay or out-of-order `recv`
  returns an error and does not advance state; your transport must
  deliver in order or you must buffer/reorder above QTala. There is no
  skipped-message-key store.
- **Rekey for post-compromise security.** Past messages are protected
  if current state leaks; future messages are not, until a hybrid DH
  rekey round-trip (`rekey_offer`/`recv_rekey_offer`/
  `recv_rekey_response`) completes. Rekey periodically and after any
  suspected exposure; quiesce normal messages during the round-trip.
  Healing holds against a passive attacker only.
- **Handshake is anonymous.** `accept` does not learn who initiated.
  If initiator identity matters, authenticate the handshake at your
  layer (e.g. exchange it inside authenticated mode, or sign it with
  an identity key) — QTala does not do this for you.
- Session state is in-memory only; there is no serialize/resume API.
  Process restart means a fresh handshake.
- `Session::initiate_with_suite(&public, qtala::SUITE_SEALED_CHACHA)`
  selects ChaCha20-Poly1305 session messages.

### Context binding and fingerprints

Bind a purpose string into key derivation so ciphertexts cannot be
transplanted between uses of the same keypair. Available in Rust
(`qtala` facade), JS, and Python:

```rust
let ct = qtala::encrypt_with_context(&kp.public, b"backup-v1", b"hello")?;
let pt = qtala::decrypt_with_context(&kp.secret, b"backup-v1", &ct)?;
let fp: [u8; 64] = qtala::fingerprint(&kp.public); // compare in full, out of band
```

The context is not stored in the ciphertext and is not secret; both
sides must supply the same bytes. Empty context is exactly the default
`encrypt`/`decrypt` derivation (v0.1 ciphertexts stay decryptable).

### Errors

```rust
match qtala::decrypt(&secret, &ct) {
    Ok(pt) => { /* use plaintext */ }
    Err(qtala::Error::DecryptionFailed) => { /* wrong key or tampered */ }
    Err(qtala::Error::UnsupportedVersion) => { /* newer format; upgrade */ }
    Err(qtala::Error::UnsupportedSuite) => { /* unknown suite, or authenticated ct passed to sealed decrypt */ }
    Err(e) => { /* InvalidFormat / InvalidKey / RandomFailed */ }
}
```

Never fall back to plaintext, a weaker suite, or a retry-with-different-
key on error. An error means the input is not a valid QTala ciphertext
for that key — log it (without the secret or plaintext) and stop.

### Clearing caller-held copies

```rust
let mut secret_copy: Vec<u8> = load_from_secure_storage();
let pt = qtala::decrypt(&secret_copy, &ct)?;
qtala::clear_buffer(&mut secret_copy);
```

## JavaScript / TypeScript (npm, WASM)

WASM builds exist for **Node.js**, **browser** (`web`), and **bundler**
targets (prebuilt in `npm/nodejs/`, `npm/web/`, `npm/bundler/`, with
`npm/package.json` exports for each; rebuild via
`scripts/build-npm.sh`; not yet published to npm). Types
are included (`qtala.d.ts`). The browser build needs the wasm-bindgen
initializer before use:

```js
import init, { keypair, encrypt, decrypt } from "qtala"; // web target
await init();
```

### Basic

```js
const { keypair, encrypt, decrypt } = require("qtala");

const kp = keypair();
const ct = encrypt(kp.public, Buffer.from("hello qtala"));
const pt = decrypt(kp.secret, ct);
console.log(Buffer.from(pt).toString());
```

Inputs accept `Uint8Array` (including `Buffer`); outputs are
`Uint8Array`. Errors are thrown as `Error` with the QTala error name
(e.g. `"DecryptionFailed"`) as the message.

### Preferred: opaque secret handle

Reading `kp.secret` copies raw secret bytes into JS memory, where the
garbage collector controls their lifetime. Prefer the handle, which
keeps the secret inside WASM memory:

```js
const { keypair, encrypt } = require("qtala");

const kp = keypair();
const handle = kp.take_secret_handle(); // secret moves into WASM handle
const ct = encrypt(kp.public, Buffer.from("hello"));
const pt = handle.decrypt(ct);
handle.clear(); // zeroize now; also zeroized on free()/drop
```

Export raw bytes only when you must persist the key, and clear your
copy afterwards:

```js
const { clear_buffer } = require("qtala");
const secretBytes = handle.export_secret();
await saveToSecureStorage(secretBytes);
clear_buffer(secretBytes);
```

### Padding, suite choice, context, fingerprint

```js
const { encrypt_padded, keypair_with_suite, encrypt_with_context,
        decrypt_with_context, fingerprint, import_secret_handle } = require("qtala");
const ct = encrypt_padded(publicKey, Buffer.from("hi"));
const chachaKp = keypair_with_suite(2); // 1 = AES-256-GCM, 2 = ChaCha20-Poly1305
const bound = encrypt_with_context(publicKey, Buffer.from("backup-v1"), Buffer.from("hi"));
const pt = decrypt_with_context(secretKey, Buffer.from("backup-v1"), bound);
const fp = fingerprint(publicKey); // 64 bytes; compare in full out of band
const handle2 = import_secret_handle(persistedSecretBytes);
```

### Authenticated sender, signatures, sessions

```js
const { identity_keypair, encrypt_authenticated, decrypt_authenticated,
        sign, verify, session_initiate, session_accept } = require("qtala");

const senderId = identity_keypair();           // .public / .secret, .sign(msg), .clear()
const act = encrypt_authenticated(recipientPublic, senderId.secret, Buffer.from("hello"));
const apt = decrypt_authenticated(recipientSecret, recipientPublic, senderId.public, act);

const sig = sign(senderId.secret, Buffer.from("document bytes"));
verify(senderId.public, Buffer.from("document bytes"), sig); // throws if invalid

const initiated = session_initiate(recipientPublic);
const alice = initiated.take_session();
// deliver initiated.handshake to the recipient, who runs:
const bob = session_accept(recipientSecret, initiated.handshake);
const sct = alice.send(Buffer.from("hello"));
const spt = bob.recv(sct); // strictly in order; replay/out-of-order throws
```

## Python

### Basic

```python
import qtala

public, secret = qtala.keypair()
ct = qtala.encrypt(public, b"hello qtala")
pt = qtala.decrypt(secret, ct)
assert pt == b"hello qtala"
```

All blobs are `bytes`. Errors raise `ValueError` with the QTala error
name as the message.

### Preferred: opaque secret handle

```python
import qtala

public, handle = qtala.keypair_handle()
ct = qtala.encrypt(public, b"hello")

with handle:                      # zeroized on exit
    pt = handle.decrypt(ct)
# or explicitly: handle.close()
```

Export only to persist, then clear your copy (`bytes` are immutable, so
use `bytearray` for anything you intend to clear):

```python
secret = bytearray(handle.export_secret())
save_to_secure_storage(bytes(secret))
qtala.clear_buffer(secret)
```

### Padding, suite choice, context, fingerprint

```python
ct = qtala.encrypt_padded(public, b"hi")
public2, secret2 = qtala.keypair_with_suite(2)  # 1 = AES-256-GCM, 2 = ChaCha20-Poly1305
bound = qtala.encrypt_with_context(public, b"backup-v1", b"hi")
pt = qtala.decrypt_with_context(secret, b"backup-v1", bound)
fp = qtala.fingerprint(public)  # 64 bytes; compare in full out of band
handle2 = qtala.import_secret_handle(persisted_secret_bytes)
```

Type stubs ship in `crates/qtala-python/qtala.pyi`. Note
`clear_buffer` requires a writable, C-contiguous buffer (a plain
`bytearray`); strided/reversed memoryviews are rejected.

### Authenticated sender, signatures, sessions

```python
sender_public, sender_secret = qtala.identity_keypair()
act = qtala.encrypt_authenticated(public, sender_secret, b"hello")
apt = qtala.decrypt_authenticated(secret, public, sender_public, act)

sig = qtala.sign(sender_secret, b"document bytes")
qtala.verify(sender_public, b"document bytes", sig)  # raises ValueError if invalid

alice, handshake = qtala.session_initiate(public)
# deliver `handshake` to the recipient, who runs:
bob = qtala.session_accept(secret, handshake)
sct = alice.send(b"hello")
spt = bob.recv(sct)  # strictly in order; replay/out-of-order raises
```

## CLI

```bash
cargo run --release -p qtala-cli -- keygen recipient.pub recipient.secret
cargo run --release -p qtala-cli -- encrypt recipient.pub in.bin out.qtala [--pad]
cargo run --release -p qtala-cli -- decrypt recipient.secret out.qtala in.bin
cargo run --release -p qtala-cli -- identity sender.pub sender.secret
cargo run --release -p qtala-cli -- encrypt-auth recipient.pub sender.secret in.bin out.qtala
cargo run --release -p qtala-cli -- decrypt-auth recipient.secret recipient.pub sender.pub out.qtala in.bin
cargo run --release -p qtala-cli -- sign sender.secret in.bin in.sig
cargo run --release -p qtala-cli -- verify sender.pub in.bin in.sig   # prints "signature OK"
```

Secret key files are written with `0600` permissions on Unix. The CLI
uses the default AES-256-GCM suite for `keygen`, has no context or
fingerprint command, and reads whole files into memory (64 MiB message
limit applies).

## Storing secret keys

The secret blob (14,078 bytes, format v2) is **raw key material** with
a 32-byte HMAC-SHA512 integrity tag: tampered blobs are rejected before
decapsulation, but anyone holding the whole blob can recompute the tag,
so it is not theft protection. `wrap_secret(secret, passphrase)` /
`unwrap_secret()` add authenticated AES-256-GCM wrapping (HKDF-SHA512
key derivation — high-entropy passphrase only, HKDF is not password
stretching; prefer Argon2id/KMS for human passwords). Storage is your
responsibility:

**Do**
- OS keychain / credential manager (Keychain, Credential Manager,
  Secret Service) for desktop/mobile apps.
- Cloud KMS/HSM-backed storage, or a secrets manager (Vault, cloud
  secret stores) for servers, with tight access control and audit logs.
- An encrypted file using a strong passphrase and a modern KDF
  (Argon2id) if you must store on disk yourself.
- File permissions `0600`, owned by the service account, if a file is
  truly unavoidable.
- Backups with the same protection as the original — and a plan for
  what happens if the key is lost (ciphertexts become unrecoverable;
  there is no reset).

**Do not**
- Commit secret blobs to git, bake them into container images, or put
  them in environment variables that get logged.
- Store secret and ciphertexts in the same place with the same access
  control — that defeats the encryption.
- Log secret bytes, even partially, even in debug builds.
- Email/message a secret key to yourself or a teammate.

Identity secret keys (106 bytes, v2) get exactly the same treatment.

**Rotation:** generate a fresh keypair for new purposes, epochs, or
after any suspected exposure; re-encrypt or re-wrap data that must stay
readable; securely delete retired secret keys. Remember one-shot modes
have no forward secrecy against secret-key compromise — deleting old
secret keys is what protects old ciphertexts. Legacy v1 secret blobs
have no integrity tag; migrate them with `upgrade_secret_blob()`.

## Distributing public keys

Public keys are ~1 MB and not secret, but **authenticity is everything**:
encrypting to a substituted key hands plaintext to the attacker.

- Publish keys over authenticated channels (your HTTPS site, signed
  releases, app bundles).
- For manual exchange, verify a fingerprint out of band:
  `fingerprint(public_key_blob)` (SHA-512 of the blob — the same
  64-byte hash embedded in every sealed ciphertext header). Compare
  the full fingerprint, not a prefix. The same applies to sender
  identity public keys before trusting authenticated mode.
- Cache public keys; do not fetch 1 MB per message.
- Plan storage/bandwidth: 1,000 users' public keys ≈ 1 GB. This is the
  McEliece cost, paid deliberately — design for it.

## Choosing a mode

| Need | Mode |
|---|---|
| Encrypt to someone, sender anonymity fine (drop box, stored data, key wrapping) | Sealed box `encrypt()` |
| Recipient must know which identity key sent it | Authenticated `encrypt_authenticated()` |
| Many messages between the same pair, in-order transport, forward secrecy for past messages | Session |
| Same keypair used for several purposes | Any of the above + context binding for one-shot modes |
| Hide exact message length | `encrypt_padded` / `--pad` (bucket sizes only) |

Sessions do not authenticate their initiator, and rekey healing holds
only against a passive attacker; authenticated mode does not provide
freshness or forward secrecy against static-key compromise. If you
need a full messaging protocol (groups, multi-device, out-of-order
delivery, post-compromise security), use Signal Protocol or MLS.

## Common mistakes

1. **Assuming the sender is verified.** Sealed box = anonymous, and so
   is a session handshake. Anyone with the public key could have sent
   it. Use authenticated mode with a trusted identity key if identity
   matters — and verify that identity key's fingerprint first.
2. **Encrypting to an unverified public key.** See distribution above.
3. **Storing the secret next to the ciphertexts.** Same bucket, same
   database row, same backup — one breach gets everything.
4. **Reading `kp.secret` in JS / plain `keypair()` in Python** when a
   handle would do, leaving raw bytes in GC-managed memory.
5. **Generating a keypair per message or per request.** Keygen is
   ~1.25 s. Generate once, reuse, rotate deliberately.
6. **Decrypting unauthenticated internet input without rate limits.**
   Decryption costs ~86 ms by design; cap concurrency and input size.
7. **Ignoring errors or falling back.** A decrypt error is final. No
   plaintext fallback, no weaker-suite retry.
8. **Expecting replay protection or metadata hiding.** One-shot modes
   have neither: add freshness tokens inside plaintext; use padding
   for length; use an appropriate transport for metadata. Sessions
   reject replay/reordering but expose session ID, counter, and exact
   lengths.
9. **Truncating or "compressing" blobs.** Keys and ciphertexts are exact
   byte formats; store and transmit them byte-for-byte (base64/hex if
   text is required, accounting for ~33% growth).
10. **Using v0.9.0 for sensitive production data.** Not independently
    audited yet, not 1.0. Evaluate, integrate, review — then decide at
    v1.0.
11. **Treating a session as post-compromise secure without rekeying,
    or delivering session messages out of order.** Strict counters;
    run a hybrid DH rekey periodically and after suspected exposure;
    reorder above QTala if your transport reorders.

## Worked example: encrypting a file for a recipient

Conceptually (any language):

```
1. Recipient generates keypair once; publishes public key authentically;
   stores secret key in secure storage.
2. Sender fetches and caches the public key; verifies fingerprint if
   the channel is not already trusted.
3. Sender: ct = encrypt(public, file_bytes)   // ≤ 64 MiB
   (use encrypt_padded if file size is sensitive)
4. Sender transmits/stores ct anywhere — it is safe at rest and in
   transit against everyone except the secret-key holder.
5. Recipient: file_bytes = decrypt(secret, ct), handling errors as final.
```

For files over 64 MiB, generate a random 32-byte file key, encrypt the
file with a streaming AEAD under that key, and encrypt the file key with
QTala — standard envelope encryption. For files within the limit, the
CLI does the one-shot version directly (see [CLI](#cli) above), and
`encrypt-auth` adds sender authentication.
