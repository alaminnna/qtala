# QTala

Triple-hybrid post-quantum encryption in WebAssembly (Node.js, bundlers, browsers).
Built by **Al A Min ([@alaminnna](https://github.com/alaminnna))** — Dhaka, Bangladesh · [alaminnna.ami.bd](https://alaminnna.ami.bd).

**Live demo & docs:** [qtala.vercel.app](https://qtala.vercel.app) ·
**AI migration prompt:** [qtala.vercel.app/migrate](https://qtala.vercel.app/migrate) ·
**Source:** [github.com/alaminnna/qtala](https://github.com/alaminnna/qtala)

> **v0.10.0 — not yet independently audited.** Don't use it to protect sensitive
> production data until external review is done. No honest library claims
> "unbreakable": breaking default QTala (`max`) must require breaking three
> unrelated math problems at once.

## Quick start

```js
// Node.js
const qtala = require("qtala");

// Bundlers (Vite, webpack, esbuild)
// import * as qtala from "qtala";

// Browser (call init() once)
// import init, * as qtala from "qtala/web"; await init();

const kp = qtala.keypair(); // defaults to "max" (Triple Seal)
const ct = qtala.encrypt(kp.public, new TextEncoder().encode("hello"));
const pt = qtala.decrypt(kp.secret, ct);
```

Prefer keeping secret bytes inside WASM memory when you can:

```js
const kp = qtala.keypair();
const secret = kp.take_secret_handle();
const ct = qtala.encrypt(kp.public, Buffer.from("hello"));
const pt = secret.decrypt(ct);
secret.free();
```

## Difficulty levels

Default is always `max`. `encrypt()`, `decrypt()`, and `Session` auto-detect the
level from the header.

| Level | Algorithms | Quantum-safe? | Public key |
|---|---|---|---|
| `lite` | X25519 only | **No — NOT quantum-safe** | 42 B |
| `compact` | ML-KEM-768 + X25519 | Yes (NIST Cat 3) | 1,230 B |
| `balanced` | ML-KEM-1024 + X25519 | Yes (NIST Cat 5) | 1,614 B |
| **`max` (default)** | **ML-KEM-1024 + X25519 + Classic McEliece 6688128** | **Yes (Cat 5, 3 families)** | **1,046,610 B** |

```js
const kp = qtala.keypair_level("balanced"); // or "compact", "lite", "max"
```

## Also included

- Authenticated sender mode: `identity_keypair()`, `encrypt_authenticated()`, `decrypt_authenticated()` (ML-DSA-87 + Ed25519)
- Detached hybrid signatures: `sign()`, `verify()`
- Forward-secret sessions: `session_initiate()`, `session_accept()`, `send()`, `recv()`, hybrid DH rekey
- Context binding (`encrypt_with_context` / `decrypt_with_context`), SHA-512 `fingerprint()`, `wrap_secret()` / `unwrap_secret()`

## Honest limits

- Not independently audited yet (`v0.10.0`, not `1.0`).
- Default `max` public keys are ~1 MB by design (Classic McEliece 6688128), and one-shot decrypt takes ~87–154 ms depending on CPU/runtime. Use `Session` for high-rate messages.
- Default `encrypt()` is anonymous — use `encrypt_authenticated()` when sender identity matters.
- `lite` is X25519 only and is **not** quantum-safe.

## Author

Created by **Al A Min (`@alaminnna`)** — [alaminnna.ami.bd](https://alaminnna.ami.bd) · [GitHub](https://github.com/alaminnna) · [PyPI](https://pypi.org/project/qtala/)

License: MIT OR Apache-2.0.
