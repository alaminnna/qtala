<div align="center">

<img src="https://qtala.vercel.app/assets/images/logo-final.png" alt="QTala — periodic-table element tile logo" width="140">

# QTala

### Three locks. One message.

Maximum-security triple-hybrid post-quantum encryption in WebAssembly (Node.js, bundlers, browsers).  
Built by **Al A Min ([@alaminnna](https://github.com/alaminnna))** · Dhaka, Bangladesh · [alaminnna.ami.bd](https://alaminnna.ami.bd)

[![npm version](https://img.shields.io/npm/v/qtala?color=f7d847)](https://www.npmjs.com/package/qtala)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-141310)](https://github.com/alaminnna/qtala/blob/main/LICENSE-MIT)
[![GitHub Stars](https://img.shields.io/github/stars/alaminnna/qtala?style=social)](https://github.com/alaminnna/qtala)
[![Website](https://img.shields.io/badge/website-qtala.vercel.app-e0231a)](https://qtala.vercel.app)

</div>

> **Audit notice (`v0.10.0`):** QTala has **not** been independently externally audited yet and is not `1.0`.
> Do not use it for sensitive production data until external review is complete.
> No honest library claims "unbreakable" or "fastest overall." Breaking default QTala (`max`) must require
> breaking three unrelated mathematical problems at once.

---

## Install

```bash
npm install qtala
```

Requires Node.js `>=18` (or any modern browser / bundler).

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
console.log(new TextDecoder().decode(pt)); // "hello"
```

Keep secret bytes inside WASM memory when possible:

```js
const kp = qtala.keypair();
const secret = kp.take_secret_handle();
const ct = qtala.encrypt(kp.public, Buffer.from("hello"));
const pt = secret.decrypt(ct);
secret.free();
```

## Difficulty levels

`max` (Triple Seal) is always the default. `encrypt()`, `decrypt()`, and `Session` auto-detect the level from the header.

| Level | Algorithms | Quantum-safe? | Public key | Secret v2 | CT overhead |
|---|---|---|---:|---:|---:|
| `lite` | X25519 only | **No — NOT quantum-safe** | 42 B | 74 B | 135 B |
| `compact` | ML-KEM-768 + X25519 | Yes (NIST Cat 3) | 1,230 B | 142 B | 1,227 B |
| `balanced` | ML-KEM-1024 + X25519 | Yes (NIST Cat 5) | 1,614 B | 142 B | 1,707 B |
| **`max` (default)** | **ML-KEM-1024 + X25519 + Classic McEliece 6688128** | **Yes (Cat 5, 3 families)** | **1,046,610 B** | **14,078 B** | **1,919 B** |

```js
const kp = qtala.keypair_level("balanced"); // or "compact", "lite", "max"
```

## Forward-secret session

One handshake delivers the root secret; subsequent messages ratchet with **62 B overhead**:

```js
const init = qtala.session_initiate(kp.public);
const handshake = init.handshake;
const alice = init.take_session();
const bob = qtala.session_accept(kp.secret, handshake);

const m = alice.send(Buffer.from("hello session"));
const pt = bob.recv(m);
```

## Benchmark summary (honest, measured)

**Native Rust (`v0.10.0`, commit `1496200`, AMD EPYC 9D25):**
- Normal (1 core): session `send` **0.52 µs median**, sustained **138,813 send+recv pairs/sec**; Balanced encrypt **0.145 ms**; Max decrypt **84.8 ms** (~11.8/sec); tests **32/32**.
- Tiny server (0.1 CPU, 512 MB RAM cap, peak RSS **8.4 MB**): session **13,195 pairs/sec**; Balanced **~650 handshakes/sec**; Max decrypt **1.2/sec** (rate-limit untrusted decrypt endpoints).
- Same-machine comparison: raw AES-256-GCM **0.31 µs**, Signal-style unbatched ratchet **3.9 µs**, ML-KEM-1024 decap **19 µs**, QTala batched session **0.52 µs median**.

**Prebuilt WASM in Node.js v22.22.0 (measured separately, single-threaded, Ryzen 7 PRO 3700U):**
- `max` encrypt 32 B: **9.90 ms** median; decrypt 32 B: **97.40 ms** median; session round-trip: **0.0903 ms** (~11,074 msg/s).

Full tables & charts: [qtala.vercel.app/benchmark](https://qtala.vercel.app/benchmark)

## Migrate with AI

Copy-paste one prompt into any AI/IDE to audit existing encryption (password hashing excluded), auto-select the right QTala level, migrate fail-closed, and run tests:

**[qtala.vercel.app/migrate](https://qtala.vercel.app/migrate)** · raw prompt: [qtala.vercel.app/migrate.txt](https://qtala.vercel.app/migrate.txt)

## Honest limits

- Not yet independently externally audited (`v0.10.0`, not `1.0`).
- Default `max` public keys are **~1 MB** (Classic McEliece 6688128); one-shot decrypt is floored at **~84.8 ms** (EPYC) / **~97 ms** (WASM Node). Use `Session` for high-rate messages.
- Default `encrypt()` and session handshakes are anonymous — use `encrypt_authenticated()` (ML-DSA-87 + Ed25519) when sender identity matters.
- `lite` is X25519 only and is **not** quantum-safe.

## Links & Author

- **Website & live demo:** [qtala.vercel.app](https://qtala.vercel.app)
- **Docs:** [qtala.vercel.app/docs](https://qtala.vercel.app/docs)
- **GitHub:** [github.com/alaminnna/qtala](https://github.com/alaminnna/qtala)
- **PyPI:** [pypi.org/project/qtala](https://pypi.org/project/qtala/)
- **Social card:** [qtala.vercel.app/assets/images/social-card.png](https://qtala.vercel.app/assets/images/social-card.png)
- **Author:** Al A Min (`@alaminnna`) — [alaminnna.ami.bd](https://alaminnna.ami.bd)

License: MIT OR Apache-2.0.
