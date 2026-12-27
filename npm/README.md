<div align="center">

<img src="https://raw.githubusercontent.com/alaminnna/qtala/main/assets/logo-final.png" alt="QTala — periodic-table element tile logo" width="140">

# QTala

### Three locks. One message.

Maximum-security triple-hybrid post-quantum encryption for Node.js, bundlers, and browsers.
Native `napi-rs` addon (with automatic portable WASM fallback), preserving opaque handle APIs.
Built by **Al A Min ([@alaminnna](https://github.com/alaminnna))** · [alaminnna.ami.bd](https://alaminnna.ami.bd)

[![npm version](https://img.shields.io/npm/v/qtala?color=f7d847)](https://www.npmjs.com/package/qtala)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-141310)](https://github.com/alaminnna/qtala/blob/main/LICENSE-MIT)
[![GitHub Stars](https://img.shields.io/github/stars/alaminnna/qtala?style=social)](https://github.com/alaminnna/qtala)
[![Website](https://img.shields.io/badge/website-qtala.vercel.app-e0231a)](https://qtala.vercel.app)
[![Status: not yet independently audited](https://img.shields.io/badge/status-not%20yet%20independently%20audited-orange)](https://github.com/alaminnna/qtala/blob/main/docs/SECURITY.md)

</div>

> **Audit notice (`v0.11.0`):** Maximum-security design, **not yet independently audited**, not `1.0`.
> Do not use it for sensitive production data until external review is complete.
> Never claims "unbreakable" or "fastest". Breaking default QTala (`max`) must require
> breaking three unrelated mathematical problems at once.

---

## Install

```bash
npm install qtala
```

Requires Node.js `>=18` (or any modern browser / bundler). On supported platforms (`linux`/`darwin`/`win32` `x64`/`arm64`), optional `@qtala/native-*` packages provide native `napi-rs` speed; otherwise `qtala/native` transparently falls back to WebAssembly.

## Quick start (native + WASM fallback)

```js
const qtala = require("qtala/native");
console.log("backend:", qtala.backend); // "native" or "wasm"

const kp = qtala.keypair(); // defaults to "max" (Triple Seal)
const pkh = kp.takePublicHandle();
const skh = kp.takeSecretHandle();

const ct = pkh.encrypt(Buffer.from("hello"));
const pt = skh.decrypt(ct);
console.log(pt.toString()); // "hello"
```

Portable WASM directly:

```js
// Node.js
const qtala = require("qtala");
// Bundler
// import * as qtala from "qtala";
// Browser
// import init, * as qtala from "qtala/web"; await init();
```

## Cached handles & opt-in pool (v0.10.2)

- **`PublicKeyHandle.fromBytes(pub)`** — hashes the ~1 MB `max` public key once and caches parsed KEM keys (**14.8x faster** Max encrypt on Ryzen 7 PRO 3700U).
- **`SecretKeyHandle.fromBytes(sec)`** — validates v2 tag once and caches expanded decapsulation keys (zeroized on drop).
- **`IdentityHandle.fromSecret(idSec)`** / **`IdentityPublicHandle.fromBytes(idPub)`** — caches expanded ML-DSA-87 + Ed25519 keys (`sign` **-33%**, `verify` **-54%**).
- **`LiteEphemeralPool.create(litePubHandle, count)`** — **opt-in only** for `lite` (NOT quantum-safe). Single-use, zeroized on consume/drop, capped at 4,096. Pool compromise loses forward secrecy for pooled messages.

## Difficulty levels

`max` (Triple Seal) is always the default. `encrypt()`, `decrypt()`, and `Session` auto-detect the level from the header.

| Level | Algorithms | Quantum-safe? | Public key | Secret v2 | CT overhead |
|---|---|---|---:|---:|---:|
| `lite` (`0x21`/`0x22`) | X25519 only | **No — NOT quantum-safe** | 42 B | 74 B | 135 B |
| `compact` (`0x23`/`0x24`) | ML-KEM-768 + X25519 | Yes (NIST Cat 3) | 1,230 B | 142 B | 1,227 B |
| `balanced` (`0x25`/`0x26`) | ML-KEM-1024 + X25519 | Yes (NIST Cat 5) | 1,614 B | 142 B | 1,707 B |
| **`max` (default, `0x01`/`0x02`)** | **ML-KEM-1024 + X25519 + Classic McEliece 6688128** | **Yes (Cat 5, 3 families)** | **1,046,610 B** | **14,078 B** | **1,919 B** |

## Forward-secret session

```js
const init = pkh.sessionInitiate(qtala.SESSION_AES_SHA256); // 0x13 opt-in, 0x11 default
const alice = init.takeSession();
const bob = skh.sessionAccept(init.handshake);

const wire = alice.send(Buffer.from("hello session"));
const plain = bob.recv(wire);
```

## Benchmarks (honest, measured — Ryzen 7 PRO 3700U, Node v22.22.0)

| Operation (32B msg) | WASM med | Native med | Native p95 | Speedup |
|---|---:|---:|---:|---:|
| Balanced enc (handle) | 1,051.4 µs | **337.1 µs** | 424.5 µs | **3.12x** |
| Balanced dec (handle) | 925.6 µs | **271.8 µs** | 406.4 µs | **3.40x** |
| Max enc (handle, no 1 MB) | — | **420.0 µs** | 602.9 µs | — |
| Session send+recv (`0x13` vs `0x11`) | 27.1 µs | **13.6 µs** | 27.4 µs | **1.99x** |

Full tables (including native Rust median + p95): [docs/BENCHMARKS.md](https://github.com/alaminnna/qtala/blob/main/docs/BENCHMARKS.md)

## Migrate with AI

**[qtala.vercel.app/migrate](https://qtala.vercel.app/migrate)** · raw prompt: [qtala.vercel.app/migrate.txt](https://qtala.vercel.app/migrate.txt)

## Benchmarks (verified v0.11.0 · AMD EPYC · commit `5b41a62` · 47/47 tests)

| Operation | Median (ms) | Notes |
|---|---:|---|
| Max encrypt (`PublicKeyHandle`) | **0.208 ms** | No 1 MB hash/copy |
| Max decrypt (Triple Seal) | 85.7 ms | McEliece floor |
| Balanced encrypt (`PublicKeyHandle`) | 0.140 ms | ML-KEM-1024 + X25519 |
| Lite pool encrypt (`LiteEphemeralPool`) | 0.0047 ms | Opt-in, NOT quantum-safe |
| `sign` (`IdentityHandle`) | 0.564 ms | Expanded ML-DSA-87 + Ed25519 |
| `verify` (`IdentityPublicHandle`) | 0.198 ms | Cached verifying keys |
| Session `send+recv` pair | **0.00104 ms** | 1.04 µs pair |

**Hardening (v0.11.0):** `AuthSession` mutual auth + transcript-bound rekey + enforced periodic re-handshake, Argon2id passphrase wrapping (`QTALAWP2`), chunked streaming AEAD (`QTALASTR`), bounded OOO session window (`MAX_OUT_OF_ORDER_SKIP = 64`), attack tests, weekly scheduled fuzz/audit/deny CI.

**Audit status:** OTF Security Lab application **#24988** submitted 2026-12-28 (under review). Not yet independently audited; not `1.0`.

## Constrained (0.1 CPU · 512 MB RAM · peak RSS 7.6 MB)

- `lite` enc/dec: `0.102` / `0.076 ms` (NOT quantum-safe) · `balanced` enc/dec: `0.160` / `0.144 ms`
- `max` enc (raw): `2.989 ms` · `max` dec: `804.7 ms` · `max` keygen: `13,940 ms`

## Links

- **Website:** [qtala.vercel.app](https://qtala.vercel.app)
- **Docs:** [qtala.vercel.app/docs](https://qtala.vercel.app/docs)
- **GitHub:** [github.com/alaminnna/qtala](https://github.com/alaminnna/qtala)

License: MIT OR Apache-2.0.
