<div align="center">

<img src="https://qtala.vercel.app/assets/images/logo-final.png" alt="QTala — periodic-table element tile logo" width="140">

# QTala

### Three locks. One message.

Maximum-security triple-hybrid post-quantum encryption for Python (Rust core via PyO3).  
Built by **Al A Min ([@alaminnna](https://github.com/alaminnna))** · Dhaka, Bangladesh · [alaminnna.ami.bd](https://alaminnna.ami.bd)

[![PyPI version](https://img.shields.io/pypi/v/qtala?color=f7d847)](https://pypi.org/project/qtala/)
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
pip install qtala
```

Requires Python `>=3.8`.

## Quick start

```python
import qtala

public, secret = qtala.keypair()  # defaults to "max" (Triple Seal)
ct = qtala.encrypt(public, b"hello")
pt = qtala.decrypt(secret, ct)
assert pt == b"hello"
```

Using an opaque secret-key handle (zeroized automatically on exit):

```python
public, secret = qtala.keypair_handle()
with secret:
    ct = qtala.encrypt(public, b"hello")
    pt = secret.decrypt(ct)
```

## Difficulty levels

`max` (Triple Seal) is always the default. `encrypt()`, `decrypt()`, and `Session` auto-detect the level from the header.

| Level | Algorithms | Quantum-safe? | Public key | Secret v2 | CT overhead |
|---|---|---|---:|---:|---:|
| `lite` | X25519 only | **No — NOT quantum-safe** | 42 B | 74 B | 135 B |
| `compact` | ML-KEM-768 + X25519 | Yes (NIST Cat 3) | 1,230 B | 142 B | 1,227 B |
| `balanced` | ML-KEM-1024 + X25519 | Yes (NIST Cat 5) | 1,614 B | 142 B | 1,707 B |
| **`max` (default)** | **ML-KEM-1024 + X25519 + Classic McEliece 6688128** | **Yes (Cat 5, 3 families)** | **1,046,610 B** | **14,078 B** | **1,919 B** |

```python
public, secret = qtala.keypair_level("balanced")  # or "compact", "lite", "max"
```

## Forward-secret session

One handshake delivers the root secret; subsequent messages ratchet with **62 B overhead**:

```python
alice, handshake = qtala.session_initiate(public)
bob = qtala.session_accept(secret, handshake)

m = alice.send(b"hello session")
assert bob.recv(m) == b"hello session"
```

## Benchmark summary (honest, measured)

**Native Rust (`v0.10.0`, commit `1496200`, AMD EPYC 9D25):**
- Normal (1 core): session `send` **0.52 µs median**, sustained **138,813 send+recv pairs/sec**; Balanced encrypt **0.145 ms**; Max decrypt **84.8 ms** (~11.8/sec); tests **32/32**.
- Tiny server (0.1 CPU, 512 MB RAM cap, peak RSS **8.4 MB**): session **13,195 pairs/sec**; Balanced **~650 handshakes/sec**; Max decrypt **1.2/sec** (rate-limit untrusted decrypt endpoints).
- Same-machine comparison: raw AES-256-GCM **0.31 µs**, Signal-style unbatched ratchet **3.9 µs**, ML-KEM-1024 decap **19 µs**, QTala batched session **0.52 µs median**.

Full tables & charts: [qtala.vercel.app/benchmark](https://qtala.vercel.app/benchmark)

## Migrate with AI

Copy-paste one prompt into any AI/IDE to audit existing encryption (password hashing excluded), auto-select the right QTala level, migrate fail-closed, and run tests:

**[qtala.vercel.app/migrate](https://qtala.vercel.app/migrate)** · raw prompt: [qtala.vercel.app/migrate.txt](https://qtala.vercel.app/migrate.txt)

## Honest limits

- Not yet independently externally audited (`v0.10.0`, not `1.0`).
- Default `max` public keys are **~1 MB** (Classic McEliece 6688128); one-shot decrypt is floored at **~84.8 ms** on EPYC 9D25. Use `Session` for high-rate messages.
- Default `encrypt()` and session handshakes are anonymous — use `encrypt_authenticated()` (ML-DSA-87 + Ed25519) when sender identity matters.
- `lite` is X25519 only and is **not** quantum-safe.

## Links & Author

- **Website & live demo:** [qtala.vercel.app](https://qtala.vercel.app)
- **Docs:** [qtala.vercel.app/docs](https://qtala.vercel.app/docs)
- **GitHub:** [github.com/alaminnna/qtala](https://github.com/alaminnna/qtala)
- **npm:** [npmjs.com/package/qtala](https://www.npmjs.com/package/qtala)
- **Social card:** [qtala.vercel.app/assets/images/social-card.png](https://qtala.vercel.app/assets/images/social-card.png)
- **Author:** Al A Min (`@alaminnna`) — [alaminnna.ami.bd](https://alaminnna.ami.bd)

License: MIT OR Apache-2.0.
