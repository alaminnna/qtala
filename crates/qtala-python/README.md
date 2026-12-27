<div align="center">

<img src="https://raw.githubusercontent.com/alaminnna/qtala/main/assets/logo-final.png" alt="QTala — periodic-table element tile logo" width="140">

# QTala

### Three locks. One message.

Maximum-security triple-hybrid post-quantum encryption for Python (Rust core via PyO3).
Built by **Al A Min ([@alaminnna](https://github.com/alaminnna))** · [alaminnna.ami.bd](https://alaminnna.ami.bd)

[![PyPI version](https://img.shields.io/pypi/v/qtala?color=f7d847)](https://pypi.org/project/qtala/)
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
pip install qtala
```

Requires Python `>=3.8`.

## Quick start

```python
import qtala

public, secret = qtala.keypair()  # defaults to "max" (Triple Seal)
pkh = qtala.PublicKeyHandle.from_bytes(public)
skh = qtala.import_secret_handle(secret)

with skh:
    ct = pkh.encrypt(b"hello")
    assert skh.decrypt(ct) == b"hello"
```

## Cached handles & opt-in pool (v0.10.2)

- `PublicKeyHandle.from_bytes(pub)` — caches SHA-512 `pk_hash` + parsed KEM keys (1 MB McEliece key boxed once).
- `IdentityHandle.from_secret(id_sec)` / `IdentityPublicHandle.from_bytes(id_pub)` — caches expanded ML-DSA-87 + Ed25519 keys.
- `LiteEphemeralPool.create(lite_pkh, count)` — **opt-in only** for `lite` (NOT quantum-safe). Single-use, zeroized, capped at 4,096. Pool compromise loses forward secrecy for pooled messages.

## Difficulty levels

| Level | Algorithms | Quantum-safe? | Public key | Secret v2 | CT overhead |
|---|---|---|---:|---:|---:|
| `lite` | X25519 only | **No — NOT quantum-safe** | 42 B | 74 B | 135 B |
| `compact` | ML-KEM-768 + X25519 | Yes (NIST Cat 3) | 1,230 B | 142 B | 1,227 B |
| `balanced` | ML-KEM-1024 + X25519 | Yes (NIST Cat 5) | 1,614 B | 142 B | 1,707 B |
| **`max` (default)** | **ML-KEM-1024 + X25519 + Classic McEliece 6688128** | **Yes (Cat 5, 3 families)** | **1,046,610 B** | **14,078 B** | **1,919 B** |

## Forward-secret session

```python
alice, handshake = pkh.session_initiate(qtala.SESSION_AES_SHA256)  # 0x13 opt-in, 0x11 default
bob = qtala.session_accept(secret, handshake)

wire = alice.send(b"hello session")
assert bob.recv(wire) == b"hello session"
```

## Benchmarks (honest, measured — Ryzen 7 PRO 3700U, Rust `--release`)

- Max enc (`PublicKeyHandle`): **235.05 µs** median (p95 340.50 µs) vs 3,481.65 µs raw (**14.8x**)
- Balanced enc (`PublicKeyHandle`): **231.65 µs** median (p95 461.80 µs)
- `verify` (`IdentityPublicHandle`): **277.10 µs** median (p95 470.00 µs) (**2.19x**)
- Session `0x13` AES+HKDF-SHA256 rt: **1.00 µs** median (p95 1.40 µs)

Full tables: [docs/BENCHMARKS.md](https://github.com/alaminnna/qtala/blob/main/docs/BENCHMARKS.md)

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
- **GitHub:** [github.com/alaminnna/qtala](https://github.com/alaminnna/qtala)
- **npm:** [npmjs.com/package/qtala](https://www.npmjs.com/package/qtala)

License: MIT OR Apache-2.0.
