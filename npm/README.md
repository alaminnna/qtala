# QTala

Maximum-security triple-hybrid post-quantum encryption: **ML-KEM-1024 +
X25519 + Classic McEliece**, all layers on by default, HKDF-SHA512
combiner, AES-256-GCM / ChaCha20-Poly1305. Rust core compiled to
WebAssembly. Authenticated sender mode, hybrid signatures, and
forward-secret sessions with a hybrid DH rekey are included.

> **v0.9.0 — not yet independently audited.** Do not protect sensitive
> production data with it yet. Never "unbreakable": breaking QTala must
> require breaking three unrelated maths problems at once.

```js
const qtala = require("qtala");            // Node.js
// import * as qtala from "qtala";         // bundlers
// import init, * as qtala from "qtala/web"; await init();  // browser

const kp = qtala.keypair();
const ct = qtala.encrypt(kp.public, new TextEncoder().encode("hello"));
const pt = qtala.decrypt(kp.secret, ct);
```

Public keys are ~1 MB (Classic McEliece, by design — maximum security,
no size compromise). Full documentation, format spec, security model
and honest limits: https://github.com/alaminnna/qtala

License: MIT OR Apache-2.0.
