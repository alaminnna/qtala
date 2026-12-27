"use strict";

const { performance } = require("node:perf_hooks");
const native = require("./index.js");
const wasm = require("../../npm/nodejs/qtala.js");

function statsUs(samples) {
  samples.sort((a, b) => a - b);
  const n = samples.length;
  const med = n % 2 === 0 ? (samples[n / 2 - 1] + samples[n / 2]) / 2 : samples[n / 2];
  const p95 = samples[Math.min(n - 1, Math.ceil(n * 0.95) - 1)];
  return { med, p95 };
}

function measure(name, warmup, iters, fn) {
  for (let i = 0; i < warmup; i++) fn();
  const s = [];
  for (let i = 0; i < iters; i++) {
    const t0 = performance.now();
    fn();
    s.push((performance.now() - t0) * 1000);
  }
  const { med, p95 } = statsUs(s);
  console.log(`${name.padEnd(36)} med=${med.toFixed(1).padStart(9)} us  p95=${p95.toFixed(1).padStart(9)} us  (n=${iters})`);
  return med;
}

const msg = Buffer.alloc(32, 0x42);

console.log(`=== Node.js ${process.version} (${process.platform}-${process.arch}) — native (${native.backend}) vs WASM ===`);

// Balanced round-trip
const nKp = native.binding.keypair("balanced");
const nPkh = nKp.takePublicHandle();
const nSkh = nKp.takeSecretHandle();
const nCt = nPkh.encrypt(msg);
if (!nSkh.decrypt(nCt).equals(msg)) throw new Error("native balanced roundtrip failed");

const wKp = wasm.keypair_level("balanced");
const wPub = wKp.public;
const wSkh = wKp.take_secret_handle();
const wCt = wasm.encrypt(wPub, msg);
if (!Buffer.from(wSkh.decrypt(wCt)).equals(msg)) throw new Error("wasm balanced roundtrip failed");

const nEnc = measure("native Balanced enc (handle)", 10, 200, () => nPkh.encrypt(msg));
const wEnc = measure("wasm   Balanced enc", 10, 200, () => wasm.encrypt(wPub, msg));
console.log(`  -> speedup enc: ${(wEnc / nEnc).toFixed(2)}x\n`);

const nDec = measure("native Balanced dec (handle)", 10, 200, () => nSkh.decrypt(nCt));
const wDec = measure("wasm   Balanced dec (handle)", 10, 200, () => wSkh.decrypt(wCt));
console.log(`  -> speedup dec: ${(wDec / nDec).toFixed(2)}x\n`);

// Max enc (handle vs raw WASM)
const nMaxKp = native.binding.keypair("max");
const nMaxPkh = nMaxKp.takePublicHandle();
const nMaxSkh = nMaxKp.takeSecretHandle();
const nMaxCt = nMaxPkh.encrypt(msg);
if (!nMaxSkh.decrypt(nMaxCt).equals(msg)) throw new Error("native max roundtrip failed");

const nMaxEnc = measure("native Max enc (handle, no 1MB)", 5, 50, () => nMaxPkh.encrypt(msg));
console.log(`  -> Max native enc med=${nMaxEnc.toFixed(1)} us\n`);

// Session (AES+HKDF-SHA256 native vs AES+HKDF-SHA512 WASM)
const nInit = nPkh.sessionInitiate(native.binding.SESSION_AES_SHA256);
const nS1 = nInit.takeSession();
const nS2 = nSkh.sessionAccept(nInit.handshake);
const nSess = measure("native Session 0x13 send+recv", 200, 5000, () => {
  const c = nS1.send(msg);
  nS2.recv(c);
});

const wInit = wasm.session_initiate(wPub);
const wS1 = wInit.take_session();
const wS2 = wSkh.session_accept(wInit.handshake);
const wSess = measure("wasm   Session 0x11 send+recv", 200, 5000, () => {
  const c = wS1.send(msg);
  wS2.recv(c);
});
console.log(`  -> speedup session: ${(wSess / nSess).toFixed(2)}x`);
