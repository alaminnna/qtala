"use strict";

/**
 * QTala Node.js unified loader (v0.10.2).
 * Prefers the platform-specific napi-rs native addon (@qtala/native-<triple>)
 * and falls back cleanly to the portable WASM build (./nodejs/qtala.js).
 * Preserves the opaque handle API (no raw secret export in handle methods).
 */

const { existsSync } = require("node:fs");
const { join } = require("node:path");

function targetTriple() {
  const { platform, arch } = process;
  if (platform === "linux" && arch === "x64") return "linux-x64-gnu";
  if (platform === "linux" && arch === "arm64") return "linux-arm64-gnu";
  if (platform === "darwin" && arch === "x64") return "darwin-x64";
  if (platform === "darwin" && arch === "arm64") return "darwin-arm64";
  if (platform === "win32" && arch === "x64") return "win32-x64-msvc";
  if (platform === "win32" && arch === "arm64") return "win32-arm64-msvc";
  return null;
}

function tryLoadNative() {
  const triple = targetTriple();
  if (!triple) return null;
  // 1. Installed optional platform package (@qtala/native-<triple>)
  try {
    return require(`@qtala/native-${triple}`);
  } catch {
    // 2. Local co-located .node addon (repo / CI / manual drop-in)
    const local = join(__dirname, `qtala_napi.${triple}.node`);
    if (existsSync(local)) return require(local);
    // 3. Monorepo dev fallback
    const dev = join(__dirname, "..", "crates", "qtala-napi", `qtala_napi.${triple}.node`);
    if (existsSync(dev)) return require(dev);
    return null;
  }
}

const native = tryLoadNative();
if (native) {
  module.exports = {
    backend: "native",
    ...native,
  };
} else {
  const wasm = require("./nodejs/qtala.js");
  module.exports = {
    backend: "wasm",
    PublicKeyHandle: wasm.PublicKeyHandle,
    SecretKeyHandle: wasm.SecretKeyHandle,
    IdentityHandle: wasm.IdentityHandle,
    IdentityPublicHandle: wasm.IdentityPublicHandle,
    LiteEphemeralPool: wasm.LiteEphemeralPool,
    Session: wasm.Session,
    keypair: (level) => {
      const kp = level ? wasm.keypair_level(level) : wasm.keypair();
      return {
        get publicKey() {
          return kp.public;
        },
        takePublicHandle: () => wasm.PublicKeyHandle.from_bytes(kp.public),
        takeSecretHandle: () => kp.take_secret_handle(),
      };
    },
    identity_keypair: () => {
      const kp = wasm.identity_keypair();
      return wasm.IdentityHandle.from_secret(kp.secret);
    },
    encrypt: wasm.encrypt,
    decrypt: wasm.decrypt,
    keypair_level: wasm.keypair_level,
    session_initiate: wasm.session_initiate,
    session_initiate_with_suite: wasm.session_initiate_with_suite,
    session_accept: wasm.session_accept,
    fingerprint: wasm.fingerprint,
    SESSION_AES_SHA512: 0x11,
    SESSION_CHACHA_SHA512: 0x12,
    SESSION_AES_SHA256: 0x13,
    SESSION_CHACHA_SHA256: 0x14,
  };
}
