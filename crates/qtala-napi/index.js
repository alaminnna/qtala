"use strict";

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

function loadBinding() {
  const triple = targetTriple();
  if (triple) {
    const localNode = join(__dirname, `qtala_napi.${triple}.node`);
    if (existsSync(localNode)) {
      return { backend: "native", binding: require(localNode) };
    }
    const localRelease = join(__dirname, "target", "release", "qtala_napi.dll");
    if (process.platform === "win32" && existsSync(localRelease)) {
      return { backend: "native", binding: require(localRelease) };
    }
    try {
      return { backend: "native", binding: require(`@qtala/native-${triple}`) };
    } catch {
      // Fall through to WASM fallback
    }
  }
  return { backend: "wasm", binding: require("../../npm/nodejs/qtala.js") };
}

module.exports = loadBinding();
