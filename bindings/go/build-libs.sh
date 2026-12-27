#!/usr/bin/env bash
# Build libqtala_ffi static library for the current platform into bindings/go/lib/<os>-<arch>/
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OS="$(go env GOOS)"
ARCH="$(go env GOARCH)"
OUT="$ROOT/bindings/go/lib/${OS}-${ARCH}"
mkdir -p "$OUT"
cargo build --release --manifest-path "$ROOT/crates/qtala-ffi/Cargo.toml"
cp "$ROOT/crates/qtala-ffi/include/qtala.h" "$ROOT/bindings/go/include/qtala.h" 2>/dev/null || (mkdir -p "$ROOT/bindings/go/include" && cp "$ROOT/crates/qtala-ffi/include/qtala.h" "$ROOT/bindings/go/include/qtala.h")
if [ "$OS" = "windows" ]; then
  cp "$ROOT/crates/qtala-ffi/target/release/qtala_ffi.lib" "$OUT/libqtala_ffi.a"
else
  cp "$ROOT/crates/qtala-ffi/target/release/libqtala_ffi.a" "$OUT/libqtala_ffi.a"
fi
echo "Built $OUT/libqtala_ffi.a"
