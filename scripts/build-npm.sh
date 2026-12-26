#!/usr/bin/env bash
# Build the npm package into npm/{nodejs,web,bundler}/ using wasm-pack.
# Install wasm-pack first: https://rustwasm.github.io/wasm-pack/installer/
#   cargo install wasm-pack   (or the prebuilt installer above)
# Also needs the wasm32 target: rustup target add wasm32-unknown-unknown
set -euo pipefail
cd "$(dirname "$0")/.."
command -v wasm-pack >/dev/null || { echo "wasm-pack not found; see header of this script" >&2; exit 1; }
for target in nodejs web bundler; do
  wasm-pack build crates/qtala-wasm --release --target "$target" \
    --out-dir "../../npm/$target" --out-name qtala
  # wasm-pack writes its own package.json/.gitignore per out-dir; the
  # published package uses npm/package.json, so drop the generated ones.
  rm -f "npm/$target/package.json" "npm/$target/.gitignore" "npm/$target/README.md"
done
echo "Built npm/nodejs, npm/web, npm/bundler. Publish with: cd npm && npm publish"
