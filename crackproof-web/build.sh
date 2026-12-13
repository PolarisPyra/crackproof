#!/usr/bin/env bash
# Build the browser app with trunk, or build + serve it.
#
#   ./build.sh           # release build into dist/
#   ./build.sh --serve   # release build + serve on http://127.0.0.1:8080
#
# trunk is wasm-only: it builds this package for wasm32-unknown-unknown
# automatically and bundles index.html + the wasm-bindgen output into dist/.
set -euo pipefail
cd "$(dirname "$0")"

trunk build --release

if [[ "${1:-}" == "--serve" ]]; then
    exec node serve.mjs
fi