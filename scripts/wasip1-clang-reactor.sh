#!/usr/bin/env bash
# Link with the WASI Preview 1 clang driver in reactor mode.
#
# LDC passes `-L=` options through `-Xlinker`, so the clang driver flag
# `-mexec-model=reactor` cannot be supplied that way (wasm-ld rejects it). This
# wrapper is used as LDC's `-gcc` linker driver and adds the flag.
set -euo pipefail

: "${WASI_SDK:?set WASI_SDK to the wasi-sdk installation directory}"

exec "$WASI_SDK/bin/wasm32-wasip1-clang" -mexec-model=reactor "$@"
