#!/usr/bin/env bash
# Build the antispam core as a WASI Preview 1 WebAssembly reactor.
#
# This uses the standard D runtime, not `-betterC`. Requirements:
#   - LDC 1.43+ with the `addon-wasi` release package installed into the LDC
#     installation (`lib-wasip1-wasm32/` and
#     `etc/ldc2.conf/55-target-wasip1-wasm32.conf`);
#   - wasi-sdk 34 (wasi-libc, compiler-rt, and the `wasm32-wasip1-clang`
#     linker driver). Set WASI_SDK if it is not in a default location.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="${1:-$ROOT/antispam.wasm}"

. "$ROOT/scripts/wasi-env.sh"

mkdir -p "$(dirname "$OUT")"

# `-Os` balances size and speed: measured ~25% faster than `-Oz` on
# readme-heavy inputs at ~4% larger, while `-O3` matched its speed at a
# much larger size. `--strip-all` drops DWARF debug info and the wasm
# `name`/`producers` sections (~340 KB on their own), and
# `--compress-relocations` shrinks the encoded relocations. Exported functions
# are unaffected.
"$LDC" \
  -mtriple=wasm32-unknown-wasip1 \
  -gcc="$ROOT/scripts/wasip1-clang-reactor.sh" \
  -Os \
  -release \
  -defaultlib=druntime-ldc \
  -I="$ROOT/source" \
  -of="$OUT" \
  -L=--strip-all \
  -L=--compress-relocations \
  -L=--export-memory \
  -L=--export=antispam_abi_version \
  -L=--export=antispam_input_ptr \
  -L=--export=antispam_input_capacity \
  -L=--export=antispam_output_ptr \
  -L=--export=antispam_output_capacity \
  -L=--export=antispam_evaluate \
  "$ROOT/source/antispam/wasm.d" \
  "$ROOT/source/antispam/json_out.d" \
  "$ROOT/source/antispam/context.d" \
  "$ROOT/source/antispam/json_span.d" \
  "$ROOT/source/antispam/text.d" \
  "$ROOT/source/antispam/time_util.d" \
  "$ROOT/source/antispam/rules/scoring.d" \
  "$ROOT/source/antispam/rules/author.d" \
  "$ROOT/source/antispam/rules/readme.d" \
  "$ROOT/source/antispam/rules/code.d" \
  "$ROOT/source/antispam/rules/dependencies.d" \
  "$ROOT/source/antispam/rules/package_info.d"

echo "built $OUT ($(wc -c < "$OUT" | tr -d ' ') bytes)"

if command -v node >/dev/null 2>&1; then
  node --no-warnings "$ROOT/scripts/check-wasm.js" "$OUT"
else
  echo "note: node not found; skipping scripts/check-wasm.js" >&2
fi
