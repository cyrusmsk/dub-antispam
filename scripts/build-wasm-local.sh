#!/usr/bin/env bash
# Build the antispam core as a WASI Preview 1 command: JSON on stdin, JSON
# response on stdout (`antispam.main`). Unlike the reactor build this links
# as a command (exports `_start`, no `-mexec-model=reactor`), which is the
# shape Wasmer Edge's WCGI runner expects: a fresh instance per request,
# request body on stdin, CGI response on stdout. In `wasmer.toml`:
#
#   [[command]]
#   name = "proxy"
#   module = "<your-module>"
#   runner = "https://webc.org/runner/wcgi"
#
# Requirements are the same as `scripts/build-wasm.sh` (see wasi-env.sh).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="${1:-$ROOT/antispam-local.wasm}"

. "$ROOT/scripts/wasi-env.sh"

mkdir -p "$(dirname "$OUT")"

# Same optimization tradeoff as the reactor build (see build-wasm.sh).
"$LDC" \
  -mtriple=wasm32-unknown-wasip1 \
  -gcc="$WASI_SDK/bin/wasm32-wasip1-clang" \
  -Os \
  -release \
  -defaultlib=druntime-ldc \
  -of="$OUT" \
  -L=--strip-all \
  -L=--compress-relocations \
  "$ROOT/source/antispam/main.d" \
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
