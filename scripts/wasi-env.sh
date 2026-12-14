# Shared toolchain detection for the wasm build scripts.
# Source this (`. "$ROOT/scripts/wasi-env.sh"`) after setting ROOT.
# Honors LDC= and WASI_SDK= from the environment; exports WASI_SDK.
LDC="${LDC:-ldc2}"
WASI_SDK="${WASI_SDK:-}"

if ! command -v "$LDC" >/dev/null 2>&1; then
  echo "error: '$LDC' not found; set LDC=/path/to/ldc2" >&2
  exit 1
fi

if [ -z "$WASI_SDK" ]; then
  for candidate in \
    "$HOME/Documents/Files/Software/wasi-sdk-34.0-arm64-macos" \
    "$HOME/wasi-sdk" \
    "/opt/wasi-sdk" \
    "/usr/local/opt/wasi-sdk"; do
    if [ -x "$candidate/bin/wasm32-wasip1-clang" ]; then
      WASI_SDK="$candidate"
      break
    fi
  done
fi
if [ -z "$WASI_SDK" ] && command -v wasm32-wasip1-clang >/dev/null 2>&1; then
  WASI_SDK="$(cd "$(dirname "$(command -v wasm32-wasip1-clang)")/.." && pwd)"
fi
if [ -z "$WASI_SDK" ] || [ ! -x "$WASI_SDK/bin/wasm32-wasip1-clang" ]; then
  echo "error: wasi-sdk 34 not found; set WASI_SDK=/path/to/wasi-sdk" >&2
  exit 1
fi
export WASI_SDK

LDC_BIN="$(command -v "$LDC")"
LDC_HOME="$(cd "$(dirname "$LDC_BIN")/.." && pwd)"
if [ ! -d "$LDC_HOME/lib-wasip1-wasm32" ] || \
   [ ! -f "$LDC_HOME/etc/ldc2.conf/55-target-wasip1-wasm32.conf" ]; then
  echo "error: the LDC WASI addon is not installed in $LDC_HOME" >&2
  echo "       install ldc2-<version>-addon-wasi.tar.xz there first" >&2
  exit 1
fi
