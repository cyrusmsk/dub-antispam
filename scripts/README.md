# scripts

Build helpers for the two wasm shapes of dub-antispam. Both need LDC 1.43+
with the WASI addon and wasi-sdk 34 installed (see `wasi-env.sh`); override
locations with `LDC=/path/to/ldc2` and `WASI_SDK=/path/to/wasi-sdk`.

| Script | What it does |
|---|---|
| `build-wasm.sh` | Builds the **reactor** module `antispam.wasm` (exports `antispam_*` buffers/`antispam_evaluate`), then runs `check-wasm.js` if Node is present. |
| `build-wasm-local.sh` | Builds the **command** module `antispam-local.wasm` (stdin JSON → stdout JSON, WCGI-shaped) for local runs and Wasmer Edge. |
| `check-wasm.js` | Node ABI check for a reactor build: imports, exports, `_initialize`, score round-trip, escape round-trip, structured errors. |
| `wasi-env.sh` | Shared toolchain detection (LDC, wasi-sdk, WASI addon) sourced by both build scripts — not run directly. |
| `wasip1-clang-reactor.sh` | Linker-driver wrapper adding `-mexec-model=reactor` for the reactor build — used internally via `ldc2 -gcc=`, not run directly. |

## Use cases

**Embed the scorer in a host** (JS worker, Node/Rust/Go service):

```bash
./scripts/build-wasm.sh                 # -> ./antispam.wasm
./scripts/build-wasm.sh /path/out.wasm  # optional output path
node --no-warnings scripts/check-wasm.js antispam.wasm   # re-check anytime
```

**Run locally from the terminal** (native binary, no wasm):

```bash
dub build --config=local
echo '{"package":{"name":"x","owner":"o"}}' | ./antispam-local
```

**Deploy to Wasmer Edge** (WCGI command — fresh instance per request):

```bash
./scripts/build-wasm-local.sh dub-antispam/antispam-local.wasm
cd dub-antispam && wasmer deploy        # see dub-antispam/README.md
```
